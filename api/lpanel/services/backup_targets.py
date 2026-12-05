from __future__ import annotations

import base64
import ftplib
import hashlib
import hmac
import json
import os
import posixpath
import re
import shutil
import ssl
import sys
from collections.abc import Iterator
from contextlib import closing, contextmanager
from http.client import HTTPException, HTTPSConnection
from socket import socket
from stat import S_ISDIR, S_ISREG
from typing import Annotated, BinaryIO, Literal, Protocol
from urllib.parse import urlencode, urlsplit
from uuid import uuid4

import boto3  # type: ignore[import-untyped]
import paramiko  # type: ignore[import-untyped]
from boto3.s3.transfer import TransferConfig  # type: ignore[import-untyped]
from botocore.client import BaseClient  # type: ignore[import-untyped]
from botocore.config import Config  # type: ignore[import-untyped]
from botocore.exceptions import ClientError  # type: ignore[import-untyped]
from cryptography.fernet import Fernet
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    SecretStr,
    TypeAdapter,
    field_validator,
)

RemotePrefix = Annotated[
    str,
    Field(max_length=512, pattern=r"^(?:/?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*/?)?$"),
]


class TargetBase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prefix: RemotePrefix = ""

    @field_validator("prefix")
    @classmethod
    def safe_prefix(cls, value: str) -> str:
        if {".", ".."} & set(value.split("/")):
            raise ValueError("Remote prefix must use ordinary path components.")
        return value.rstrip("/")


class S3Location(TargetBase):
    kind: Literal["s3"]
    endpoint: HttpUrl | None = None
    region: str = Field(default="us-east-1", pattern=r"^[a-z0-9-]{1,64}$")
    bucket: str = Field(pattern=r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")

    @field_validator("endpoint")
    @classmethod
    def https_endpoint(cls, value: HttpUrl | None) -> HttpUrl | None:
        if value is not None and (
            value.scheme != "https"
            or value.username is not None
            or value.password is not None
            or value.query is not None
            or value.fragment is not None
        ):
            raise ValueError(
                "Use an HTTPS S3 endpoint without credentials or query parameters."
            )
        return value


class SftpLocation(TargetBase):
    kind: Literal["sftp"]
    host: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")
    port: int = Field(default=22, ge=1, le=65535)
    username: str = Field(min_length=1, max_length=128)
    fingerprint: str = Field(pattern=r"^SHA256:[A-Za-z0-9+/]{43}$")


class S3Config(S3Location):
    access_key: SecretStr = Field(min_length=1, max_length=256)
    secret_key: SecretStr = Field(min_length=1, max_length=256)


class SftpConfig(SftpLocation):
    password: SecretStr = Field(min_length=1, max_length=1024)


class FtpLocation(TargetBase):
    kind: Literal["ftp", "ftps"]
    host: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")
    port: int = Field(default=21, ge=1, le=65535)
    username: str = Field(min_length=1, max_length=128, pattern=r"^[^\x00\r\n]+$")


class FtpConfig(FtpLocation):
    password: SecretStr = Field(min_length=1, max_length=1024)

    @field_validator("password")
    @classmethod
    def safe_password(cls, value: SecretStr) -> SecretStr:
        if re.search(r"[\x00\r\n]", value.get_secret_value()):
            raise ValueError("FTP passwords cannot contain line breaks or NUL bytes.")
        return value


DRIVE_ID = r"[A-Za-z0-9_-]{1,256}"


class DriveLocation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["drive"]
    client_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,256}$")
    folder_id: str = Field(pattern=rf"^{DRIVE_ID}$")


class DriveConfig(DriveLocation):
    client_secret: SecretStr | None = Field(default=None, min_length=1, max_length=512)
    refresh_token: SecretStr = Field(min_length=1, max_length=2048)


class DriveTargetView(DriveLocation):
    authorization_failed: bool = False


ManagedConfig = FtpConfig | DriveConfig
TargetConfig = Annotated[
    S3Config | SftpConfig | ManagedConfig, Field(discriminator="kind")
]
TargetLocation = Annotated[
    S3Location | SftpLocation | FtpLocation | DriveTargetView,
    Field(discriminator="kind"),
]
target_config = TypeAdapter[TargetConfig](TargetConfig)
TARGET_SETTING = "backup.remote"


def cipher(secret: str, purpose: bytes) -> Fernet:
    return Fernet(
        base64.urlsafe_b64encode(hmac.digest(secret.encode(), purpose, "sha256"))
    )


def serialize(target: TargetConfig) -> bytes:
    fields = target.model_dump(mode="json")
    for key in type(target).model_fields:
        value = getattr(target, key)
        if isinstance(value, SecretStr):
            fields[key] = value.get_secret_value()
    return json.dumps(fields).encode()


def encrypt(target: TargetConfig, secret: str) -> str:
    return cipher(secret, b"lpanel-backup-target").encrypt(serialize(target)).decode()


def decrypt(token: str, secret: str) -> TargetConfig:
    fields = cipher(secret, b"lpanel-backup-target").decrypt(token.encode())
    return target_config.validate_json(fields)


def location(
    config: TargetConfig, *, authorization_failed: bool = False
) -> TargetLocation:
    if isinstance(config, DriveConfig):
        return DriveTargetView(
            kind=config.kind,
            client_id=config.client_id,
            folder_id=config.folder_id,
            authorization_failed=authorization_failed,
        )
    fields = config.model_dump(exclude={"access_key", "secret_key", "password"})
    if isinstance(config, S3Config):
        return S3Location.model_validate(fields)
    if isinstance(config, FtpConfig):
        return FtpLocation.model_validate(fields)
    return SftpLocation.model_validate(fields)


def destination(config: ManagedConfig) -> str:
    if isinstance(config, FtpConfig):
        # Explicit TLS and plain FTP can access the same directory on port 21.
        identity = [
            "ftp",
            config.host.lower(),
            config.port,
            config.username,
            config.prefix,
        ]
    else:
        identity = ["drive", config.client_id, config.folder_id]
    return hashlib.sha256(json.dumps(identity).encode()).hexdigest()


class RemoteTarget(Protocol):
    def upload(
        self,
        source: BinaryIO,
        filename: str,
        size: int,
        *,
        verify_existing: bool = False,
    ) -> None: ...


def archive_digest(source: BinaryIO) -> str:
    digest = hashlib.sha256()
    while chunk := source.read(256 * 1024):
        digest.update(chunk)
    return digest.hexdigest()


class S3Target:
    def __init__(self, config: S3Config) -> None:
        self.config = config

    def upload(
        self,
        source: BinaryIO,
        filename: str,
        size: int,
        *,
        verify_existing: bool = False,
    ) -> None:
        config = self.config
        client = boto3.client(
            "s3",
            endpoint_url=str(config.endpoint) if config.endpoint else None,
            region_name=config.region,
            aws_access_key_id=config.access_key.get_secret_value(),
            aws_secret_access_key=config.secret_key.get_secret_value(),
            config=Config(
                connect_timeout=10,
                read_timeout=30,
                retries={"total_max_attempts": 3, "mode": "standard"},
                s3={"addressing_style": "path" if config.endpoint else "auto"},
                request_checksum_calculation="when_required",
                response_checksum_validation="when_required",
            ),
        )
        key = "/".join(filter(None, (config.prefix.strip("/"), filename)))
        try:
            if verify_existing:
                try:
                    self._upload_verified(client, key, source, size)
                except ClientError:
                    raise OSError(
                        "Could not upload and verify the S3 archive."
                    ) from None
            else:
                client.upload_fileobj(source, config.bucket, key)
        finally:
            client.close()

    def _upload_verified(
        self, client: BaseClient, key: str, source: BinaryIO, size: int
    ) -> None:
        digest = archive_digest(source)
        source.seek(0)
        try:
            self._verify_object(client, key, size, digest)
            return
        except ClientError as error:
            # A missing key may return 403 without ListBucket. Creation still
            # has to be conditional because 403 can also mean read access was denied.
            if error.response["ResponseMetadata"]["HTTPStatusCode"] not in (403, 404):
                raise

        # The classic managed transfer uses botocore for both publication calls.
        # Its ExtraArgs do not expose IfNoneMatch, so set it on this client's calls.
        for operation in ("PutObject", "CompleteMultipartUpload"):
            client.meta.events.register(
                f"provide-client-params.s3.{operation}", self._require_absent_key
            )
        try:
            client.upload_fileobj(
                source,
                self.config.bucket,
                key,
                Config=TransferConfig(preferred_transfer_client="classic"),
            )
        except ClientError as error:
            if error.response["ResponseMetadata"]["HTTPStatusCode"] != 412:
                raise
        self._verify_object(client, key, size, digest)

    @staticmethod
    def _require_absent_key(params: dict[str, object], **_kwargs: object) -> None:
        params["IfNoneMatch"] = "*"

    def _verify_object(
        self, client: BaseClient, key: str, size: int, digest: str
    ) -> None:
        response = client.get_object(Bucket=self.config.bucket, Key=key)
        with closing(response["Body"]) as body:
            if response["ContentLength"] != size or archive_digest(body) != digest:
                raise OSError("S3 archive does not match the local backup.")


class HostKeyPin(paramiko.MissingHostKeyPolicy):  # type: ignore[misc]
    def __init__(self, fingerprint: str) -> None:
        self.fingerprint = fingerprint

    def missing_host_key(
        self, client: paramiko.SSHClient, hostname: str, key: paramiko.PKey
    ) -> None:
        digest = (
            base64.b64encode(hashlib.sha256(key.asbytes()).digest())
            .decode()
            .rstrip("=")
        )
        if not hmac.compare_digest(f"SHA256:{digest}", self.fingerprint):
            raise paramiko.SSHException(
                "SFTP host key does not match the configured fingerprint."
            )


class SftpTarget:
    def __init__(self, config: SftpConfig) -> None:
        self.config = config

    def upload(
        self,
        source: BinaryIO,
        filename: str,
        size: int,
        *,
        verify_existing: bool = False,
    ) -> None:
        config = self.config
        with paramiko.SSHClient() as client:
            client.set_missing_host_key_policy(HostKeyPin(config.fingerprint))
            client.connect(
                config.host,
                port=config.port,
                username=config.username,
                password=config.password.get_secret_value(),
                timeout=10,
                banner_timeout=10,
                auth_timeout=10,
                channel_timeout=30,
                allow_agent=False,
                look_for_keys=False,
            )
            with client.open_sftp() as sftp:
                sftp.get_channel().settimeout(30)
                parent = sftp.normalize(config.prefix or ".")
                if (
                    not parent.startswith("/")
                    or parent.startswith("//")
                    or posixpath.normpath(parent) != parent
                ):
                    raise OSError("SFTP destination path could not be verified.")
                # Keep other users from substituting the temporary directory.
                directory = parent
                while True:
                    mode = sftp.lstat(directory).st_mode
                    if mode is None or not S_ISDIR(mode) or mode & 0o022:
                        raise OSError(
                            "SFTP destination directories must have restricted write permissions."
                        )
                    if directory == "/":
                        break
                    directory = posixpath.dirname(directory)
                path = posixpath.join(parent, filename)
                try:
                    existing = sftp.lstat(path)
                except FileNotFoundError:
                    pass
                else:
                    self._verify_file(existing, size)
                    if verify_existing:
                        with sftp.open(path, "rb") as archive:
                            self._verify_file(archive.stat(), size)
                            self._verify_contents(source, archive)
                    return

                private = posixpath.join(parent, f".lpanel-{uuid4().hex}")
                temporary = posixpath.join(private, filename)
                sftp.mkdir(private, mode=0o700)
                try:
                    mode = sftp.lstat(private).st_mode
                    if mode is None or not S_ISDIR(mode) or mode & 0o077:
                        raise OSError("SFTP upload directory is not private.")
                    with sftp.open(
                        temporary, "w+x" if verify_existing else "wx"
                    ) as upload:
                        upload.chmod(0o600)
                        self._verify_file(upload.stat(), 0)
                        upload.set_pipelined()
                        shutil.copyfileobj(source, upload, length=256 * 1024)
                        upload.flush()
                        self._verify_file(upload.stat(), size)
                        if verify_existing:
                            source.seek(0)
                            upload.seek(0)
                            self._verify_contents(source, upload)
                    sftp.rename(temporary, path)
                finally:
                    try:
                        sftp.remove(temporary)
                    except (OSError, paramiko.SSHException):
                        pass
                    try:
                        sftp.rmdir(private)
                    except (OSError, paramiko.SSHException):
                        pass

    @staticmethod
    def _verify_contents(source: BinaryIO, remote: BinaryIO) -> None:
        mismatch = "SFTP archive does not match the local backup."
        while chunk := source.read(256 * 1024):
            if remote.read(len(chunk)) != chunk:
                raise OSError(mismatch)
        if remote.read(1):
            raise OSError(mismatch)

    @staticmethod
    def _verify_file(attributes: paramiko.SFTPAttributes, size: int) -> None:
        mode = attributes.st_mode
        if (
            mode is None
            or not S_ISREG(mode)
            or mode & 0o077
            or attributes.st_size != size
        ):
            raise OSError("SFTP archive permissions or size could not be verified.")


class FtpsClient(ftplib.FTP_TLS):
    def ntransfercmd(
        self, cmd: str, rest: int | str | None = None
    ) -> tuple[socket, int | None]:
        control = self.sock
        if not isinstance(control, ssl.SSLSocket):
            raise OSError("The FTPS control connection is unprotected.")
        connection, size = ftplib.FTP.ntransfercmd(self, cmd, rest)
        try:
            # Some FTP servers require data connections to resume the control session.
            return self.context.wrap_socket(
                connection, server_hostname=self.host, session=control.session
            ), size
        except BaseException:
            connection.close()
            raise


class FtpTarget:
    def __init__(self, config: FtpConfig) -> None:
        self.config = config

    @contextmanager
    def _connect(self) -> Iterator[ftplib.FTP]:
        config = self.config
        ftp = (
            FtpsClient(context=ssl.create_default_context(), timeout=30)
            if config.kind == "ftps"
            else ftplib.FTP(timeout=30)
        )
        try:
            ftp.connect(config.host, config.port)
            if isinstance(ftp, FtpsClient):
                ftp.auth()
            ftp.login(config.username, config.password.get_secret_value())
            if isinstance(ftp, FtpsClient):
                ftp.prot_p()
            if config.prefix:
                ftp.cwd(config.prefix)
            yield ftp
        except ftplib.all_errors:
            raise OSError("FTP backup operation failed.") from None
        finally:
            ftp.close()

    @staticmethod
    def _entries(ftp: ftplib.FTP, *names: str) -> set[str]:
        found: set[str] = set()

        def entry(line: str) -> None:
            facts, _, name = line.partition(" ")
            if name in names:
                if "type=file" not in facts.lower().split(";"):
                    raise OSError("FTP backup path is not a regular file.")
                found.add(name)

        ftp.retrlines("MLSD", entry)
        return found

    @staticmethod
    def _verify(ftp: ftplib.FTP, name: str, size: int, digest: str) -> None:
        received = 0
        observed = hashlib.sha256()

        def consume(chunk: bytes) -> None:
            nonlocal received
            received += len(chunk)
            if received > size:
                raise OSError("FTP backup contents differ from the local archive.")
            observed.update(chunk)

        ftp.retrbinary(f"RETR {name}", consume, blocksize=256 * 1024)
        if received != size or observed.hexdigest() != digest:
            raise OSError("FTP backup contents differ from the local archive.")

    def upload(
        self,
        source: BinaryIO,
        filename: str,
        size: int,
        *,
        verify_existing: bool = False,
    ) -> None:
        # Also verify full backups. Use a deterministic staging name so a retry
        # can replace a partial STOR left behind by a disconnected worker.
        digest = archive_digest(source)
        source.seek(0)
        temporary = f".{filename}.part"
        with self._connect() as ftp:
            entries = self._entries(ftp, filename, temporary)
            if filename in entries:
                self._verify(ftp, filename, size, digest)
                return
            ftp.storbinary(f"STOR {temporary}", source, blocksize=256 * 1024)
            self._verify(ftp, temporary, size, digest)
            ftp.rename(temporary, filename)

    def delete(self, filename: str) -> None:
        temporary = f".{filename}.part"
        with self._connect() as ftp:
            for name in sorted(self._entries(ftp, filename, temporary)):
                ftp.delete(name)


DRIVE_HOST = "www.googleapis.com"
DRIVE_FILES = "/drive/v3/files"
DRIVE_FIELDS = "name,parents,trashed,size,sha256Checksum,appProperties"
DRIVE_AUTHORIZATION_EXIT = 3


class DriveAuthorizationError(OSError):
    pass


class DriveTarget:
    def __init__(self, config: DriveConfig, file_id: str | None = None) -> None:
        self.config = config
        self.file_id = file_id
        self.token: str | None = None

    @staticmethod
    def _request(
        host: str,
        method: str,
        path: str,
        body: bytes | BinaryIO | None = None,
        *,
        headers: dict[str, str],
    ) -> tuple[int, str | None, bytes]:
        # HTTPSConnection does not follow redirects. Never forward an OAuth
        # credential to a host supplied in a redirect or upload response.
        with closing(HTTPSConnection(host, timeout=30)) as connection:
            try:
                connection.request(method, path, body, headers)
                with connection.getresponse() as response:
                    payload = response.read(64 * 1024 + 1)
                    if len(payload) > 64 * 1024:
                        raise OSError("Google Drive response exceeded the limit.")
                    status, location = response.status, response.getheader("Location")
            except (HTTPException, OSError):
                raise OSError("Google Drive request failed.") from None
        if status == 401:
            raise DriveAuthorizationError("Google Drive authorization failed.")
        if status in {400, 403}:
            DriveTarget._check_authorization_error(host, payload)
        return status, location, payload

    @staticmethod
    def _check_authorization_error(host: str, payload: bytes) -> None:
        try:
            error = DriveTarget._json(payload).get("error")
        except OSError:
            return
        if host == "oauth2.googleapis.com" and isinstance(error, str):
            denied = error in {
                "access_denied",
                "admin_policy_enforced",
                "invalid_client",
                "invalid_grant",
                "invalid_scope",
                "unauthorized_client",
            }
        elif host == DRIVE_HOST and isinstance(error, dict):
            errors = error.get("errors")
            denied = isinstance(errors, list) and any(
                isinstance(item, dict)
                and item.get("reason")
                in (
                    "appNotAuthorizedToFile",
                    "insufficientFilePermissions",
                    "insufficientPermissions",
                )
                for item in errors
            )
        else:
            denied = False
        if denied:
            raise DriveAuthorizationError("Google Drive authorization failed.")

    @staticmethod
    def _json(payload: bytes) -> dict[str, object]:
        try:
            result = json.loads(payload)
        except (ValueError, RecursionError):
            raise OSError("Google Drive returned an invalid response.") from None
        if not isinstance(result, dict):
            raise OSError("Google Drive returned an invalid response.")
        return result

    def _authorization(self) -> dict[str, str]:
        if self.token is None:
            form = {
                "grant_type": "refresh_token",
                "client_id": self.config.client_id,
                "refresh_token": self.config.refresh_token.get_secret_value(),
            }
            if self.config.client_secret is not None:
                form["client_secret"] = self.config.client_secret.get_secret_value()
            status, _, payload = self._request(
                "oauth2.googleapis.com",
                "POST",
                "/token",
                urlencode(form).encode(),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            token = self._json(payload).get("access_token") if status == 200 else None
            if not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,8192}", token):
                raise OSError("Could not refresh the Google Drive access token.")
            self.token = token
        return {"Authorization": f"Bearer {self.token}"}

    def allocate(self) -> str:
        status, _, payload = self._request(
            DRIVE_HOST,
            "GET",
            f"{DRIVE_FILES}/generateIds?count=1&space=drive",
            headers=self._authorization(),
        )
        ids = self._json(payload).get("ids") if status == 200 else None
        if (
            not isinstance(ids, list)
            or len(ids) != 1
            or not isinstance(ids[0], str)
            or not re.fullmatch(DRIVE_ID, ids[0])
        ):
            raise OSError("Could not allocate a Google Drive file ID.")
        return ids[0]

    def _file_path(self) -> str:
        if self.file_id is None or not re.fullmatch(DRIVE_ID, self.file_id):
            raise OSError("Invalid Google Drive file ID.")
        return f"{DRIVE_FILES}/{self.file_id}"

    def _metadata(self, filename: str) -> dict[str, object] | None:
        status, _, payload = self._request(
            DRIVE_HOST,
            "GET",
            f"{self._file_path()}?fields={DRIVE_FIELDS}",
            headers=self._authorization(),
        )
        if status == 404:
            return None
        if status != 200:
            raise OSError("Could not read Google Drive backup metadata.")
        metadata = self._json(payload)
        if (
            metadata.get("name") != filename
            or metadata.get("parents") != [self.config.folder_id]
            or metadata.get("appProperties") != {"lpanelArchive": filename}
        ):
            raise OSError("Google Drive backup identity could not be verified.")
        return metadata

    def upload(
        self,
        source: BinaryIO,
        filename: str,
        size: int,
        *,
        verify_existing: bool = False,
    ) -> None:
        metadata = self._metadata(filename)
        if metadata is None:
            self._create(source, filename, size)
            metadata = self._metadata(filename)
        source.seek(0)
        if (
            metadata is None
            or metadata.get("trashed") is not False
            or metadata.get("size") != str(size)
            or metadata.get("sha256Checksum") != archive_digest(source)
        ):
            raise OSError("Google Drive backup contents differ from the local archive.")

    def _create(self, source: BinaryIO, filename: str, size: int) -> None:
        headers = self._authorization()
        status, location, _ = self._request(
            DRIVE_HOST,
            "POST",
            f"/upload{DRIVE_FILES}?uploadType=resumable",
            json.dumps(
                {
                    "id": self.file_id,
                    "name": filename,
                    "parents": [self.config.folder_id],
                    "appProperties": {"lpanelArchive": filename},
                }
            ).encode(),
            headers={
                **headers,
                "Content-Type": "application/json; charset=UTF-8",
                "X-Upload-Content-Type": "application/gzip",
                "X-Upload-Content-Length": str(size),
            },
        )
        if status == 409:
            return  # An earlier attempt may have published the same ID.
        try:
            url = urlsplit(location or "")
        except ValueError:
            raise OSError("Invalid Google Drive upload location.") from None
        if (
            status != 200
            or url.scheme != "https"
            or url.netloc != DRIVE_HOST
            or url.path != f"/upload{DRIVE_FILES}"
            or not url.query
            or url.fragment
        ):
            raise OSError("Could not start the Google Drive upload.")
        status, _, _ = self._request(
            DRIVE_HOST,
            "PUT",
            f"{url.path}?{url.query}",
            source,
            headers={
                **headers,
                "Content-Type": "application/gzip",
                "Content-Length": str(size),
            },
        )
        if status not in {200, 201, 409}:
            raise OSError("Could not upload the Google Drive backup.")

    def delete(self, filename: str) -> None:
        if self._metadata(filename) is None:
            return
        status, _, _ = self._request(
            DRIVE_HOST,
            "DELETE",
            self._file_path(),
            headers=self._authorization(),
        )
        if status not in {204, 404}:
            raise OSError("Could not delete the Google Drive backup.")


def remote_target(config: TargetConfig, file_id: str | None = None) -> RemoteTarget:
    if isinstance(config, S3Config):
        return S3Target(config)
    if isinstance(config, SftpConfig):
        return SftpTarget(config)
    if isinstance(config, FtpConfig):
        return FtpTarget(config)
    return DriveTarget(config, file_id)


def _run_from_parent() -> None:
    fd, name, size, mode = sys.argv[1:5]
    file_id = sys.argv[5] if len(sys.argv) == 6 else None
    config = target_config.validate_json(sys.stdin.buffer.read(32 * 1024))
    if mode == "allocate" and isinstance(config, DriveConfig):
        print(DriveTarget(config).allocate())
        return
    if not re.fullmatch(r"[1-9][0-9]{0,18}-[a-f0-9]{32}\.tar\.gz", name):
        raise ValueError("Invalid remote backup filename.")
    if mode == "delete" and isinstance(config, (FtpConfig, DriveConfig)):
        if isinstance(config, FtpConfig):
            FtpTarget(config).delete(name)
        elif file_id is not None:
            DriveTarget(config, file_id).delete(name)
        return
    if mode not in {"upload", "verify-existing"}:
        raise ValueError("Invalid remote backup operation.")
    with os.fdopen(int(fd), "rb") as source:
        remote_target(config, file_id).upload(
            source, name, int(size), verify_existing=mode == "verify-existing"
        )


if __name__ == "__main__":
    try:
        _run_from_parent()
    except DriveAuthorizationError:
        sys.exit(DRIVE_AUTHORIZATION_EXIT)
