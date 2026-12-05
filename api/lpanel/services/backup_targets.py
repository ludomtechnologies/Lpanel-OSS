from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import posixpath
import shutil
import sys
from contextlib import closing
from stat import S_ISDIR, S_ISREG
from typing import Annotated, BinaryIO, Literal, Protocol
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


TargetConfig = Annotated[S3Config | SftpConfig, Field(discriminator="kind")]
TargetLocation = Annotated[S3Location | SftpLocation, Field(discriminator="kind")]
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


def location(config: TargetConfig) -> TargetLocation:
    if isinstance(config, S3Config):
        return S3Location.model_validate(
            config.model_dump(exclude={"access_key", "secret_key"})
        )
    return SftpLocation.model_validate(config.model_dump(exclude={"password"}))


class RemoteTarget(Protocol):
    def upload(
        self,
        source: BinaryIO,
        filename: str,
        size: int,
        *,
        verify_existing: bool = False,
    ) -> None: ...


class S3Target:
    def __init__(self, config: S3Config) -> None:
        self.config = config

    @staticmethod
    def _archive_digest(source: BinaryIO) -> str:
        digest = hashlib.sha256()
        while chunk := source.read(256 * 1024):
            digest.update(chunk)
        return digest.hexdigest()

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
        digest = self._archive_digest(source)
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
            if (
                response["ContentLength"] != size
                or self._archive_digest(body) != digest
            ):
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


def remote_target(config: TargetConfig) -> RemoteTarget:
    return S3Target(config) if isinstance(config, S3Config) else SftpTarget(config)


def _upload_from_parent() -> None:
    fd, name, size, mode = sys.argv[1:]
    if mode not in {"upload", "verify-existing"}:
        raise ValueError("Invalid remote upload mode.")
    with os.fdopen(int(fd), "rb") as source:
        config = target_config.validate_json(sys.stdin.buffer.read(16 * 1024))
        remote_target(config).upload(
            source, name, int(size), verify_existing=mode == "verify-existing"
        )


if __name__ == "__main__":
    _upload_from_parent()
