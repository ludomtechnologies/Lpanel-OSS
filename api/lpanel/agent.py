import asyncio
import json
from collections.abc import AsyncIterable, Awaitable, Callable, Mapping
from pathlib import Path
from typing import Never, cast
from uuid import uuid4

from pydantic import JsonValue

# The Rust agent's limit excludes the newline. Replies can exceed the request
# limit, for example when previewing a rebuild of a chunked configuration.
_MAX_REQUEST_BYTES = 1024 * 1024
_MAX_RESPONSE_BYTES = 64 * 1024 * 1024
_CONNECT_RETRY_INTERVAL = 0.05
BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
_OPERATION_TIMEOUTS = {
    "tools.ensure": 180.0,
    "appinstall.run": 245.0,
    "appinstall.update": 430.0,
    "wordpress.inspect": 45.0,
    "wordpress.manage": 210.0,
    "appinstall.set_queue_worker": 180.0,
    "runtime.manage": 125.0,
    "ftp.manage": 185.0,
    "ftp.configure": 700.0,
    "webmail.configure": 700.0,
    "git.repository": 65.0,
    "account.suspend": 180.0,
    "account.sync_quota": 50.0,
    "account.sync_quota_batch": 50.0,
    "account.unsuspend": 180.0,
    "account.delete": 180.0,
    "account.finalize_bandwidth": 45.0,
    "site.delete": 180.0,
    "site.copy": 310.0,
    "site.set_php": 180.0,
    "php.enable_source": 610.0,
    "php.install": 610.0,
    "waf.enable": 610.0,
    "php.remove": 610.0,
    "mail.relay": 45.0,
    "mail.apply": 180.0,
    "mail.configure_spam": 610.0,
    "mail.reconcile": 180.0,
}
_LARAVEL_INSTALL_TIMEOUT = 515.0
_LARAVEL_UPDATE_TIMEOUT = 620.0
_MAX_APP_PROGRESS = 35
_UNFRAMED_VALIDATION = {
    "invalid request envelope",
    "request line exceeds 1 MiB",
    "request line must end with a newline",
}


class AgentError(Exception):
    code: str

    def __init__(self, message: str, *, before_dispatch: bool = False) -> None:
        super().__init__(message)
        self.message = message
        self.before_dispatch = before_dispatch


class AgentValidationError(AgentError):
    code = "validation"


class AgentNotFoundError(AgentError):
    code = "not_found"


class AgentConflictError(AgentError):
    code = "conflict"


class AgentAccountDeleteRefusedError(AgentConflictError):
    code = "account_delete_refused"


class AgentBandwidthDrainPendingError(AgentError):
    code = "bandwidth_drain_pending"


class AgentConfigTestFailedError(AgentError):
    code = "config_test_failed"


class AgentCommandFailedError(AgentError):
    code = "command_failed"


class AgentInternalError(AgentError):
    code = "internal"


class AgentConnectionError(AgentError):
    code = "connection"


class AgentTimeoutError(AgentError):
    code = "timeout"


class AgentProtocolError(AgentError):
    code = "protocol"


_ERROR_TYPES: dict[str, type[AgentError]] = {
    error.code: error
    for error in (
        AgentValidationError,
        AgentNotFoundError,
        AgentConflictError,
        AgentAccountDeleteRefusedError,
        AgentBandwidthDrainPendingError,
        AgentConfigTestFailedError,
        AgentCommandFailedError,
        AgentInternalError,
    )
}


class AgentClient:
    """Send one RPC per Unix connection to the configured local agent."""

    def __init__(self, socket_path: Path, *, timeout: float | None = None) -> None:
        # Connection retries and the RPC each get a full timeout. The RPC budget
        # allows time for socket I/O in addition to the agent's 30-second budget.
        self.socket_path = socket_path
        self.timeout = 35.0 if timeout is None else timeout
        self._rpc_timeout_override = timeout

    async def call(
        self,
        op: str,
        params: Mapping[str, JsonValue] | None = None,
        *,
        response_timeout: float | None = None,
        stdin: str | None = None,
        on_progress: Callable[[int, str], Awaitable[None]] | None = None,
        file_chunks: AsyncIterable[bytes] | None = None,
        authorize_dns: Callable[[str], bool] | None = None,
        git_data: bytes | None = None,
        package_job_id: int | None = None,
    ) -> JsonValue:
        """Call the agent. After a transport failure, the operation may have run."""
        streaming = op == "appinstall.run"
        file_operation = op in {"files.manage", "files.upload"}
        git_operation = op == "git.repository"
        if git_operation != (git_data is not None):
            raise AgentValidationError("Git operations require Git transfer framing.")
        if (op == "files.upload") != (file_chunks is not None):
            raise AgentValidationError("Only files.upload accepts file data.")
        password = _appinstall_password(stdin) if streaming else b""
        if not streaming and (stdin is not None or on_progress is not None):
            raise AgentValidationError("This agent operation accepts only JSON.")
        if (op == "dns.apply") != (authorize_dns is not None):
            raise AgentValidationError(
                "DNS apply requires a publication authorization."
            )
        rpc_timeout = (
            response_timeout
            if response_timeout is not None
            else self._rpc_timeout_override
        )
        if rpc_timeout is None:
            rpc_timeout = _OPERATION_TIMEOUTS.get(op, self.timeout)
            if params is not None and params.get("app") == "laravel":
                if streaming:
                    rpc_timeout = _LARAVEL_INSTALL_TIMEOUT
                elif op == "appinstall.update":
                    rpc_timeout = _LARAVEL_UPDATE_TIMEOUT

        request_id = (
            uuid4().hex if package_job_id is None else f"package-{package_job_id}"
        )
        try:
            request = json.dumps(
                {"id": request_id, "op": op, "params": dict(params or {})},
                allow_nan=False,
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            raise AgentValidationError(
                "Agent request must be valid JSON.", before_dispatch=True
            ) from None
        if len(request) > _MAX_REQUEST_BYTES:
            raise AgentValidationError(
                "Agent request line exceeds 1 MiB.", before_dispatch=True
            )

        try:
            async with asyncio.timeout(self.timeout):
                reader, writer = await self._connect()
        except TimeoutError:
            raise AgentTimeoutError(
                "Agent call timed out.", before_dispatch=True
            ) from None
        except OSError as exc:
            raise AgentConnectionError(
                "Agent socket I/O failed.", before_dispatch=True
            ) from exc

        try:
            try:
                async with asyncio.timeout(rpc_timeout):
                    writer.write(request + b"\n")
                    if streaming:
                        writer.write(password + b"\n")
                    await writer.drain()
                    if file_operation or git_operation:
                        try:
                            ready = _decode_response(
                                _decode_frame(await reader.readuntil(b"\n"), request_id)
                            )
                        except AgentError as error:
                            if git_operation:
                                error.before_dispatch = True
                            raise
                        if ready != {"ready": True}:
                            raise AgentProtocolError(
                                "Agent did not accept the transfer."
                            )
                        writer.write(b"\x01")
                        if file_chunks is not None:
                            async for chunk in file_chunks:
                                writer.write(chunk)
                                await writer.drain()
                        if git_data:
                            writer.write(git_data)
                        writer.write(b"\x01")
                        await writer.drain()
                        writer.write_eof()
                    elif authorize_dns is not None:
                        frame = _decode_frame(await reader.readuntil(b"\n"), request_id)
                        generation = frame.get("generation")
                        if (
                            frame.keys() != {"id", "event", "generation"}
                            or frame["event"] != "dns_authorize"
                            or not isinstance(generation, str)
                            or len(generation) != 64
                            or any(
                                char not in "0123456789abcdef" for char in generation
                            )
                        ):
                            _decode_response(frame)
                            raise AgentProtocolError(
                                "Missing DNS publication authorization."
                            )
                        if not authorize_dns(generation):
                            raise AgentConflictError(
                                "DNS publication ownership changed."
                            )
                        writer.write(json.dumps(generation).encode("ascii") + b"\n")
                        await writer.drain()
                    for _ in range(_MAX_APP_PROGRESS + 1):
                        line = await reader.readuntil(b"\n")
                        response = _decode_frame(line, request_id)
                        if not streaming or "event" not in response:
                            return _decode_response(response)
                        step, kind = _decode_progress(response)
                        if on_progress is not None:
                            await on_progress(step, kind)
                    raise AgentProtocolError("Agent sent too many progress events.")
            finally:
                # On timeout or cancellation, discard any unsent request bytes.
                writer.transport.abort()
        except TimeoutError:
            raise AgentTimeoutError("Agent call timed out.") from None
        except asyncio.LimitOverrunError:
            raise AgentProtocolError("Agent response exceeds 64 MiB.") from None
        except asyncio.IncompleteReadError as exc:
            if exc.partial:
                raise AgentProtocolError(
                    "Agent response is missing its newline."
                ) from None
            raise AgentConnectionError(
                "Agent closed the connection without a response."
            ) from None
        except OSError as exc:
            raise AgentConnectionError("Agent socket I/O failed.") from exc

    async def _connect(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        while True:
            try:
                return await asyncio.open_unix_connection(
                    self.socket_path, limit=_MAX_RESPONSE_BYTES
                )
            except (FileNotFoundError, ConnectionRefusedError, PermissionError):
                # Startup can leave the path absent, stale, or awaiting chmod.
                await asyncio.sleep(_CONNECT_RETRY_INTERVAL)


def _reject_constant(constant: str) -> Never:
    raise ValueError(f"Invalid JSON constant {constant}")


def _appinstall_password(stdin: str | None) -> bytes:
    try:
        password = stdin.encode("utf-8") if stdin is not None else b""
    except UnicodeError:
        password = b""
    if not 12 <= len(password) <= 128 or any(
        ord(char) < 32 or 127 <= ord(char) <= 159 for char in stdin or ""
    ):
        raise AgentValidationError("Invalid appinstall.run password.")
    return password


def _decode_frame(line: bytes, request_id: str) -> dict[str, JsonValue]:
    try:
        response = json.loads(line.decode("utf-8"), parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise AgentProtocolError("Agent response is invalid JSON.") from None

    if not isinstance(response, dict):
        raise AgentProtocolError("Agent response must be a JSON object.")
    if response.get("id") != request_id:
        if (
            response.keys() == {"id", "ok", "error"}
            and response["id"] is None
            and response["ok"] is False
            and isinstance(error := response["error"], dict)
            and error.keys() == {"code", "message"}
            and isinstance(message := error["message"], str)
        ):
            if error["code"] == "validation" and message in _UNFRAMED_VALIDATION:
                raise AgentValidationError(message, before_dispatch=True)
            if error["code"] == "internal" and message == "request timed out":
                raise AgentInternalError(message, before_dispatch=True)
        raise AgentProtocolError("Agent response ID does not match the request.")
    return cast(dict[str, JsonValue], response)


def _decode_progress(response: dict[str, JsonValue]) -> tuple[int, str]:
    step, kind = response.get("step"), response.get("kind")
    if (
        response.keys() == {"id", "event", "step", "kind"}
        and response["event"] == "progress"
        and isinstance(step, int)
        and not isinstance(step, bool)
        and 0 <= step <= 32
        and isinstance(kind, str)
    ):
        return step, kind
    raise AgentProtocolError("Agent returned an invalid progress event.")


def _decode_response(response: dict[str, JsonValue]) -> JsonValue:
    if response.get("ok") is True and response.keys() == {"id", "ok", "result"}:
        return response["result"]
    if response.get("ok") is False and response.keys() == {"id", "ok", "error"}:
        error = response["error"]
        if isinstance(error, dict) and error.keys() == {"code", "message"}:
            code, message = error["code"], error["message"]
            if isinstance(code, str) and isinstance(message, str):
                error_type = _ERROR_TYPES.get(code)
                if error_type is None:
                    raise AgentProtocolError("Agent returned an unknown error code.")
                raise error_type(message)
    raise AgentProtocolError("Agent response has an invalid envelope.")
