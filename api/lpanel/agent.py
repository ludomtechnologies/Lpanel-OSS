import asyncio
import json
from collections.abc import Mapping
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
        AgentConfigTestFailedError,
        AgentCommandFailedError,
        AgentInternalError,
    )
}


class AgentClient:
    """Send one RPC per Unix connection to the configured local agent."""

    def __init__(self, socket_path: Path, *, timeout: float = 35.0) -> None:
        # Connection retries and the RPC each get a full timeout. The RPC budget
        # allows time for socket I/O in addition to the agent's 30-second budget.
        self.socket_path = socket_path
        self.timeout = timeout

    async def call(
        self,
        op: str,
        params: Mapping[str, JsonValue] | None = None,
        *,
        response_timeout: float | None = None,
    ) -> JsonValue:
        """Call the agent, marking failures that occurred before sending any bytes."""
        request_id = uuid4().hex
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
                async with asyncio.timeout(
                    self.timeout if response_timeout is None else response_timeout
                ):
                    writer.write(request + b"\n")
                    await writer.drain()
                    response = await reader.readuntil(b"\n")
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

        return _decode_response(response, request_id)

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


def _decode_response(line: bytes, request_id: str) -> JsonValue:
    try:
        response = json.loads(line.decode("utf-8"), parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise AgentProtocolError("Agent response is invalid JSON.") from None

    if not isinstance(response, dict):
        raise AgentProtocolError("Agent response must be a JSON object.")
    if response.get("id") != request_id:
        raise AgentProtocolError("Agent response ID does not match the request.")
    if response.get("ok") is True and response.keys() == {"id", "ok", "result"}:
        return cast(JsonValue, response["result"])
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
