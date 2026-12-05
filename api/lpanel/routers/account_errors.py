from collections.abc import Iterator
from contextlib import contextmanager

from fastapi import HTTPException

from lpanel.agent import (
    AgentBandwidthDrainPendingError,
    AgentConflictError,
    AgentConnectionError,
    AgentError,
    AgentNotFoundError,
    AgentTimeoutError,
    AgentValidationError,
)
from lpanel.services import accounts


@contextmanager
def account_errors() -> Iterator[None]:
    try:
        yield
    except (accounts.AccountNotFound, AgentNotFoundError) as error:
        raise HTTPException(404, str(error)) from None
    except (accounts.AccountConflict, AgentConflictError) as error:
        raise HTTPException(409, str(error)) from None
    except (accounts.AccountValidationError, AgentValidationError) as error:
        raise HTTPException(422, str(error)) from None
    except AgentConnectionError:
        raise HTTPException(503, "The agent is unavailable.") from None
    except AgentBandwidthDrainPendingError as error:
        raise HTTPException(503, str(error), headers={"Retry-After": "1"}) from None
    except AgentTimeoutError:
        raise HTTPException(504, "The agent call timed out.") from None
    except AgentError:
        raise HTTPException(
            502, "The agent could not complete the account operation."
        ) from None
