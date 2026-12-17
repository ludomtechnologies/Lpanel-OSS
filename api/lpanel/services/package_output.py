from typing import Annotated, Literal

from pydantic import BaseModel, Field, ValidationError

from lpanel.agent import AgentClient, AgentError
from lpanel.models import Job

KINDS = {"php.manage", "runtime.install", "dns.configure"}


class PackageLine(BaseModel):
    kind: Literal["phase", "command", "output"]
    text: Annotated[str, Field(max_length=2048)]


class PackageOutput(BaseModel):
    lines: Annotated[list[PackageLine], Field(max_length=5000)]
    trimmed: Annotated[int, Field(ge=0)]


async def read(agent: AgentClient, job: Job) -> PackageOutput:
    try:
        result = await agent.call(
            "package.output", {"job_id": str(job.id)}, response_timeout=3
        )
        output = PackageOutput.model_validate(result)
        if sum(len(line.text.encode("utf-8")) for line in output.lines) <= 256 * 1024:
            return output
    except (AgentError, ValidationError, UnicodeError):
        pass
    return PackageOutput(lines=[], trimmed=0)
