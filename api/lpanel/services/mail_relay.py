from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr

from lpanel.agent import AgentClient


class RelayView(BaseModel):
    host: str | None
    port: int
    username: str | None
    password_set: bool
    enabled: bool
    unmanaged_relay_detected: bool


class RelaySettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=587, ge=1, le=65535, strict=True)
    username: str = Field(min_length=1, max_length=512)
    password: SecretStr | None = Field(default=None, min_length=1, max_length=512)
    adopt_existing: bool = False


class RelayTest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    to: str = Field(min_length=1, max_length=254)


class RelayDelivery(BaseModel):
    queue_id: str | None
    status: Literal["pending", "sent", "deferred", "bounced"]
    dsn: str | None


async def show(agent: AgentClient) -> RelayView:
    return RelayView.model_validate(await agent.call("mail.relay", {"action": "show"}))


async def save(agent: AgentClient, settings: RelaySettings) -> RelayView:
    return RelayView.model_validate(
        await agent.call(
            "mail.relay",
            {
                "action": "set",
                "host": settings.host,
                "port": settings.port,
                "username": settings.username,
                "password": settings.password.get_secret_value()
                if settings.password is not None
                else None,
                "adopt_existing": settings.adopt_existing,
            },
        )
    )


async def disable(agent: AgentClient) -> RelayView:
    return RelayView.model_validate(
        await agent.call("mail.relay", {"action": "disable"})
    )


async def test(agent: AgentClient, to: str) -> RelayDelivery:
    return RelayDelivery.model_validate(
        await agent.call("mail.relay", {"action": "test", "to": to})
    )
