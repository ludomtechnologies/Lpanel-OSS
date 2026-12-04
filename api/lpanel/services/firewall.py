from ipaddress import IPv6Address, ip_address, ip_network
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StringConstraints,
)

from lpanel.agent import AgentClient
from lpanel.services.system import call_agent


def host_ip(value: str) -> str:
    address = ip_address(value)
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if (
        "%" in value
        or address.is_unspecified
        or address.is_multicast
        or str(address) == "255.255.255.255"
    ):
        raise ValueError("Expected a unicast IP address.")
    return str(address)


def network(value: str) -> str:
    if "%" in value:
        raise ValueError("Expected an IPv4 or IPv6 address or CIDR.")
    address, slash, prefix = value.partition("/")
    host = ip_address(address)
    if not slash:
        if isinstance(host, IPv6Address) and host.ipv4_mapped is not None:
            return str(host.ipv4_mapped)
        return str(host)
    if not prefix.isascii() or not prefix.isdecimal():
        raise ValueError("Use a numeric CIDR prefix length.")
    length = int(prefix)
    if isinstance(host, IPv6Address) and host.ipv4_mapped is not None:
        host, length = host.ipv4_mapped, length - 96
    return str(ip_network((host, length), strict=False))


HostIP = Annotated[str, StringConstraints(max_length=45), AfterValidator(host_ip)]
Network = Annotated[str, StringConstraints(max_length=49), AfterValidator(network)]
Revision = Annotated[int, Field(strict=True, ge=0, le=2**32 - 1)]
Port = Annotated[int, Field(strict=True, ge=1, le=65535)]


class FirewallPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: StrictBool
    default_drop: StrictBool
    tcp_ports: list[Port] = Field(max_length=64)
    allow: list[Network] = Field(max_length=128)
    deny: list[Network] = Field(max_length=128)
    brute_force: StrictBool


class FirewallDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revision: Revision


class FirewallStage(FirewallDecision):
    policy: FirewallPolicy


class FirewallUnban(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ip: HostIP


class FirewallPending(BaseModel):
    policy: FirewallPolicy
    protected_ip: HostIP | None
    expires_at: int
    remaining_seconds: int


class FirewallBan(BaseModel):
    ip: HostIP
    source: Literal["ssh", "nginx", "postfix", "dovecot", "panel"]
    expires_at: int


class FirewallStatus(BaseModel):
    policy: FirewallPolicy
    revision: Revision
    protected_ip: HostIP | None
    pending: FirewallPending | None
    bans: list[FirewallBan]


async def status(agent: AgentClient) -> FirewallStatus:
    return await call_agent(agent, "firewall.status", FirewallStatus)


async def stage(
    agent: AgentClient, data: FirewallStage, client_ip: str, ingress_ip: str
) -> FirewallStatus:
    return await call_agent(
        agent,
        "firewall.stage",
        FirewallStatus,
        {
            **data.model_dump(mode="json"),
            "access": {"client_ip": client_ip, "ingress_ip": ingress_ip},
        },
    )


async def decide(
    agent: AgentClient,
    action: Literal["confirm", "cancel"],
    revision: int,
    client_ip: str,
    ingress_ip: str,
) -> FirewallStatus:
    return await call_agent(
        agent,
        f"firewall.{action}",
        FirewallStatus,
        {
            "revision": revision,
            "access": {"client_ip": client_ip, "ingress_ip": ingress_ip},
        },
    )


async def unban(agent: AgentClient, ip: str) -> FirewallStatus:
    return await call_agent(agent, "firewall.unban", FirewallStatus, {"ip": ip})
