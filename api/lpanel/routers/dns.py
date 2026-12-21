import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import BaseModel

from lpanel.agent import (
    AgentConnectionError,
    AgentError,
    AgentTimeoutError,
    AgentValidationError,
)
from lpanel.models import User
from lpanel.routers.dependencies import (
    Agent,
    Authenticated,
    Client,
    Db,
    LicenseRestrictionResponse,
    client_ip,
    get_settings,
    require_admin,
    require_license_active,
)
from lpanel.services import dns, dns_settings, dns_setup
from lpanel.services.client_budgets import RateLimited
from lpanel.services.dns_cluster import ClusterConfiguration
from lpanel.site_names import domain_key

admin_router = APIRouter(prefix="/dns")
client_router = APIRouter(prefix="/dns")
DnsDomain = Annotated[str, Path(min_length=3, max_length=253)]


class DnsZonePage(BaseModel):
    items: list[dns.DnsZoneSummary]
    next_after: str | None


@contextmanager
def dns_errors() -> Iterator[None]:
    try:
        yield
    except (
        dns_settings.DnsSettingsUnavailable,
        dns.DnsUnavailable,
        ClusterConfiguration,
    ) as error:
        raise HTTPException(503, str(error)) from None
    except dns.ZoneMissing as error:
        raise HTTPException(404, str(error)) from None
    except dns.ZoneConflict as error:
        raise HTTPException(409, str(error)) from None
    except RateLimited as error:
        raise HTTPException(
            429, str(error), headers={"Retry-After": str(error.retry_after)}
        ) from None
    except AgentValidationError as error:
        raise HTTPException(422, str(error)) from None
    except (AgentConnectionError, AgentTimeoutError):
        raise HTTPException(503, "DNS validation is temporarily unavailable.") from None
    except AgentError:
        raise HTTPException(
            502, "The agent could not validate the DNS records."
        ) from None


def canonical_domain(value: str) -> str:
    try:
        return domain_key(value)
    except ValueError:
        raise dns.ZoneMissing("DNS zone not found.") from None


@admin_router.get("/status")
def dns_status(request: Request, db: Db, agent: Agent) -> dns_setup.DnsSetupStatus:
    with dns_errors():
        return dns_setup.status(get_settings(request), db, agent)


@admin_router.post("/enable", status_code=202)
def enable_dns(
    data: dns_setup.EnableDns, request: Request, db: Db, session: Authenticated
) -> dns_setup.Accepted:
    with dns_errors():
        try:
            return dns_setup.queue(
                db, get_settings(request), data, session[1].id, client_ip(request)
            )
        except dns.DnsUnavailable as error:
            raise HTTPException(422, str(error)) from None


@admin_router.post("/disable", status_code=202)
def disable_dns(request: Request, db: Db, session: Authenticated) -> dns_setup.Accepted:
    with dns_errors():
        return dns_setup.queue(
            db, get_settings(request), None, session[1].id, client_ip(request)
        )


@admin_router.get("/zones")
def list_dns_zones(
    request: Request, db: Db, after: Annotated[str | None, Query(max_length=253)] = None
) -> DnsZonePage:
    with dns_errors():
        dns.require_enabled(dns_settings.live(get_settings(request)))
        rows = dns.admin_zones(db, canonical_domain(after) if after else None)
        return DnsZonePage(
            items=[dns.summarize(row) for row in rows[:50]],
            next_after=rows[49].domain if len(rows) > 50 else None,
        )


@admin_router.get("/zones/{domain}")
def get_dns_zone(domain: DnsDomain, request: Request, db: Db) -> dns.DnsAdminZoneView:
    with dns_errors():
        settings = dns_settings.live(get_settings(request))
        dns.require_enabled(settings)
        return dns.admin_zone_view(dns.get_zone(db, canonical_domain(domain)), settings)


@admin_router.put("/zones/{domain}/dnssec")
def put_dnssec(
    domain: DnsDomain,
    data: dns.DnssecChange,
    request: Request,
    db: Db,
    user: Annotated[User, Depends(require_admin)],
) -> dns.DnsAdminZoneView:
    with dns_errors():
        settings = dns_settings.live(get_settings(request))
        dns.require_enabled(settings)
        return dns.change_dnssec(
            db, canonical_domain(domain), data, user.id, client_ip(request), settings
        )


@admin_router.get("/template")
def get_dns_template(request: Request, db: Db) -> dns.DnsTemplateView:
    with dns_errors():
        return dns.read_template(db, dns_settings.live(get_settings(request)))


@admin_router.put(
    "/zones/{domain}/import-review", dependencies=[Depends(require_license_active)]
)
def put_import_review(
    domain: DnsDomain,
    data: dns.ImportReview,
    request: Request,
    db: Db,
    agent: Agent,
    user: Annotated[User, Depends(require_admin)],
) -> dns.DnsAdminZoneView:
    with dns_errors():
        return dns.resolve_import_review(
            db,
            agent,
            dns_settings.live(get_settings(request)),
            canonical_domain(domain),
            data,
            user.id,
            client_ip(request),
        )


@admin_router.put("/template")
def put_dns_template(
    data: dns.DnsRecords,
    request: Request,
    db: Db,
    agent: Agent,
    user: Annotated[User, Depends(require_admin)],
) -> dns.DnsTemplateView:
    with dns_errors():
        nameservers = dns.require_enabled(dns_settings.live(get_settings(request)))
        params = dns.zone_params(
            "template.invalid", nameservers, dns.record_json(data.records)
        )
        asyncio.run(agent.call("dns.validate", params))
        return dns.change_template(db, data, nameservers, user.id, client_ip(request))


@client_router.get("/zones")
def list_own_dns_zones(
    request: Request, db: Db, client: Client
) -> list[dns.DnsZoneSummary]:
    with dns_errors():
        dns.require_enabled(dns_settings.live(get_settings(request)))
        return dns.client_zones(db, client.id)


@client_router.get("/zones/{domain}")
def get_own_dns_zone(
    domain: DnsDomain, request: Request, db: Db, client: Client
) -> dns.DnsZoneView:
    with dns_errors():
        settings = dns_settings.live(get_settings(request))
        dns.require_enabled(settings)
        return dns.zone_view(
            dns.get_zone(db, canonical_domain(domain), client.id), settings
        )


@client_router.put(
    "/zones/{domain}", responses={402: {"model": LicenseRestrictionResponse}}
)
def put_own_dns_zone(
    domain: DnsDomain,
    data: dns.DnsChange,
    request: Request,
    db: Db,
    client: Client,
    agent: Agent,
) -> dns.DnsZoneView:
    with dns_errors():
        settings = dns_settings.live(get_settings(request))
        dns.require_enabled(settings)
        name = canonical_domain(domain)
        params = dns.validate_change(db, name, data, client.id, settings)
        asyncio.run(agent.call("dns.validate", params))
        return dns.change_zone(
            db,
            name,
            data,
            client.id,
            client_ip(request),
            settings=settings,
            authorize_add=lambda: require_license_active(request),
        )
