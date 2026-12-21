import asyncio
import json
import logging
from collections import Counter
from collections.abc import Callable, Sequence
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import ip_address
from time import monotonic_ns, time
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, TypeAdapter
from sqlalchemy import String, and_, func, inspect, or_, select, text, type_coerce
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, defer, selectinload
from sqlalchemy.sql import ColumnElement, Select

from lpanel.agent import BOOT_ID_PATH, AgentClient, AgentError
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.models import Account, DnsReplica, DnsZone, Setting, Site
from lpanel.services import client_budgets, dns_cluster, dns_settings
from lpanel.services.audit import audit
from lpanel.site_names import domain_key, pending_names, proper_suffixes, stored_name

logger = logging.getLogger(__name__)
MAX_RECORDS = 100
TEMPLATE_KEY = "dns_zone_template"
DISPATCH_SECONDS = 15
RETRY_SECONDS = 60
MIN_DS_WAIT = 48 * 60 * 60
DNSKEY_CACHE_SECONDS = dns_cluster.DNSKEY_CACHE_SECONDS


class DnsRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=253)
    type: Literal["A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA"]
    ttl: int = Field(strict=True, ge=60, le=86400)
    value: str = Field(max_length=1020)


DEFAULT_SPF = DnsRecord(name="@", type="TXT", ttl=300, value="v=spf1 mx -all")
BUILTIN_SPF_SOURCE = "template-spf"


class DnsRecords(BaseModel):
    model_config = ConfigDict(extra="forbid")

    records: list[DnsRecord] = Field(max_length=MAX_RECORDS)


class ImportReview(DnsRecords):
    site_id: Annotated[int, Field(strict=True, ge=1, le=2**63 - 1)]
    records: list[DnsRecord] = Field(min_length=1, max_length=MAX_RECORDS)


class DnsChange(DnsRecords):
    revision: int = Field(strict=True, ge=1, le=2**53 - 1)


class DnssecEnable(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["enable"]
    revision: int = Field(strict=True, ge=1, le=2**53 - 1)


class DnssecDisable(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["disable"]
    revision: int = Field(strict=True, ge=1, le=2**53 - 1)
    previous_ds_ttl: int = Field(strict=True, ge=0, le=2**31 - 1)


DnssecChange = Annotated[DnssecEnable | DnssecDisable, Field(discriminator="action")]


class DnssecReceipt(BaseModel):
    ds: str = Field(
        pattern=r"^[a-z0-9.-]+\. IN DS [0-9]{1,5} 13 2 [0-9A-F]{64}$", max_length=350
    )
    next_at: int = Field(strict=True, ge=1, le=2**53 - 1)
    rollover_id: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")


class DnssecView(BaseModel):
    available: bool
    enabled: bool
    disable_at: int | None
    ds: str | None
    ds_available_at: int | None
    next_rollover_at: int | None
    failed: bool


class DnsZoneSummary(BaseModel):
    domain: str
    status: Literal["published", "pending", "failed", "withdrawing", "withdrawn"]


class DnsZoneView(DnsZoneSummary):
    nameservers: list[str]
    revision: int
    records: list[DnsRecord]
    dnssec: DnssecView
    record_limit: int = MAX_RECORDS


class DnsReceipt(BaseModel):
    serial: int | None = Field(ge=0, le=2**32 - 1, strict=True)
    dnssec: DnssecReceipt | None = None


class DnsPublished(DnsRecords):
    serial: int
    nameservers: list[str]


class DnsAdminZoneView(DnsZoneView):
    published: DnsPublished | None
    replicas: list[dns_cluster.ReplicaView] = Field(default_factory=list)


class DnsTemplateView(DnsRecords):
    nameservers: list[str]
    record_limit: int = MAX_RECORDS


class DnsUnavailable(ValueError):
    pass


class ZoneMissing(ValueError):
    pass


class ZoneConflict(ValueError):
    pass


RECORDS = TypeAdapter(list[DnsRecord])


def normalize_nameservers(values: Sequence[str]) -> list[str]:
    try:
        names = [domain_key(value.removesuffix(".")) for value in values]
    except ValueError:
        raise DnsUnavailable("Authoritative DNS nameservers are invalid.") from None
    if not 1 <= len(names) <= 8 or len(set(names)) != len(names):
        raise DnsUnavailable("Configure between 1 and 8 distinct DNS nameservers.")
    return names


def nameservers(settings: Settings) -> list[str]:
    return normalize_nameservers(settings.dns_nameservers.split())


def require_enabled(settings: Settings) -> list[str]:
    if not settings.dns_enabled:
        raise DnsUnavailable("Authoritative DNS is disabled on this server.")
    return nameservers(settings)


def publication_members(
    db: Session, settings: Settings, primary: list[str]
) -> dict[str, str] | None:
    try:
        targets = dns_cluster.members(settings, primary)
        dns_cluster.check_members(db, targets)
    except dns_cluster.ClusterConfiguration:
        return None
    return targets


def protected_nameservers(db: Session, settings: Settings) -> list[str]:
    primary = nameservers(settings)
    targets = publication_members(db, settings, primary)
    return [*primary, *(targets or {}).values()]


def read_template(db: Session, settings: Settings) -> DnsTemplateView:
    servers = require_enabled(settings)
    template = db.get(Setting, TEMPLATE_KEY)
    if template is not None:
        return DnsTemplateView(
            records=RECORDS.validate_python(template.value), nameservers=servers
        )

    addresses: dict[int, str] = {}
    for value in (settings.public_ip, settings.dns_ipv4, settings.dns_ipv6):
        try:
            addr = ip_address(value)
        except ValueError:
            continue
        addresses[addr.version] = str(addr)
    records = [
        DnsRecord(name="@", type="A" if version == 4 else "AAAA", ttl=300, value=value)
        for version, value in sorted(addresses.items())
    ]
    if settings.mail_host:
        records.extend(
            (
                DnsRecord(
                    name="@", type="MX", ttl=300, value=f"10 {settings.mail_host}"
                ),
                DEFAULT_SPF.model_copy(),
            )
        )
    records.append(
        DnsRecord(name="@", type="CAA", ttl=300, value="0 issue letsencrypt.org")
    )
    return DnsTemplateView(records=records, nameservers=servers)


def record_json(records: list[DnsRecord]) -> list[JsonValue]:
    return [record.model_dump(mode="json") for record in records]


def sourced_records(zone: DnsZone) -> list[tuple[DnsRecord, str | None]]:
    records = RECORDS.validate_python(zone.records)
    sources = zone.record_sources
    if sources is None or len(sources) != len(records):
        sources = [None] * len(records)
    return list(zip(records, sources, strict=True))


def _template_sources(template: DnsTemplateView, builtin: bool) -> list[str | None]:
    return [
        BUILTIN_SPF_SOURCE if builtin and record == DEFAULT_SPF else "template"
        for record in template.records
    ]


def record_counts(records: Sequence[DnsRecord]) -> Counter[tuple[str, str]]:
    return Counter((record.name.lower(), record.type) for record in records)


def zone_params(
    domain: str, servers: list[str], records: list[JsonValue] | None
) -> dict[str, JsonValue]:
    return {"domain": domain, "nameservers": list(servers), "records": records}


def summarize(zone: DnsZone) -> DnsZoneSummary:
    if zone.retiring:
        status: Literal[
            "published", "pending", "failed", "withdrawing", "withdrawn"
        ] = "withdrawn" if withdrawn(zone) else "withdrawing"
    elif zone.published_revision == zone.revision:
        status = "published"
    else:
        status = "failed" if zone.failed else "pending"
    return DnsZoneSummary(domain=zone.domain, status=status)


def zone_view(zone: DnsZone, settings: Settings) -> DnsZoneView:
    signed = zone.published.get("dnssec") if zone.published else None
    verified = (
        DnssecReceipt.model_validate(signed)
        if signed is not None
        and zone.dnssec_enabled
        and (zone.published_revision == zone.revision or zone.retiring)
        else None
    )
    ready_at = dns_cluster.ds_ready_at(zone, verified.ds) if verified else None
    waiting = ready_at is not None and ready_at > time()
    return DnsZoneView(
        **summarize(zone).model_dump(),
        nameservers=zone.nameservers,
        revision=zone.revision,
        records=RECORDS.validate_python(zone.records),
        dnssec=DnssecView(
            available=settings.dnssec_enabled,
            enabled=zone.dnssec_enabled,
            disable_at=zone.dnssec_disable_at,
            ds=verified.ds
            if verified and ready_at is not None and not waiting
            else None,
            ds_available_at=ready_at if waiting else None,
            next_rollover_at=verified.next_at if verified else None,
            failed=zone.failed
            and (zone.dnssec_enabled or zone.dnssec_disable_at is not None),
        ),
    )


def admin_zone_view(zone: DnsZone, settings: Settings) -> DnsAdminZoneView:
    published = (
        DnsPublished.model_validate(
            {
                field: value
                for field, value in zone.published.items()
                if field in {"serial", "nameservers", "records"}
            }
        )
        if zone.published is not None
        else None
    )
    return DnsAdminZoneView(
        **zone_view(zone, settings).model_dump(),
        published=published,
        replicas=dns_cluster.replica_views(zone, settings),
    )


def admin_zones(db: Session, after: str | None) -> Sequence[DnsZone]:
    query = select(DnsZone).order_by(DnsZone.domain).limit(51)
    if after is not None:
        query = query.where(DnsZone.domain > after)
    return db.scalars(query).all()


def client_zones(db: Session, owner_id: int) -> list[DnsZoneSummary]:
    rows = db.execute(
        select(DnsZone, Site)
        .join(Site, Site.id == DnsZone.site_id)
        .join(Account)
        .where(Account.owner_user_id == owner_id, DnsZone.owner_user_id == owner_id)
        .where(DnsZone.retiring.is_(False))
        .order_by(DnsZone.domain)
    )
    return [
        summarize(zone)
        for zone, site in rows
        if site.account_id == zone.account_id and is_hosted(site, zone.domain)
    ]


def is_hosted(site: Site, name: str) -> bool:
    return site.pending_action != "create" and any(
        stored_name(value) == name
        for value in (site.domain, *site.aliases, *site.pointers)
    )


def withdrawn(zone: DnsZone) -> bool:
    return (
        zone.retiring
        and zone.published_revision == zone.revision
        and zone.published is None
        and not zone.replicas
    )


def requested_names(names: Sequence[str] | set[str]) -> Select[tuple[str]]:
    rows = func.json_each(json.dumps(list(names))).table_valued("value")
    return select(type_coerce(rows.c.value, String))


def reserves_names(
    db: Session,
    names: set[str],
    owner_id: int,
    *,
    account_id: int | None = None,
    site_id: int | None = None,
    retained_names: Sequence[str] = (),
) -> bool:
    # DNS rows outlive sites and aliases. An unverified withdrawal reserves the
    # exact name and prevents a different tenant claiming overlapping authority.
    parents = {parent for name in names for parent in proper_suffixes(name)}
    requested = requested_names(names).subquery()
    name = requested.c.value
    descendants = (
        select(1)
        .select_from(requested)
        .where(func.substr(DnsZone.domain, -(func.length(name) + 1)) == "." + name)
        .correlate(DnsZone)
        .exists()
    )
    exact: ColumnElement[bool] = DnsZone.domain.in_(select(name))
    if site_id is not None:
        exact = and_(
            exact,
            or_(
                DnsZone.site_id != site_id,
                DnsZone.domain.not_in(
                    requested_names([stored_name(n) for n in retained_names])
                ),
            ),
        )
    other_account = (
        DnsZone.account_id != account_id
        if account_id is not None
        else DnsZone.owner_user_id != owner_id
    )
    overlap = and_(
        other_account,
        or_(DnsZone.domain.in_(requested_names(parents)), descendants),
    )
    return (
        db.scalar(
            select(DnsZone.domain)
            .where(
                or_(exact, overlap),
                or_(
                    ~DnsZone.retiring,
                    DnsZone.published_revision != DnsZone.revision,
                    DnsZone.published.is_not(None),
                    DnsZone.replicas.any(),
                ),
            )
            .limit(1)
        )
        is not None
    )


def publication_in_flight(db: Session, names: Sequence[str]) -> bool:
    if not names:
        return False
    return (
        db.scalar(
            select(DnsZone.domain)
            .where(
                DnsZone.domain.in_(requested_names([stored_name(n) for n in names])),
                DnsZone.boot_id == BOOT_ID_PATH.read_text().strip(),
                DnsZone.deadline_ns > monotonic_ns(),
            )
            .limit(1)
        )
        is not None
    )


def get_zone(db: Session, domain: str, owner_id: int | None = None) -> DnsZone:
    zone = db.get(DnsZone, domain, populate_existing=True)
    if zone is None:
        raise ZoneMissing("DNS zone not found.")
    if owner_id is not None:
        site = db.get(Site, zone.site_id, populate_existing=True)
        account = (
            db.get(Account, site.account_id, populate_existing=True)
            if site is not None
            else None
        )
        if (
            zone.owner_user_id != owner_id
            or zone.retiring
            or site is None
            or account is None
            or account.id != zone.account_id
            or account.owner_user_id != owner_id
            or not is_hosted(site, domain)
        ):
            raise ZoneMissing("DNS zone not found.")
    return zone


def validate_change(
    db: Session, domain: str, data: DnsChange, owner_id: int, settings: Settings
) -> dict[str, JsonValue]:
    with write_transaction(db):
        zone = get_zone(db, domain, owner_id)
        if zone.revision != data.revision:
            raise ZoneConflict("The zone changed. Reload it before saving.")
        require_authority(db, zone, settings)
        client_budgets.reserve(db, zone.account_id, "dns")
        return zone_params(domain, zone.nameservers, record_json(data.records))


def change_zone(
    db: Session,
    domain: str,
    data: DnsChange,
    owner_id: int,
    ip: str | None,
    *,
    settings: Settings,
    authorize_add: Callable[[], None],
    actor_id: int | None = None,
    expected_account: int | None = None,
) -> DnsZoneView:
    records = record_json(data.records)
    with write_transaction(db):
        zone = get_zone(db, domain, owner_id)
        if zone.revision != data.revision or (
            expected_account is not None and zone.account_id != expected_account
        ):
            raise ZoneConflict("The zone changed. Reload it before saving.")
        require_authority(db, zone, settings)
        site = db.get(Site, zone.site_id)
        assert site is not None
        account = db.get(Account, site.account_id)
        assert account is not None
        if account.lifecycle_status != "active" or site.pending_action == "delete":
            raise ZoneConflict(
                "This hosting account or site is unavailable for DNS changes."
            )
        if record_counts(data.records) - record_counts(
            RECORDS.validate_python(zone.records)
        ):
            authorize_add()
        if records != zone.records:
            zone.records = records
            enqueue(zone)
        zone.record_sources = [None] * len(records)
        audit(
            db,
            "dns.change",
            f"dns:{domain}",
            user_id=owner_id if actor_id is None else actor_id,
            ip=ip,
        )
        return zone_view(zone, settings)


def change_dnssec(
    db: Session,
    domain: str,
    data: DnssecEnable | DnssecDisable,
    user_id: int,
    ip: str | None,
    settings: Settings,
) -> DnsAdminZoneView:
    with write_transaction(db):
        zone = get_zone(db, domain)
        if data.revision != zone.revision:
            raise ZoneConflict("The zone changed. Reload it before saving.")
        if isinstance(data, DnssecEnable):
            if not settings.dnssec_enabled:
                raise DnsUnavailable("DNSSEC is unavailable on this server.")
            if not settings.dns_cluster_signed and (
                zone.replicas or dns_cluster.members(settings)
            ):
                raise DnsUnavailable(
                    "Configure signed DNS replication before enabling DNSSEC."
                )
            if zone.retiring or zone.published is None or zone.dnssec_enabled:
                raise ZoneConflict("Only a published zone can start DNSSEC signing.")
            require_authority(db, zone, settings)
            zone.dnssec_enabled = True
            zone.dnssec_disable_at = None
        else:
            if not zone.dnssec_enabled:
                raise ZoneConflict("This zone has no DNSSEC signing to disable.")
            # The administrator confirms removal from the registrar. Round the
            # wait up so it never elapses before a full previous DS TTL.
            zone.dnssec_enabled = False
            zone.dnssec_disable_at = (
                int(time()) + 1 + max(MIN_DS_WAIT, data.previous_ds_ttl)
                if zone.dnssec_may_be_signed
                else None
            )
        enqueue(zone)
        audit(
            db,
            f"dns.dnssec_{data.action}",
            f"dns:{domain}",
            user_id=user_id,
            ip=ip,
            details={"disable_at": zone.dnssec_disable_at},
        )
    return admin_zone_view(zone, settings)


def change_template(
    db: Session, data: DnsRecords, servers: list[str], user_id: int, ip: str | None
) -> DnsTemplateView:
    with write_transaction(db):
        db.merge(Setting(key=TEMPLATE_KEY, value=record_json(data.records)))
        audit(db, "dns.template_change", "dns:template", user_id=user_id, ip=ip)
    return DnsTemplateView(records=data.records, nameservers=servers)


def enqueue(zone: DnsZone) -> None:
    zone.revision += 1
    zone.failed = False
    zone.retry_at = 0


@dataclass(frozen=True)
class Host:
    site_id: int
    account_id: int
    owner_id: int


def staged_zones(site: Site) -> list[str]:
    names = (site.pending_operation or {}).get("dns_preflight")
    return (
        [name for name in names if isinstance(name, str)]
        if isinstance(names, list)
        else []
    )


class Authority:
    def __init__(self, db: Session, settings: Settings, servers: list[str]) -> None:
        self.hosts: dict[str, Host] = {}
        self.staged: dict[str, Host] = {}
        self.pending_removals: set[str] = set()
        self.subtrees: dict[str, set[int]] = {}
        self.wildcards: dict[str, set[int]] = {}
        self.trailing_wildcards: set[int] = set()
        self.protected = set(servers)
        self.protected.update(db.scalars(select(DnsReplica.nameserver).distinct()))
        self.protected.update(
            stored_name(name)
            for name in (
                settings.admin_domain,
                settings.panel_domain,
                settings.landing_domain,
                settings.mail_host,
                settings.account_portal_domain,
            )
            if name
        )
        self.protected_parents = {
            parent for name in self.protected for parent in proper_suffixes(name)
        }
        rows = db.execute(select(Site, Account).join(Account).order_by(Site.id))
        for site, account in rows:
            aliases = {stored_name(name) for name in (*site.aliases, *site.pointers)}
            pending = {
                stored_name(name) for name in pending_names(site.pending_operation)
            }
            apex = stored_name(site.domain)
            for name in {apex, *aliases, *pending}:
                self.hold(name, account.id)
            if site.pending_action in ("create", "delete") or account.deletion_pending:
                continue
            if site.pending_action == "set_aliases":
                for name in staged_zones(site):
                    if name not in (site.dns_import_hold or []):
                        self.staged[name] = Host(
                            site.id, account.id, account.owner_user_id
                        )
                if "pointers" not in (site.pending_operation or {}):
                    pending.update(stored_name(name) for name in site.pointers)
                # Keep the committed zones and their records until the edit is
                # confirmed. Pause new publications for names being removed.
                self.pending_removals.update(aliases - pending)
            for name in {apex, *aliases}:
                try:
                    canonical = domain_key(name)
                except ValueError:
                    continue
                if canonical in (site.dns_import_hold or []):
                    continue
                self.hosts.setdefault(
                    canonical, Host(site.id, account.id, account.owner_user_id)
                )

        # Site-backed mail domains are included through their site apex.
        # Include independently stored account mail domains when present.
        if inspect(db.connection()).has_table("mail_domains"):
            for domain, account_id in db.execute(
                text("SELECT domain, account_id FROM mail_domains")
            ):
                self.hold(stored_name(domain), account_id)

    def hold(self, name: str, account_id: int) -> None:
        if name.endswith(".*"):
            # nginx's trailing wildcard can intersect any DNS subtree.
            self.trailing_wildcards.add(account_id)
            return
        if name.startswith(("*.", ".")):
            name = name.removeprefix("*").removeprefix(".")
            self.wildcards.setdefault(name, set()).add(account_id)
        for ancestor in (name, *proper_suffixes(name)):
            self.subtrees.setdefault(ancestor, set()).add(account_id)

    def may_authorize(self, account_id: int, domain: str) -> bool:
        """Whether the account may serve every name in this DNS subtree."""
        ancestors = (domain, *proper_suffixes(domain))
        if domain in self.protected_parents or self.protected.intersection(ancestors):
            return False
        if (self.subtrees.get(domain, set()) | self.trailing_wildcards) - {account_id}:
            return False
        return all(
            not (self.wildcards.get(ancestor, set()) - {account_id})
            for ancestor in ancestors
        )

    def owns_zone(self, zone: DnsZone) -> bool:
        return self.hosts.get(zone.domain) == Host(
            zone.site_id, zone.account_id, zone.owner_user_id
        ) and self.may_authorize(zone.account_id, zone.domain)

    def can_publish(self, zone: DnsZone) -> bool:
        return zone.domain not in self.pending_removals and self.owns_zone(zone)

    def can_publish_staged(self, zone: DnsZone) -> bool:
        return self.staged.get(zone.domain) == Host(
            zone.site_id, zone.account_id, zone.owner_user_id
        ) and self.may_authorize(zone.account_id, zone.domain)


class ZoneSet:
    """Independent zones cannot be nested in the absence of delegation."""

    def __init__(self) -> None:
        self.domains: set[str] = set()
        self.ancestors: set[str] = set()

    def add(self, domain: str) -> None:
        self.domains.add(domain)
        self.ancestors.update(proper_suffixes(domain))

    def overlaps(self, domain: str) -> bool:
        return domain in self.ancestors or any(
            parent in self.domains for parent in proper_suffixes(domain)
        )


def reserved_zones(db: Session) -> ZoneSet:
    zones = ZoneSet()
    for domain in db.scalars(
        select(DnsZone.domain).where(
            or_(
                ~DnsZone.retiring,
                DnsZone.published_revision != DnsZone.revision,
                DnsZone.published.is_not(None),
                DnsZone.replicas.any(),
            )
        )
    ):
        zones.add(domain)
    return zones


def require_authority(db: Session, zone: DnsZone, settings: Settings) -> None:
    authority = Authority(db, settings, protected_nameservers(db, settings))
    if not authority.can_publish(zone) or reserved_zones(db).overlaps(zone.domain):
        raise ZoneConflict("This account cannot currently publish the DNS zone.")


def resolve_import_review(
    db: Session,
    agent: AgentClient,
    settings: Settings,
    domain: str,
    data: ImportReview,
    actor_id: int,
    ip: str,
) -> DnsAdminZoneView:
    require_enabled(settings)
    records = record_json(data.records)
    with db.begin():
        nameservers = read_template(db, settings).nameservers
    asyncio.run(agent.call("dns.validate", zone_params(domain, nameservers, records)))
    with write_transaction(db):
        site = db.get(Site, data.site_id)
        if (
            site is None
            or site.pending_operation is not None
            or domain not in (site.dns_import_hold or [])
            or domain
            not in {
                stored_name(name)
                for name in (site.domain, *site.aliases, *site.pointers)
            }
        ):
            raise ZoneMissing("This site has no pending DNS review for that domain.")
        account = db.get_one(Account, site.account_id)
        if account.lifecycle_status != "active":
            raise ZoneConflict("This hosting account is unavailable for DNS changes.")
        if nameservers != read_template(db, settings).nameservers:
            raise ZoneConflict("The DNS template changed. Review the zone again.")
        authority = Authority(db, settings, protected_nameservers(db, settings))
        if not authority.may_authorize(account.id, domain) or reserved_zones(
            db
        ).overlaps(domain):
            raise ZoneConflict("This account cannot currently publish the DNS zone.")
        zone = db.get(DnsZone, domain)
        if zone is not None and not withdrawn(zone):
            raise ZoneConflict("Wait for the previous DNS zone to be withdrawn.")
        if zone is None:
            zone = DnsZone(domain=domain)
            db.add(zone)
        else:
            zone.retiring = False
            enqueue(zone)
        zone.site_id = site.id
        zone.account_id = account.id
        zone.owner_user_id = account.owner_user_id
        zone.records = records
        zone.nameservers = nameservers
        site.dns_import_hold = [
            name for name in site.dns_import_hold or [] if name != domain
        ] or None
        audit(
            db, "cpanel.dns_review_resolved", f"dns:{domain}", user_id=actor_id, ip=ip
        )
        db.flush()
        return admin_zone_view(zone, settings)


def stage_parked_zones(
    db: Session, settings: Settings, site: Site, account: Account, names: set[str]
) -> list[str]:
    staged = staged_zones(site)
    settings = dns_settings.live(settings)
    if not names or not settings.dns_enabled:
        return staged
    template = read_template(db, settings)
    sources = _template_sources(template, db.get(Setting, TEMPLATE_KEY) is None)
    authority = Authority(db, settings, protected_nameservers(db, settings))
    # Keep the inventory's preference for existing eligible zones and for the
    # parent when neither zone exists yet.
    selected = reserved_zones(db)
    new_names = names - set(staged) - set(site.dns_import_hold or [])
    for name in sorted(
        authority.hosts.keys() | new_names, key=lambda name: (name.count("."), name)
    ):
        host = authority.hosts.get(name)
        owner = account.id if host is None else host.account_id
        try:
            if domain_key(name) != name:
                continue
        except ValueError:
            continue
        if not authority.may_authorize(owner, name) or selected.overlaps(name):
            continue
        selected.add(name)
        if name not in new_names:
            continue
        zone = db.get(DnsZone, name)
        if zone is not None:
            if not withdrawn(zone):
                continue
            # REPLACE the withdrawn inventory with a new hosting identity and
            # revision, retaining no records from the previous owner.
            zone.site_id = site.id
            zone.account_id = account.id
            zone.owner_user_id = account.owner_user_id
            zone.retiring = False
            zone.records = record_json(template.records)
            zone.record_sources = sources.copy()
            zone.nameservers = template.nameservers
            enqueue(zone)
        else:
            db.add(
                DnsZone(
                    domain=name,
                    site_id=site.id,
                    account_id=account.id,
                    owner_user_id=account.owner_user_id,
                    records=record_json(template.records),
                    record_sources=sources.copy(),
                    nameservers=template.nameservers,
                )
            )
        staged.append(name)
    return staged


def retire_staged_zones(db: Session, site: Site) -> None:
    for name in staged_zones(site):
        zone = db.get(DnsZone, name)
        if zone is not None and zone.site_id == site.id:
            if zone.boot_id is None:
                # No publication has ever been dispatched for this zone.
                db.delete(zone)
            elif not zone.retiring:
                zone.retiring = True
                enqueue(zone)


def reconcile_inventory(engine: Engine, settings: Settings) -> None:
    with Session(engine) as db, write_transaction(db):
        template = read_template(db, settings)
        targets = publication_members(db, settings, template.nameservers)
        if targets is None:
            logger.warning(
                "DNS cluster configuration is invalid; membership changes paused"
            )
        authority = Authority(
            db, settings, [*template.nameservers, *(targets or {}).values()]
        )
        existing = {
            zone.domain: zone
            for zone in db.scalars(
                select(DnsZone).options(
                    defer(DnsZone.records), selectinload(DnsZone.replicas)
                )
            )
        }
        selected = ZoneSet()

        def priority(name: str) -> tuple[bool, int, str]:
            zone = existing.get(name)
            # Keep existing eligible zones when adding a new overlapping name.
            return (zone is None or zone.retiring, name.count("."), name)

        for name in sorted(authority.hosts, key=priority):
            host = authority.hosts[name]
            if authority.may_authorize(host.account_id, name) and not selected.overlaps(
                name
            ):
                selected.add(name)

        for zone in existing.values():
            if authority.can_publish_staged(zone):
                # Wait until the site commits before changing this zone's
                # inventory or advertising replicas.
                continue
            for replica in zone.replicas:
                if (
                    targets is not None
                    and replica.node_id not in targets
                    and replica.retry_at > time() + dns_cluster.VERIFY_SECONDS / 2
                ):
                    replica.retry_at = 0
            same_owner = authority.hosts.get(zone.domain) == Host(
                zone.site_id, zone.account_id, zone.owner_user_id
            )
            removed = withdrawn(zone)
            if not same_owner and removed:
                db.delete(zone)
                # A replacement gets its own defaults on the next pass.
                continue
            should_publish = same_owner and zone.domain in selected.domains
            if not should_publish and not zone.retiring:
                zone.retiring = True
                if not zone.dnssec_may_be_signed:
                    zone.dnssec_enabled = False
                enqueue(zone)
            if (
                should_publish
                and targets is not None
                and dns_cluster.reserve_targets(zone, targets)
                and settings.dns_cluster_signed
                and zone.dnssec_may_be_signed
            ):
                # Run the existing signing transaction once to authorize local
                # snapshot export for zones signed before the cluster was enabled.
                enqueue(zone)
            if targets is not None:
                desired = dns_cluster.zone_nameservers(
                    zone, template.nameservers, targets
                )
            else:
                # Pause membership changes, but allow serving receipts to age out.
                desired = dns_cluster.zone_nameservers(
                    zone,
                    template.nameservers,
                    {
                        row.node_id: row.nameserver
                        for row in zone.replicas
                        if row.nameserver in zone.nameservers
                    },
                )
            if should_publish and (
                removed or not zone.retiring and zone.nameservers != desired
            ):
                zone.retiring = False
                zone.nameservers = desired
                enqueue(zone)
        sources = _template_sources(template, db.get(Setting, TEMPLATE_KEY) is None)
        for name in sorted(selected.domains - existing.keys()):
            host = authority.hosts[name]
            db.add(
                DnsZone(
                    domain=name,
                    site_id=host.site_id,
                    account_id=host.account_id,
                    owner_user_id=host.owner_id,
                    records=record_json(template.records),
                    record_sources=sources.copy(),
                    nameservers=template.nameservers,
                )
            )


@dataclass(frozen=True)
class Publication:
    domain: str
    revision: int
    deadline_ns: int
    boot_id: str
    params: dict[str, JsonValue]


def ownership_generation(zone: DnsZone) -> str:
    # Bind an authorization to this hosting identity, desired revision and
    # particular dispatch lease. A subsequent claim always has a new lease.
    return sha256(
        json.dumps(
            [
                zone.domain,
                zone.site_id,
                zone.account_id,
                zone.owner_user_id,
                zone.revision,
                zone.retiring,
                zone.dnssec_enabled,
                zone.dnssec_disable_at,
                zone.boot_id,
                zone.deadline_ns,
            ]
        ).encode()
    ).hexdigest()


def claim(
    engine: Engine, settings: Settings, *, staged_domain: str | None = None
) -> Publication | None:
    boot_id = BOOT_ID_PATH.read_text().strip()
    with Session(engine) as db, write_transaction(db):
        cutoff = monotonic_ns()
        now = time()
        ds_wait_elapsed = DnsZone.dnssec_disable_at <= now
        pending = or_(
            DnsZone.revision != DnsZone.published_revision,
            and_(DnsZone.retiring, DnsZone.published.is_not(None)),
            and_(DnsZone.dnssec_enabled, DnsZone.dnssec_next_at <= now),
            ds_wait_elapsed,
        )
        query = (
            select(DnsZone.domain, DnsZone.retiring)
            .where(
                pending,
                DnsZone.retry_at <= now,
                or_(
                    ~DnsZone.retiring,
                    ~DnsZone.dnssec_may_be_signed,
                    and_(~DnsZone.dnssec_enabled, ds_wait_elapsed),
                ),
                or_(
                    DnsZone.boot_id.is_(None),
                    DnsZone.boot_id != boot_id,
                    DnsZone.deadline_ns <= cutoff,
                ),
            )
            .order_by(DnsZone.retiring.desc(), DnsZone.retry_at, DnsZone.domain)
        )
        if staged_domain is not None:
            query = query.where(DnsZone.domain == staged_domain, ~DnsZone.retiring)
        candidates = db.execute(query)
        authority = Authority(db, settings, protected_nameservers(db, settings))
        reservations = reserved_zones(db)
        for domain, retiring in candidates:
            zone = db.get(DnsZone, domain)
            assert zone is not None
            if not retiring:
                authorized = (
                    authority.can_publish(zone)
                    if staged_domain is None
                    else authority.can_publish_staged(zone)
                )
                if not authorized or reservations.overlaps(domain):
                    continue
            rollover_id = dns_cluster.published_rollover_id(zone.published or {})
            complete_rollover = (
                zone.dnssec_enabled
                and not retiring
                and rollover_id is not None
                and zone.dnssec_next_at is not None
                and zone.dnssec_next_at <= now
                and dns_cluster.rollover_can_complete(zone, rollover_id, now)
            )
            if (
                zone.dnssec_enabled
                and not retiring
                and rollover_id is not None
                and not complete_rollover
                and zone.published_revision == zone.revision
                and not (zone.published or {}).get("rollover_completion_pending")
            ):
                # A blocked rollover must leave both keys active and allow other
                # zones and pending edits to continue publishing.
                continue
            zone.boot_id = boot_id
            zone.deadline_ns = monotonic_ns() + DISPATCH_SECONDS * 10**9
            params = zone_params(
                zone.domain,
                [] if zone.retiring else zone.nameservers,
                None if zone.retiring else zone.records,
            )
            params["dispatch_deadline_ns"] = zone.deadline_ns
            params["ownership_generation"] = ownership_generation(zone)
            if not retiring and zone.published is not None:
                # Remember names we may advertise even if the primary's reply is lost.
                dns_cluster.mark_advertisement(zone, zone.nameservers, zone.deadline_ns)
                zone.published = dict(zone.published)
                if zone.published.get("nameservers") != params["nameservers"]:
                    zone.published["nameservers_unverified"] = True
                if complete_rollover:
                    # A lost receipt may leave the agent ahead of the panel. A
                    # later enable can recover the live receipt without retiring a key.
                    zone.published["rollover_completion_pending"] = True
            if zone.dnssec_enabled and not retiring:
                # Commit this with the lease before the RPC can reach PowerDNS.
                # An interrupted dispatch may never return a receipt.
                zone.dnssec_may_be_signed = True
                params["dnssec"] = (
                    {"action": "complete_rollover", "rollover_id": rollover_id}
                    if complete_rollover
                    else {"action": "enable"}
                )
            elif zone.dnssec_disable_at is not None:
                params["dnssec"] = {
                    "action": "disable",
                    "after": zone.dnssec_disable_at,
                }
            return Publication(
                zone.domain, zone.revision, zone.deadline_ns, boot_id, params
            )
    return None


def publish(
    engine: Engine,
    agent: AgentClient,
    settings: Settings,
    job: Publication,
    *,
    staged: bool = False,
) -> DnsReceipt:
    with Session(engine) as db, ExitStack() as authorization:

        def authorize(generation: str) -> bool:
            if staged:
                # The site's lifecycle lock and durable name reservations
                # protect this unsigned zone until the edit commits or retires it.
                with db.begin():
                    return check_authorization(generation)
            # The agent already holds its config lock. Hold the SQLite writer
            # lock from the final inventory check until the apply RPC returns.
            authorization.enter_context(write_transaction(db, busy_timeout_ms=1000))
            return check_authorization(generation)

        def check_authorization(generation: str) -> bool:
            zone = db.get(DnsZone, job.domain)
            if (
                zone is None
                or job.boot_id != BOOT_ID_PATH.read_text().strip()
                or monotonic_ns() >= job.deadline_ns
                or generation != job.params["ownership_generation"]
                or generation != ownership_generation(zone)
            ):
                return False
            if zone.retiring:
                return True
            signing = job.params.get("dnssec")
            if (
                isinstance(signing, dict)
                and signing.get("action") == "complete_rollover"
            ):
                rollover_id = signing.get("rollover_id")
                if not isinstance(
                    rollover_id, str
                ) or not dns_cluster.rollover_can_complete(zone, rollover_id, time()):
                    return False
            now = time()
            nameservers = job.params["nameservers"]
            assert isinstance(nameservers, list)
            if any(
                row.nameserver in nameservers
                and not dns_cluster.ReplicaState(zone, row, now).fresh
                for row in zone.replicas
            ):
                return False
            authority = Authority(db, settings, protected_nameservers(db, settings))
            authorized = (
                authority.can_publish_staged(zone)
                if staged
                else authority.can_publish(zone)
            )
            return authorized and not reserved_zones(db).overlaps(zone.domain)

        return DnsReceipt.model_validate(
            asyncio.run(agent.call("dns.apply", job.params, authorize_dns=authorize))
        )


def publish_staged(
    engine: Engine, agent: AgentClient, settings: Settings, names: list[str]
) -> None:
    settings = dns_settings.live(settings)
    for name in names:
        job = claim(engine, settings, staged_domain=name)
        if job is None:
            with Session(engine) as db:
                zone = db.get(DnsZone, name)
                if (
                    zone is not None
                    and not zone.retiring
                    and zone.published is not None
                    and zone.published_revision == zone.revision
                    and Authority(
                        db, settings, protected_nameservers(db, settings)
                    ).can_publish_staged(zone)
                    and not reserved_zones(db).overlaps(name)
                ):
                    continue
            raise ZoneConflict("Parked domain DNS is still pending. Retry shortly.")
        try:
            finish(engine, job, publish(engine, agent, settings, job, staged=True))
        except (AgentError, ValueError):
            finish(engine, job, None)
            raise


def finish(engine: Engine, job: Publication, receipt: DnsReceipt | None) -> None:
    if receipt is not None and (receipt.serial is None) != (
        job.params["records"] is None
    ):
        raise ValueError("DNS receipt does not match the desired operation")
    if receipt is not None:
        keys = receipt.dnssec
        requested = job.params.get("dnssec")
        if (
            keys is not None
            and (
                receipt.serial is None
                or not keys.ds.startswith(f"{job.domain}. IN DS ")
            )
        ) or (
            isinstance(requested, dict)
            and requested.get("action") in ("enable", "complete_rollover")
            and keys is None
        ):
            raise ValueError("DNSSEC receipt does not match the desired operation")
    with Session(engine) as db, write_transaction(db):
        zone = db.get(DnsZone, job.domain)
        if zone is None or (zone.boot_id, zone.deadline_ns) != (
            job.boot_id,
            job.deadline_ns,
        ):
            return
        if receipt is not None:
            previously_published = zone.published or {}
            servers = job.params["nameservers"]
            assert isinstance(servers, list)
            dns_cluster.primary_verified(
                db, zone, previously_published, servers, receipt.serial, job.deadline_ns
            )
            zone.published_revision = job.revision
            zone.published = (
                None
                if receipt.serial is None
                else {
                    "serial": receipt.serial,
                    "nameservers": servers,
                    "records": job.params["records"],
                }
            )
            if receipt.dnssec is not None and zone.published is not None:
                zone.dnssec_may_be_signed = True
                zone.published["dnssec"] = receipt.dnssec.model_dump(
                    mode="json", exclude_none=True
                )
                rollover_id = receipt.dnssec.rollover_id
                if rollover_id is not None:
                    same_rollover = rollover_id == dns_cluster.published_rollover_id(
                        previously_published
                    )
                    ready_at = previously_published.get("rollover_ready_at")
                    if not same_rollover or not isinstance(ready_at, int):
                        ready_at = int(time()) + dns_cluster.ZSK_OVERLAP_SECONDS + 1
                    zone.published["rollover_ready_at"] = ready_at
                previous_keys = previously_published.get("dnssec")
                ready_at = previously_published.get("ds_available_at")
                if (
                    not isinstance(previous_keys, dict)
                    or previous_keys.get("ds") != receipt.dnssec.ds
                    or not isinstance(ready_at, int)
                ):
                    ready_at = int(time()) + DNSKEY_CACHE_SECONDS + 1
                zone.published["ds_available_at"] = ready_at
            zone.dnssec_next_at = receipt.dnssec.next_at if receipt.dnssec else None
            zone.deadline_ns = 0
            if previously_published.get(
                "serial"
            ) != receipt.serial or dns_cluster.published_rollover_id(
                previously_published
            ) != dns_cluster.published_rollover_id(zone.published or {}):
                for replica in zone.replicas:
                    replica.retry_at = 0
        if zone.revision == job.revision:
            if (
                receipt is not None
                and receipt.dnssec is None
                and zone.dnssec_disable_at is not None
                and time() >= zone.dnssec_disable_at
            ):
                zone.dnssec_may_be_signed = False
                zone.dnssec_disable_at = None
            zone.failed = receipt is None
            zone.retry_at = time() + RETRY_SECONDS if receipt is None else 0


async def run(
    engine: Engine, agent: AgentClient, settings: Settings, stop: asyncio.Event
) -> None:
    while not stop.is_set():
        try:
            current = await asyncio.to_thread(dns_settings.live, settings)
            if current.dns_enabled:
                await reconcile_batch(engine, agent, current, stop)
        except (OSError, ValueError, SQLAlchemyError) as error:
            logger.warning(
                "DNS reconciliation could not continue (%s)", type(error).__name__
            )
        try:
            await asyncio.wait_for(stop.wait(), 5)
        except TimeoutError:
            pass


async def reconcile_batch(
    engine: Engine, agent: AgentClient, settings: Settings, stop: asyncio.Event
) -> None:
    await asyncio.to_thread(reconcile_inventory, engine, settings)
    for _ in range(10):
        if (
            stop.is_set()
            or (job := await asyncio.to_thread(claim, engine, settings)) is None
        ):
            break
        try:
            receipt = await asyncio.to_thread(publish, engine, agent, settings, job)
            await asyncio.to_thread(finish, engine, job, receipt)
        except (AgentError, ValueError) as error:
            logger.warning(
                "DNS publication failed for %s (%s)", job.domain, type(error).__name__
            )
            await asyncio.to_thread(finish, engine, job, None)
