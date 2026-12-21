"""Publish mail authentication records before enabling or rotating DKIM signing."""

import asyncio
import logging
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from ipaddress import ip_address
from secrets import token_hex
from time import time
from typing import Literal

from dns.exception import DNSException
from pydantic import BaseModel, Field, JsonValue
from sqlalchemy import Select, exists, func, or_, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from lpanel.agent import AgentClient, AgentError, AgentValidationError
from lpanel.config import Settings
from lpanel.db import write_transaction
from lpanel.license.service import LicenseRestricted
from lpanel.models import (
    Account,
    DnsZone,
    MailDns,
    MailDomainAuthorization,
    MailSettings,
    MailTrackingOwnership,
    Site,
)
from lpanel.services import (
    client_budgets,
    dns,
    dns_settings,
    mail,
    mail_dns_check,
    mail_relay,
    mail_spam,
)
from lpanel.services.audit import audit
from lpanel.site_names import domain_key, proper_suffixes

logger = logging.getLogger(__name__)
TTL = 3600
# Covers Postfix's default maximum queue lifetime and DNS caching.
RETIRE_AFTER = 7 * 86400
RETRY = 90
SELECTOR = r"^lp[0-9a-f]{20}$"
MAX_SELECTORS = 2

DnsMode = Literal["external", "publishing", "managed", "conflict"]


class Key(BaseModel):
    selector: str = Field(pattern=SELECTOR)
    public_key: str = Field(pattern=r"^[A-Za-z0-9+/]{320,684}={0,2}$")


class RetiredKey(Key):
    expires_at: int


class ZoneRef(BaseModel):
    domain: str
    site_id: int
    account_id: int
    owner_user_id: int


class State(BaseModel):
    active: Key | None = None
    pending_selector: str | None = Field(default=None, pattern=SELECTOR)
    pending_key: Key | None = None
    activation_pending: bool = False
    retired: list[RetiredKey] = Field(default_factory=list)
    relay: str | None = None
    relay_include: bool = False
    managed_zone: ZoneRef | None = None
    mode: DnsMode = "external"
    error: bool = False


class Record(BaseModel):
    name: str
    type: Literal["TXT"] = "TXT"
    value: str
    ttl: int
    expires_at: int | None = None


class View(BaseModel):
    dns_mode: DnsMode
    signing: Literal["pending", "active", "disabled", "error", "unsupported"]
    active_selector: str | None
    pending_selector: str | None
    can_rotate: bool
    records: list[Record]


class KeyReceipt(BaseModel):
    available: bool
    public_key: str | None = None
    active: bool = False


@dataclass(frozen=True)
class Target:
    site_id: int
    account_id: int
    owner_id: int
    user: str
    domain: str
    generation: int
    revision: int

    def rpc(self, action: str, selector: str) -> dict[str, JsonValue]:
        return {
            "action": action,
            "selector": selector,
            "user": self.user,
            "domain": self.domain,
            "site_id": self.site_id,
            "ownership_generation": self.generation,
            "revision": self.revision,
        }


def _target(db: Session, site_id: int, owner_id: int | None) -> Target:
    site, account = mail._site(db, site_id, owner_id)
    record = db.get(MailSettings, site_id)
    if (
        account.deletion_pending
        or site.pending_action in {"create", "delete"}
        or record is None
        or record.applied_revision <= 0
        or db.get(MailDomainAuthorization, site_id) is None
    ):
        raise mail.MailSiteNotFound("Published mail domain not found.")
    config = mail.PublishedMail.from_record(record)
    if not (
        config.mailboxes
        or config.forwarders
        or config.catch_all
        or config.lists
        or config.split_delivery
    ):
        raise mail.MailSiteNotFound("Published mail domain not found.")
    return Target(
        site_id,
        account.id,
        account.owner_user_id,
        account.username,
        domain_key(site.domain),
        mail.tracking_generation(db, site_id),
        record.applied_revision,
    )


def _supports_dkim(domain: str) -> bool:
    return len(domain) + len("lp" + "0" * 20 + "._domainkey.") <= 253


def _server_ip(settings: Settings) -> mail_dns_check.Address | None:
    try:
        address = ip_address(settings.public_ip)
    except ValueError:
        return None
    return address if address.is_global else None


def _spf(settings: Settings, state: State) -> str:
    def ip_term(address: mail_dns_check.Address) -> str:
        return f"ip{address.version}:{address}"

    address = _server_ip(settings)
    direct = ip_term(address) if address else f"a:{domain_key(settings.mail_host)}"
    terms = [direct]
    term = _relay_term(state.relay, state.relay_include)
    if term and term != direct:
        terms.append(term)
    return f"v=spf1 {' '.join(terms)} ~all"


def _relay_term(relay: str | None, include: bool) -> str | None:
    if relay is None:
        return None
    try:
        address = ip_address(relay)
    except ValueError:
        try:
            mechanism = "include" if include else "a"
            return f"{mechanism}:{domain_key(relay.rstrip('.'))}"
        except ValueError:
            return None
    return f"ip{address.version}:{address}"


def _key_name(key: Key | str) -> str:
    return f"{key if isinstance(key, str) else key.selector}._domainkey"


def _records(domain: str, settings: Settings, state: State) -> list[Record]:
    records = [Record(name=domain + ".", value=_spf(settings, state), ttl=TTL)]
    if len(domain) + len("_dmarc.") <= 253:
        records.append(
            Record(name=f"_dmarc.{domain}.", value="v=DMARC1; p=none", ttl=TTL)
        )
    for key in _keys(state):
        records.append(
            Record(
                name=f"{_key_name(key)}.{domain}.",
                value=f"v=DKIM1; k=rsa; p={key.public_key}",
                ttl=TTL,
                expires_at=key.expires_at if isinstance(key, RetiredKey) else None,
            )
        )
    return records


def _can_rotate(state: State) -> bool:
    return (
        state.active is not None
        and state.pending_selector is None
        and not state.retired
    )


def _view(target: Target, settings: Settings, state: State, scanner: bool) -> View:
    signing: Literal["pending", "active", "disabled", "error", "unsupported"]
    if not _supports_dkim(target.domain):
        signing = "unsupported"
    elif not scanner:
        signing = "disabled"
    elif state.error:
        signing = "error"
    else:
        signing = "active" if state.active else "pending"
    return View(
        dns_mode=state.mode,
        signing=signing,
        active_selector=state.active.selector if state.active else None,
        pending_selector=state.pending_selector,
        can_rotate=scanner and _can_rotate(state),
        records=_records(target.domain, settings, state),
    )


def _state(row: MailDns | None) -> State:
    return State.model_validate(row.state) if row else State()


def view(db: Session, settings: Settings, site_id: int, owner_id: int) -> View:
    target = _target(db, site_id, owner_id)
    return _view(
        target,
        settings,
        _state(db.get(MailDns, target.generation)),
        mail_spam.view(db).applied_enabled,
    )


def rotate(
    db: Session,
    settings: Settings,
    site_id: int,
    owner_id: int,
    ip: str | None,
    *,
    require_license: Callable[[], None],
) -> View:
    with write_transaction(db):
        target = _target(db, site_id, owner_id)
        row = db.get(MailDns, target.generation)
        state = _state(row)
        scanner = mail_spam.view(db).applied_enabled
        if row is None or not scanner or not _can_rotate(state):
            raise mail.MailConflict(
                "Wait for DKIM signing to be active and the previous rotation to finish."
            )
        if _hosted_zone(db, target, dns_settings.live(settings)) is not None:
            require_license()
        state.pending_selector = "lp" + token_hex(10)
        state.error = False
        row.state = state.model_dump(mode="json")
        row.retry_at = 0
        audit(db, "mail.dkim.rotate", f"site:{site_id}", user_id=owner_id, ip=ip)
        return _view(target, settings, state, scanner)


async def check(
    db: Session,
    settings: Settings,
    site_id: int,
    owner_id: int,
    resolver: mail_dns_check.Resolver,
    *,
    ip: str | None,
) -> list[mail_dns_check.Check]:
    db.rollback()
    with write_transaction(db):
        target = _target(db, site_id, owner_id)
        client_budgets.reserve(db, target.account_id, "mail_dns_check")
        audit(db, "mail.dns.check", f"site:{site_id}", user_id=owner_id, ip=ip)
        state = _state(db.get(MailDns, target.generation))
        scanner = mail_spam.view(db).applied_enabled
    keys = [
        (key.selector, key.public_key)
        for key in _keys(state)
        if not isinstance(key, RetiredKey) or key.expires_at > time()
    ]
    results = await mail_dns_check.check(
        resolver,
        target.domain,
        settings.mail_host,
        _server_ip(settings),
        _spf(settings, state),
        keys,
        scanner and _supports_dkim(target.domain),
    )
    spf = results[0]
    if state.relay and spf.status == "pass":
        term = _relay_term(state.relay, state.relay_include)
        if term is None or term.startswith("a:"):
            spf.status = "warn"
            spf.message = "Confirm the relay's outbound addresses with your provider. Use their SPF include if they publish one."
    return results


def _policy(value: str, prefix: str) -> bool:
    return value.strip().lower().split(maxsplit=1)[0:1] == [prefix]


def _hosted_zone(db: Session, target: Target, settings: Settings) -> DnsZone | None:
    if not settings.dns_enabled:
        return None
    return db.scalar(
        select(DnsZone)
        .where(
            DnsZone.domain.in_((target.domain, *proper_suffixes(target.domain))),
            ~DnsZone.retiring,
            DnsZone.account_id == target.account_id,
            DnsZone.owner_user_id == target.owner_id,
        )
        .order_by(func.length(DnsZone.domain).desc())
        .limit(1)
    )


def _set_zone_records(
    zone: DnsZone, records: list[tuple[dns.DnsRecord, str | None]]
) -> None:
    payload = dns.record_json([record for record, _ in records])
    if payload != zone.records:
        zone.records = payload
        dns.enqueue(zone)
    zone.record_sources = [source for _, source in records]


def _prune_managed(
    db: Session, generation: int, state: State, keep: Callable[[dns.DnsRecord], bool]
) -> bool:
    ref = state.managed_zone
    if ref is None:
        return False
    zone = db.get(DnsZone, ref.domain)
    if (
        zone is None
        or zone.retiring
        or ZoneRef.model_validate(zone, from_attributes=True) != ref
    ):
        state.managed_zone = None
        return False
    current = dns.sourced_records(zone)
    source = f"mail:{generation}"
    remaining = [entry for entry in current if entry[1] != source or keep(entry[0])]
    if remaining != current:
        _set_zone_records(zone, remaining)
    return any(provenance == source for _, provenance in remaining)


def _keys(state: State) -> Iterator[Key]:
    return (
        key
        for key in (state.active, state.pending_key, *state.retired)
        if key is not None
    )


def _prune_expired(
    db: Session, generation: int, state: State, *, published: bool
) -> bool:
    selectors = {key.selector for key in _keys(state)}
    return _prune_managed(
        db,
        generation,
        state,
        lambda record: (
            record.name.split(".", 1)[0] in selectors
            if record.value.startswith("v=DKIM1;")
            else published
        ),
    )


def _sync_zone(
    db: Session,
    target: Target,
    settings: Settings,
    state: State,
    require_license: Callable[[], None],
    preflight: Callable[[dict[str, JsonValue]], bool],
) -> None:
    zone = _hosted_zone(db, target, settings)
    if zone is None:
        _prune_expired(db, target.generation, state, published=True)
        state.mode = "external"
        return
    try:
        dns.require_authority(db, zone, settings)
    except dns.ZoneConflict:
        _prune_expired(db, target.generation, state, published=True)
        state.mode = "conflict"
        return
    ref = ZoneRef.model_validate(zone, from_attributes=True)
    if state.managed_zone != ref:
        _prune_managed(db, target.generation, state, lambda _: False)
    desired: list[tuple[dns.DnsRecord, str]] = []
    for recommendation in _records(target.domain, settings, state):
        name = (
            recommendation.name.removesuffix(zone.domain + ".").removesuffix(".") or "@"
        )
        kind = (
            recommendation.name.removesuffix(target.domain + ".").removesuffix(".")
            or "@"
        )
        desired.append(
            (
                dns.DnsRecord(
                    name=name,
                    type="TXT",
                    ttl=recommendation.ttl,
                    value=recommendation.value,
                ),
                kind,
            )
        )

    current = dns.sourced_records(zone)
    source = f"mail:{target.generation}"
    preserved = [entry for entry in current if entry[1] != source]
    managed: list[dns.DnsRecord] = []
    conflict = False
    for record, kind in desired:
        same_name = [
            existing
            for existing, _ in preserved
            if existing.name.lower() == record.name
        ]
        txt = [existing for existing in same_name if existing.type == "TXT"]
        if any(existing.type == "CNAME" for existing in same_name):
            conflict = True
            continue
        if kind == "@":
            matching = [
                existing for existing in txt if _policy(existing.value, "v=spf1")
            ]
            if (
                len(matching) == 1
                and (matching[0], dns.BUILTIN_SPF_SOURCE) in preserved
            ):
                preserved.remove((matching[0], dns.BUILTIN_SPF_SOURCE))
                matching = []
        elif kind == "_dmarc":
            matching = [
                existing
                for existing in txt
                if existing.value.lower().lstrip().startswith("v=dmarc1")
            ]
        else:
            matching = txt
        if matching:
            # A record entered by the DNS owner stays under their control.
            conflict |= len(matching) != 1 or matching[0].value != record.value
            continue
        if len(preserved) + len(managed) >= dns.MAX_RECORDS:
            conflict = True
            continue
        ttl = next(
            (
                old.ttl
                for old, _ in current
                if (old.name.lower(), old.type) == (record.name, record.type)
            ),
            record.ttl,
        )
        managed.append(record.model_copy(update={"ttl": ttl}))
    available = dns.record_counts(
        [record for record, _ in current]
    ) - dns.record_counts([record for record, _ in preserved])
    if dns.record_counts(managed) - available:
        try:
            require_license()
        except LicenseRestricted:
            conflict = True
            allowed = []
            for record in managed:
                slot = (record.name.lower(), record.type)
                if available[slot]:
                    allowed.append(record)
                    available[slot] -= 1
            managed = allowed
    # Keep the existing order so an unchanged reconciliation has no side effects.
    desired_entries = [*preserved, *((record, source) for record in managed)]
    records = [entry for entry in current if entry in desired_entries]
    records.extend(entry for entry in desired_entries if entry not in current)
    payload = dns.record_json([record for record, _ in records])
    if payload != zone.records:
        params = dns.zone_params(zone.domain, zone.nameservers, payload)
        if not preflight(params):
            state.mode = "conflict"
            return
    _set_zone_records(zone, records)
    state.managed_zone = ref
    state.mode = (
        "conflict"
        if conflict or zone.failed
        else ("managed" if zone.published_revision == zone.revision else "publishing")
    )


def _published_mail() -> Select[tuple[int]]:
    return (
        select(MailTrackingOwnership.generation)
        .select_from(MailTrackingOwnership)
        .join(MailSettings, MailSettings.site_id == MailTrackingOwnership.site_id)
        .where(
            MailSettings.applied_revision > 0,
            or_(
                func.json_array_length(MailSettings.applied_config, "$.mailboxes") > 0,
                func.json_array_length(MailSettings.applied_config, "$.forwarders") > 0,
                func.json_array_length(MailSettings.applied_config, "$.lists") > 0,
                func.json_extract(MailSettings.applied_config, "$.catch_all").is_not(
                    None
                ),
                func.json_extract(
                    MailSettings.applied_config, "$.split_delivery"
                ).is_not(None),
            ),
        )
    )


def _active_mail() -> Select[tuple[int]]:
    return (
        _published_mail()
        .join(
            MailDomainAuthorization,
            MailDomainAuthorization.site_id == MailSettings.site_id,
        )
        .join(Site, Site.id == MailSettings.site_id)
        .join(Account, Account.id == Site.account_id)
        .where(
            ~Account.deletion_pending,
            or_(
                Site.pending_operation["action"].as_string().is_(None),
                ~Site.pending_operation["action"].as_string().in_(("create", "delete")),
            ),
        )
    )


def _claim(engine: Engine, now: int) -> list[int]:
    with Session(engine) as db:
        return list(
            db.scalars(
                _active_mail()
                .with_only_columns(MailTrackingOwnership.site_id)
                .outerjoin(
                    MailDns, MailDns.generation == MailTrackingOwnership.generation
                )
                .where(or_(MailDns.retry_at.is_(None), MailDns.retry_at <= now))
                .order_by(
                    func.coalesce(MailDns.retry_at, 0), MailTrackingOwnership.site_id
                )
                .limit(10)
            )
        )


def _retire(state: State, key: Key, now: int) -> None:
    state.retired.append(RetiredKey(**key.model_dump(), expires_at=now + RETIRE_AFTER))


def _clear_signing(state: State, now: int) -> None:
    if state.active is not None:
        _retire(state, state.active, now)
    if state.activation_pending and state.pending_key is not None:
        _retire(state, state.pending_key, now)
    state.active = state.pending_key = None
    state.pending_selector = None
    state.activation_pending = state.error = False


def mail_cleared(db: Session, generation: int) -> None:
    row = db.get(MailDns, generation)
    if row is not None:
        state = _state(row)
        _clear_signing(state, int(time()))
        _prune_expired(db, generation, state, published=False)
        row.state = state.model_dump(mode="json")
        row.retry_at = 0


def _cleanup(engine: Engine, now: int) -> None:
    with Session(engine) as db, write_transaction(db):
        active = MailDns.generation.in_(_active_mail())
        retired = func.json_each(MailDns.state, "$.retired").table_valued("value")
        expired = exists(
            select(1)
            .select_from(retired)
            .where(func.json_extract(retired.c.value, "$.expires_at") <= now)
            .correlate(MailDns)
        )
        rows = db.execute(
            select(
                MailDns,
                active,
                MailDns.generation.in_(_published_mail()),
                MailDns.generation.in_(select(MailTrackingOwnership.generation)),
            )
            .where(MailDns.retry_at <= now, or_(~active, expired))
            .order_by(MailDns.retry_at, MailDns.generation)
            .limit(10)
        )
        for row, authorized, published, owned in rows:
            state = _state(row)
            if not published:
                _clear_signing(state, now)
            state.retired = [key for key in state.retired if key.expires_at > now]
            remaining = (
                _prune_expired(db, row.generation, state, published=published)
                if owned
                else _prune_managed(db, row.generation, state, lambda _: False)
            )
            if not owned or not published and not remaining and not state.retired:
                db.delete(row)
            else:
                row.state = state.model_dump(mode="json")
                if not authorized:
                    row.retry_at = now + RETRY


def _begin(
    engine: Engine,
    site_id: int,
    now: int,
    relay: str | None,
    relay_include: bool | None,
) -> tuple[Target, State, bool] | None:
    with Session(engine) as db, write_transaction(db):
        try:
            target = _target(db, site_id, None)
        except mail.MailSiteNotFound:
            return None
        row = db.get(MailDns, target.generation)
        if row is not None and row.retry_at > now:
            return None
        scanner = mail_spam.view(db).applied_enabled
        state = _state(row)
        if (
            state.active is None
            and state.pending_selector is None
            and len(state.retired) < MAX_SELECTORS
            and _supports_dkim(target.domain)
        ):
            state.pending_selector = "lp" + token_hex(10)
        if relay_include is not None or state.relay != relay:
            state.relay_include = bool(relay_include)
        state.relay = relay
        payload = state.model_dump(mode="json")
        if row is None:
            db.add(
                MailDns(
                    generation=target.generation, state=payload, retry_at=now + RETRY
                )
            )
        else:
            row.state = payload
            row.retry_at = now + RETRY
        return target, state, scanner


def _save_validated(
    engine: Engine,
    target: Target,
    settings: Settings,
    state: State,
    lease: int,
    selector: str | None,
    require_license: Callable[[], None],
    preflight: Callable[[dict[str, JsonValue]], bool],
) -> bool:
    with Session(engine) as db, write_transaction(db):
        row = db.get(MailDns, target.generation)
        try:
            current = _target(db, target.site_id, target.owner_id)
        except mail.MailSiteNotFound:
            return False
        if (
            row is None
            or row.retry_at != lease
            or row.state.get("pending_selector") != selector
            or current != target
        ):
            return False
        _sync_zone(db, target, settings, state, require_license, preflight)
        row.state = state.model_dump(mode="json")
        return True


class _PreflightRequired(Exception):
    def __init__(self, params: dict[str, JsonValue]) -> None:
        self.params = params


async def _save(
    engine: Engine,
    agent: AgentClient,
    target: Target,
    settings: Settings,
    state: State,
    lease: int,
    selector: str | None,
    require_license: Callable[[], None],
) -> bool:
    def request_preflight(params: dict[str, JsonValue]) -> bool:
        raise _PreflightRequired(params)

    candidate = state.model_copy(deep=True)
    try:
        saved = await asyncio.to_thread(
            _save_validated,
            engine,
            target,
            settings,
            candidate,
            lease,
            selector,
            require_license,
            request_preflight,
        )
    except _PreflightRequired as pending:
        validated_params = pending.params
        try:
            await agent.call("dns.validate", validated_params)
        except AgentValidationError:
            valid = False
        else:
            valid = True

        def checked(params: dict[str, JsonValue]) -> bool:
            if params != validated_params:
                raise _PreflightRequired(params)
            return valid

        try:
            candidate = state.model_copy(deep=True)
            saved = await asyncio.to_thread(
                _save_validated,
                engine,
                target,
                settings,
                candidate,
                lease,
                selector,
                require_license,
                checked,
            )
        except _PreflightRequired:
            # A concurrent edit changed the candidate. Replan on the next run.
            return False
        if not valid:
            return False
    if saved:
        state.managed_zone = candidate.managed_zone
        state.mode = candidate.mode
    return saved


async def reconcile(
    engine: Engine,
    agent: AgentClient,
    resolver: mail_dns_check.Resolver,
    settings: Settings,
    site_id: int,
    relay: str | None,
    now: int,
    *,
    require_license: Callable[[], None],
    relay_include: bool | None = None,
) -> None:
    work = await asyncio.to_thread(_begin, engine, site_id, now, relay, relay_include)
    if work is None:
        return
    target, state, scanner = work
    lease = now + RETRY
    selector = state.pending_selector
    try:
        if selector and state.pending_key is None:
            result = KeyReceipt.model_validate(
                await agent.call("mail.dkim", target.rpc("prepare", selector))
            )
            if result.available:
                if result.public_key is None:
                    raise ValueError("DKIM preparation did not return a public key")
                state.pending_key = Key(selector=selector, public_key=result.public_key)
        state.error = False
        if not await _save(
            engine, agent, target, settings, state, lease, selector, require_license
        ):
            return
        if not scanner or not selector or state.pending_key is None:
            return
        already_active = False
        if state.activation_pending:
            status = KeyReceipt.model_validate(
                await agent.call("mail.dkim", target.rpc("status", selector))
            )
            already_active = status.active
        if not already_active:
            async with asyncio.timeout(3):
                values = await resolver.lookup(
                    f"{_key_name(selector)}.{target.domain}.", "TXT"
                )
            if not mail_dns_check.dkim_matches(values, state.pending_key.public_key):
                return
            # Record the decision before dispatch so a lost reply can be
            # reconciled without making a second activation on stale DNS.
            state.activation_pending = True
            if not await _save(
                engine, agent, target, settings, state, lease, selector, require_license
            ):
                return
            result = KeyReceipt.model_validate(
                await agent.call(
                    "mail.dkim",
                    {
                        **target.rpc("activate", selector),
                        "public_key": state.pending_key.public_key,
                    },
                )
            )
            if not result.available:
                return
            if result.public_key != state.pending_key.public_key:
                raise ValueError("DKIM activation returned a different public key")
        if state.active is not None:
            _retire(state, state.active, int(time()))
        state.active = state.pending_key
        state.pending_key = None
        state.pending_selector = None
        state.activation_pending = False
        await _save(
            engine, agent, target, settings, state, lease, selector, require_license
        )
    except (DNSException, OSError, TimeoutError):
        # Propagation and DNS availability can delay a switch without disturbing signing.
        return
    except (AgentError, ValueError):
        state.error = True
        try:
            await _save(
                engine, agent, target, settings, state, lease, selector, require_license
            )
        except AgentError:
            pass
        logger.warning("Could not reconcile DKIM for site %s.", target.site_id)


async def _relay_has_spf(
    resolver: mail_dns_check.Resolver, relay: str | None
) -> bool | None:
    term = _relay_term(relay, True)
    if term is None or not term.startswith("include:"):
        return False
    try:
        return await mail_dns_check.relay_authorizes(
            resolver, term.removeprefix("include:")
        )
    except (DNSException, OSError, TimeoutError):
        return None


async def run(
    engine: Engine,
    agent: AgentClient,
    settings: Settings,
    stop: asyncio.Event,
    require_license: Callable[[], None],
) -> None:
    if not settings.mail_hosting or not settings.mail_host:
        return
    resolver = mail_dns_check.PublicResolver()
    while not stop.is_set():
        try:
            await asyncio.to_thread(_cleanup, engine, int(time()))
            current = await asyncio.to_thread(dns_settings.live, settings)
            sites = await asyncio.to_thread(_claim, engine, int(time()))
            if sites:
                relay = await mail_relay.show(agent)
                relay_host = relay.host if relay.enabled else None
                relay_include = await _relay_has_spf(resolver, relay_host)
                for site_id in sites:
                    if stop.is_set():
                        break
                    await reconcile(
                        engine,
                        agent,
                        resolver,
                        current,
                        site_id,
                        relay_host,
                        int(time()),
                        require_license=require_license,
                        relay_include=relay_include,
                    )
        except (AgentError, SQLAlchemyError, OSError, ValueError):
            logger.warning("Mail DNS reconciliation is temporarily unavailable.")
        try:
            await asyncio.wait_for(stop.wait(), timeout=5)
        except TimeoutError:
            pass
