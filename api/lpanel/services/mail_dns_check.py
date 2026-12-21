"""DNS-only checks from the public recursive view."""

import asyncio
from collections.abc import Sequence
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)
from re import fullmatch
from typing import Literal, Protocol, cast

import dns.asyncresolver
import dns.exception
import dns.rdtypes.ANY.MX
import dns.rdtypes.ANY.TXT
from dns.resolver import NXDOMAIN, NoAnswer
from pydantic import BaseModel

Status = Literal["pass", "warn", "fail"]
Kind = Literal["SPF", "DKIM", "DMARC", "MX", "PTR"]
Address = IPv4Address | IPv6Address
RRType = Literal["TXT", "MX", "PTR", "A", "AAAA"]


class Check(BaseModel):
    kind: Kind
    name: str
    status: Status
    message: str


class Resolver(Protocol):
    async def lookup(self, name: str, rrtype: RRType) -> list[str]: ...


class PublicResolver:
    def __init__(self) -> None:
        self._resolver = dns.asyncresolver.Resolver(configure=False)
        # Use a public recursive view even on hosts running a local DNS server.
        self._resolver.nameservers = ["1.1.1.1", "9.9.9.9"]
        self._resolver.timeout = 1.0

    async def lookup(self, name: str, rrtype: RRType) -> list[str]:
        try:
            answer = await self._resolver.resolve(
                name, rrtype, search=False, lifetime=2.5
            )
        except (NXDOMAIN, NoAnswer):
            return []
        if len(answer) > 64:
            raise OSError("Too many DNS records")
        if rrtype == "TXT":
            return [
                b"".join(cast(dns.rdtypes.ANY.TXT.TXT, rr).strings).decode(
                    "ascii", errors="replace"
                )
                for rr in answer
            ]
        if rrtype == "MX":
            records = (cast(dns.rdtypes.ANY.MX.MX, rr) for rr in answer)
            return [
                f"{rr.preference} {rr.exchange.to_text().lower()}" for rr in records
            ]
        return [rr.to_text().lower() for rr in answer]


def tags(value: str, *, case_sensitive: bool = False) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in value.strip().removesuffix(";").split(";"):
        name, sep, data = item.strip().partition("=")
        name = name.strip()
        if not case_sensitive:
            name = name.lower()
        if not sep or not fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*", name) or name in result:
            return {}
        result[name] = data.strip()
    return result


def dkim_matches(values: Sequence[str], public_key: str) -> bool:
    if len(values) != 1 or not public_key:
        return False
    record = tags(values[0], case_sensitive=True)
    hashes = {algorithm.strip() for algorithm in record.get("h", "sha256").split(":")}
    services = {service.strip() for service in record.get("s", "*").split(":")}
    return (
        ("v" not in record or next(iter(record)) == "v" and record["v"] == "DKIM1")
        and record.get("k", "rsa") == "rsa"
        and "sha256" in hashes
        and all(
            fullmatch(r"[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?", algorithm)
            for algorithm in hashes
        )
        and bool(services & {"*", "email"})
        and "".join(record.get("p", "").split()) == public_key
    )


def spf_policies(values: Sequence[str]) -> list[str]:
    return [
        value.strip().lower()
        for value in values
        if value.strip().lower().split()[:1] == ["v=spf1"]
    ]


def mx_records(values: Sequence[str]) -> list[tuple[int, str]]:
    records = []
    for value in values:
        preference, _, host = value.partition(" ")
        if (
            not host
            or not preference.isascii()
            or not preference.isdecimal()
            or len(preference) > 5
        ):
            return []
        priority = int(preference)
        if priority > 65535:
            return []
        records.append((priority, host.lower().rstrip(".") + "."))
    return records


def _spf_name(value: str) -> str | None:
    name = value.rstrip(".")
    if 0 < len(name) <= 253 and all(
        fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in name.split(".")
    ):
        return name + "."
    return None


async def relay_authorizes(resolver: Resolver, relay: str) -> bool:
    """Look for a definite SPF pass without guessing the provider's outbound IPs."""
    remaining = 10

    async def query(name: str, kind: RRType) -> list[str]:
        nonlocal remaining
        if remaining <= 0:
            raise OSError("Relay SPF lookup limit reached")
        remaining -= 1
        return await resolver.lookup(name, kind)

    async def address_exists(name: str) -> bool:
        for kind in ("A", "AAAA"):
            for address in await query(name, kind):
                if ip_address(address).is_global:
                    return True
        return False

    async def authorized(name: str, seen: frozenset[str]) -> bool | None:
        if name in seen:
            return None
        policies = spf_policies(await query(name, "TXT"))
        if len(policies) != 1:
            return None
        seen = seen | {name}
        mechanisms: list[tuple[str, str, str | IPv4Network | IPv6Network | None]] = []
        redirect = None
        # A positive mechanism after a non-pass mechanism may be shadowed.
        # Simple fixed-domain mechanisms can be checked without an envelope identity.
        for term in policies[0].split()[1:]:
            if term.startswith("redirect="):
                if redirect is not None or (redirect := _spf_name(term[9:])) is None:
                    return None
                continue
            if fullmatch(r"[a-z][a-z0-9_.-]*=\S+", term):
                continue
            qualifier = "+"
            if term[0] in "+-~?":
                qualifier, term = term[0], term[1:]
            mechanism, sep, value = term.partition(":")
            if mechanism in {"ip4", "ip6"} and sep:
                if not fullmatch(r"[a-f0-9:.]+(?:/[0-9]{1,3})?", value):
                    return None
                try:
                    network = ip_network(value, strict=False)
                except ValueError:
                    return None
                if network.version != int(mechanism[-1]):
                    return None
                mechanisms.append((qualifier, mechanism, network))
            elif mechanism == "all" and not sep:
                mechanisms.append((qualifier, mechanism, None))
            elif mechanism == "include" or mechanism in {"a", "mx"}:
                target_name = (
                    _spf_name(value)
                    if sep
                    else name
                    if mechanism != "include"
                    else None
                )
                if target_name is None:
                    return None
                mechanisms.append((qualifier, mechanism, target_name))
            else:
                return None
        for qualifier, mechanism, target in mechanisms:
            if qualifier != "+":
                if mechanism == "all":
                    return False
                return None
            if mechanism == "all":
                return True
            if isinstance(target, str):
                if mechanism == "include":
                    nested = await authorized(target, seen)
                    if nested is not False:
                        return nested
                elif mechanism == "a" and await address_exists(target):
                    return True
                elif mechanism == "mx":
                    for _, host in mx_records(await query(target, "MX")):
                        if host != "." and await address_exists(host):
                            return True
            elif target is not None and (
                target.is_global
                or any(
                    ip_address(public) in target
                    for public in ("1.1.1.1", "2606:4700::1111")
                )
            ):
                return True
        return await authorized(redirect, seen) if redirect else False

    name = _spf_name(relay.lower())
    if name is None:
        return False
    async with asyncio.timeout(3):
        return await authorized(name, frozenset()) is True


async def check(
    resolver: Resolver,
    domain: str,
    mail_host: str,
    ip: Address | None,
    spf: str,
    keys: Sequence[tuple[str, str]],
    signing_available: bool,
) -> list[Check]:
    domain = domain.rstrip(".") + "."
    mail_host = mail_host.rstrip(".").lower() + "."

    async def lookup(
        kind: Kind, name: str, rrtype: Literal["TXT", "MX", "PTR"], expected: str = ""
    ) -> Check:
        def report(status: Status, message: str) -> Check:
            return Check(kind=kind, name=name, status=status, message=message)

        try:
            async with asyncio.timeout(3):
                values = await resolver.lookup(name, rrtype)
        except (dns.exception.DNSException, OSError, TimeoutError):
            return report(
                "warn", "Public DNS did not answer. Try again in a few minutes."
            )

        if kind == "SPF":
            policies = spf_policies(values)
            if len(policies) != 1:
                return report(
                    "fail", "Publish exactly one SPF TXT record at this name."
                )
            if policies[0].split() == expected.lower().split():
                relay = next(
                    (
                        term.removeprefix("include:")
                        for term in policies[0].split()
                        if term.startswith("include:")
                    ),
                    None,
                )
                if relay:
                    try:
                        relay_ok = await relay_authorizes(resolver, relay)
                    except (dns.exception.DNSException, OSError, TimeoutError):
                        return report(
                            "warn",
                            "The SPF policy is published. Public DNS did not answer for its relay include.",
                        )
                    if not relay_ok:
                        return report(
                            "fail",
                            "Public DNS did not confirm that the SPF include authorizes senders. Check the include hostname supplied by your relay provider.",
                        )
                return report("pass", "The recommended SPF policy is published.")
            return report(
                "warn",
                "A custom SPF policy is published. Confirm that it authorizes every sender and includes the relay if you use one.",
            )
        if kind == "DKIM":
            if dkim_matches(values, expected):
                return report("pass", "The expected DKIM public key is published.")
            return report("fail", "Publish the TXT value shown for this selector.")
        if kind == "DMARC":
            dmarc = [
                tags(value) for value in values if value.lower().startswith("v=dmarc1")
            ]
            if len(dmarc) != 1 or dmarc[0].get("v", "").upper() != "DMARC1":
                return report(
                    "fail", "Publish exactly one DMARC TXT record at this name."
                )
            policy = dmarc[0].get("p")
            if policy == "none":
                return report(
                    "warn",
                    "DMARC is monitoring. After verifying SPF and DKIM alignment, consider quarantine or reject.",
                )
            if policy in {"reject", "quarantine"}:
                return report("pass", "DMARC publishes an enforcement policy.")
            return report(
                "fail", "Set the DMARC policy (p) to none, quarantine, or reject."
            )
        if kind == "MX":
            records = mx_records(values)
            if not records or any(host == "." for _, host in records):
                return report(
                    "fail", f"Set the MX record to {mail_host} to receive hosted mail."
                )
            lowest = min(preference for preference, _ in records)
            if (lowest, mail_host) in records:
                return report(
                    "pass", "The panel's mail host is a preferred public MX exchanger."
                )
            if any(host == mail_host for _, host in records):
                return report(
                    "warn",
                    f"{mail_host} is a backup MX. Give it the lowest preference number if it should receive mail first.",
                )
            return report(
                "warn",
                f"Public MX points elsewhere. Add {mail_host} if this server should receive mail.",
            )
        if mail_host in values:
            return report(
                "pass", "The mail server IP has the expected reverse DNS name."
            )
        return report(
            "fail",
            f"Ask your server provider to set reverse DNS for {ip} to {mail_host}",
        )

    queries = [
        lookup("SPF", domain, "TXT", spf),
        lookup("DMARC", "_dmarc." + domain, "TXT"),
        lookup("MX", domain, "MX"),
    ]
    queries.extend(
        lookup("DKIM", f"{selector}._domainkey.{domain}", "TXT", key)
        for selector, key in keys
    )
    if ip is not None:
        queries.append(lookup("PTR", ip.reverse_pointer + ".", "PTR"))
    results = list(await asyncio.gather(*queries))
    if not keys or not signing_available:
        results.append(
            Check(
                kind="DKIM",
                name=domain,
                status="warn",
                message=(
                    "Wait for the signing key to be prepared."
                    if signing_available
                    else "Ask the administrator to enable the Rspamd mail service."
                ),
            )
        )
    if ip is None:
        results.append(
            Check(
                kind="PTR",
                name=mail_host,
                status="warn",
                message="Set the server's public mail IP so reverse DNS can be checked.",
            )
        )
    return results
