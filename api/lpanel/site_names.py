import re
from collections.abc import Iterator

from idna import IDNAError, uts46_remap

_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_DNS_DOTS = str.maketrans("。．｡", "...")


def _ascii_label(mapped: str) -> str:
    return (
        mapped
        if mapped.isascii()
        else "xn--" + mapped.encode("punycode").decode("ascii")
    )


def domain_key(value: str) -> str:
    # Use the same non-transitional mapping as the agent for namespace lookups.
    # The agent also validates IDNA context rules before applying any changes.
    mapped = uts46_remap(value, std3_rules=True, transitional=False)
    labels = [_ascii_label(label) for label in mapped.split(".")]
    name = ".".join(labels)
    if (
        len(name) > 253
        or len(labels) < 2
        or any(not _DNS_LABEL.fullmatch(label) for label in labels)
        or _is_ipv4(labels)
    ):
        raise ValueError("Invalid DNS name.")
    return name


def _is_ipv4(labels: list[str]) -> bool:
    if len(labels) > 4:
        return False
    for index, label in enumerate(labels):
        if label.startswith("0x"):
            digits, base, pattern = label[2:] or "0", 16, r"[0-9a-f]+"
        elif label.startswith("0"):
            digits, base, pattern = label, 8, r"[0-7]+"
        else:
            digits, base, pattern = label, 10, r"[0-9]+"
        limit = (
            (2**32 - 1) >> (8 * (len(labels) - 1)) if index == len(labels) - 1 else 255
        )
        if not re.fullmatch(pattern, digits) or int(digits, base) > limit:
            return False
    return True


def stored_name(value: str) -> str:
    # Include existing names even if they were stored by older code without
    # normalization or use nginx's wildcard notation.
    value = value.translate(_DNS_DOTS).rstrip(".")
    wildcard = "*." if value.startswith("*.") else "." if value.startswith(".") else ""
    trailing = ".*" if value.endswith(".*") else ""
    value = value[len(wildcard) :]
    if trailing:
        value = value.removesuffix(trailing)
    try:
        return wildcard + domain_key(value) + trailing
    except (IDNAError, ValueError):
        # Keep the canonical suffix even when an older label cannot be used in
        # a newly provisioned name.
        labels = []
        for label in value.split("."):
            try:
                labels.append(
                    _ascii_label(
                        uts46_remap(label, std3_rules=True, transitional=False)
                    )
                )
            except IDNAError:
                labels.append(label.lower())
        return wildcard + ".".join(labels) + trailing


def pending_names(pending: object) -> list[str]:
    names: list[str] = []
    if isinstance(pending, dict):
        for key in ("aliases", "pointers"):
            values = pending.get(key)
            if isinstance(values, list):
                names.extend(name for name in values if isinstance(name, str))
    return names


def proper_suffixes(name: str) -> Iterator[str]:
    offset = name.find(".")
    while offset != -1:
        yield name[offset + 1 :]
        offset = name.find(".", offset + 1)


def wildcard_keys(name: str, suffixes: list[str]) -> Iterator[str]:
    yield f".{name}"
    for suffix in suffixes:
        yield f".{suffix}"
        yield f"*.{suffix}"
        yield name[: -len(suffix)] + "*"


def namespace_entries(
    domain: str, aliases: list[str], pending: object
) -> set[tuple[str, str]]:
    entries: set[tuple[str, str]] = set()
    names = {
        stored_name(value) for value in (domain, *aliases, *pending_names(pending))
    }
    for name in names:
        if name.startswith(("*.", ".")) or name.endswith(".*"):
            entries.add(("wildcard", name))
        else:
            entries.add(("name", name))
            entries.update(("descendant", suffix) for suffix in proper_suffixes(name))
    return entries
