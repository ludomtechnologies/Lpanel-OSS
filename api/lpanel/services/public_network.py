import asyncio
import socket
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv6Address, ip_address, ip_network

PUBLIC_IPV6 = ip_network("2000::/3")
IPV6_SPECIAL = (
    ip_network("2002::/16"),
    ip_network("2001::/23"),
    ip_network("3fff::/20"),
)
IPV4_SPECIAL = (ip_network("192.0.0.0/24"), ip_network("192.88.99.0/24"))


class PublicResolver:
    def __init__(self, probe_limit: int) -> None:
        self._owner_limit = probe_limit
        # A single owner with lingering lookups leaves room for a full set of
        # probes from other owners, even across multiple hosting accounts.
        self._limit = 2 * probe_limit
        self._pool = ThreadPoolExecutor(
            max_workers=self._limit, thread_name_prefix="lpanel-public-dns"
        )
        self._active = 0
        self._by_owner: dict[int, int] = {}

    async def resolve(self, owner_id: int, domain: str, port: int) -> list[str]:
        owner_active = self._by_owner.get(owner_id, 0)
        if self._active >= self._limit or owner_active >= self._owner_limit:
            raise TimeoutError("DNS lookup capacity is occupied.")
        lookup = asyncio.get_running_loop().run_in_executor(
            self._pool,
            socket.getaddrinfo,
            f"{domain}.",
            port,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM,
        )
        self._active += 1
        self._by_owner[owner_id] = owner_active + 1

        def finished(_: object) -> None:
            self._active -= 1
            remaining = self._by_owner[owner_id] - 1
            if remaining:
                self._by_owner[owner_id] = remaining
            else:
                del self._by_owner[owner_id]
            if not lookup.cancelled():
                lookup.exception()

        lookup.add_done_callback(finished)
        # A probe's deadline cannot interrupt getaddrinfo once it is running.
        answers = await asyncio.shield(lookup)
        return [address for *_, addr in answers if isinstance(address := addr[0], str)]

    def close(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)


def public_destination(address: str) -> bool:
    ip = ip_address(address)
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        return False
    if isinstance(ip, IPv6Address):
        return ip in PUBLIC_IPV6 and all(ip not in network for network in IPV6_SPECIAL)
    return all(ip not in network for network in IPV4_SPECIAL)
