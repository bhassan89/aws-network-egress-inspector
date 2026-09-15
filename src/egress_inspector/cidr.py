"""CIDR set arithmetic on top of the ipaddress module.

Security group and NACL rules are unions of prefixes, and AWS lets you write
the same address space several ways (0.0.0.0/0, or 0.0.0.0/1 + 128.0.0.0/1,
or a pile of /8s). Everything here works on sets of networks so that "is the
whole internet allowed" and "what did this change add" do not depend on how
the rule was spelled.

IPv4 and IPv6 never mix: every function keeps them apart and a v4 prefix never
covers a v6 one.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

WORLD4 = ipaddress.IPv4Network("0.0.0.0/0")
WORLD6 = ipaddress.IPv6Network("::/0")


def parse(cidr: str) -> Network:
    """Parse a CIDR the way AWS stores it.

    AWS accepts host bits set in some places (e.g. 10.0.0.5/16 in older NACL
    entries), so strict parsing would reject real snapshots.
    """
    return ipaddress.ip_network(cidr.strip(), strict=False)


def world(version: int) -> Network:
    return WORLD4 if version == 4 else WORLD6


def collapse(nets: Iterable[Network]) -> list[Network]:
    """Merge adjacent and overlapping prefixes, v4 first then v6."""
    nets = list(nets)
    v4 = [n for n in nets if n.version == 4]
    v6 = [n for n in nets if n.version == 6]
    out: list[Network] = list(ipaddress.collapse_addresses(v4))
    out.extend(ipaddress.collapse_addresses(v6))
    return out


def subtract(base: Iterable[Network], remove: Iterable[Network]) -> list[Network]:
    """Return the part of `base` not covered by any prefix in `remove`."""
    base = collapse(list(base))
    remove = collapse(list(remove))
    result: list[Network] = []
    for b in base:
        pieces = [b]
        for r in remove:
            if r.version != b.version:
                continue
            nxt: list[Network] = []
            for p in pieces:
                if not p.overlaps(r):
                    nxt.append(p)
                elif r.supernet_of(p):
                    continue  # fully removed
                else:
                    # r is strictly inside p
                    nxt.extend(p.address_exclude(r))
            pieces = nxt
            if not pieces:
                break
        result.extend(pieces)
    return collapse(result)


def intersect(a: Iterable[Network], b: Iterable[Network]) -> list[Network]:
    """Addresses present in both sets."""
    a = collapse(list(a))
    b = collapse(list(b))
    out: list[Network] = []
    for x in a:
        for y in b:
            if x.version != y.version or not x.overlaps(y):
                continue
            out.append(x if y.supernet_of(x) else y)
    return collapse(out)


def covers(nets: Iterable[Network], target: Network) -> bool:
    """True if the union of `nets` contains every address of `target`."""
    return not subtract([target], nets)


def covers_all(nets: Iterable[Network], targets: Iterable[Network]) -> bool:
    """True if the union of `nets` contains every address of every target."""
    return not subtract(targets, nets)


def covers_world(nets: Iterable[Network], version: int) -> bool:
    return covers(list(nets), world(version))


def size(nets: Iterable[Network]) -> int:
    return sum(n.num_addresses for n in collapse(list(nets)))


def has_public(nets: Iterable[Network]) -> bool:
    """True if any address in the set is outside private/reserved space.

    Before Python 3.13, is_private on a network only checked the first and
    last address, so 0.0.0.0/0 (0.0.0.0 and 255.255.255.255 are both
    reserved) came out private. Subtracting the private ranges gives the same
    answer on every version.
    """
    nets = collapse(list(nets))
    for version, private in ((4, _PRIVATE4), (6, _PRIVATE6)):
        mine = [n for n in nets if n.version == version]
        if mine and subtract(mine, private):
            return True
    return False


def describe(nets: Iterable[Network], limit: int = 4) -> str:
    nets = collapse(list(nets))
    names = [str(n) for n in nets[:limit]]
    if len(nets) > limit:
        names.append(f"+{len(nets) - limit} more")
    return ",".join(names)


_PRIVATE4 = [
    parse(c)
    for c in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/3",
    )
]
_PRIVATE6 = [parse(c) for c in ("::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")]
