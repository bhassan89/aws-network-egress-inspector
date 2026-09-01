"""Normalised permission rules for security groups and network ACLs.

Both describe "protocol, port range, address range". Turning them into the
same flat shape lets the checks and the drift comparison share one piece of
logic for "which addresses can reach this port".
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass

from . import cidr

ALL_PORTS = (0, 65535)

_PROTOCOLS = {
    "-1": "all",
    "all": "all",
    "6": "tcp",
    "tcp": "tcp",
    "17": "udp",
    "udp": "udp",
    "1": "icmp",
    "icmp": "icmp",
    "58": "icmpv6",
    "icmpv6": "icmpv6",
}

ADMIN_PORTS = {22: "ssh", 3389: "rdp", 5985: "winrm", 5986: "winrm-https"}
DB_PORTS = {
    1433: "mssql",
    1521: "oracle",
    3306: "mysql",
    5432: "postgres",
    5439: "redshift",
    6379: "redis",
    9042: "cassandra",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}
WEB_PORTS = {80, 443}


def protocol(value) -> str:
    v = str(value).lower()
    return _PROTOCOLS.get(v, v)


@dataclass(frozen=True)
class Perm:
    protocol: str
    from_port: int
    to_port: int
    net: cidr.Network
    allow: bool = True

    def matches(self, proto: str, port: int) -> bool:
        if self.protocol != "all" and self.protocol != proto:
            return False
        return self.from_port <= port <= self.to_port

    def covers_ports(self, proto: str, lo: int, hi: int) -> bool:
        if self.protocol != "all" and self.protocol != proto:
            return False
        return self.from_port <= lo and hi <= self.to_port

    def ports(self) -> str:
        if self.protocol == "all":
            return "all"
        if (self.from_port, self.to_port) == ALL_PORTS:
            return f"{self.protocol}/all"
        if self.from_port == self.to_port:
            return f"{self.protocol}/{self.from_port}"
        return f"{self.protocol}/{self.from_port}-{self.to_port}"


def _port_range(proto: str, lo, hi) -> tuple[int, int]:
    # Only TCP and UDP have ports. For ICMP the fields are type/code; treat the
    # rule as covering the whole protocol, which is what matters for exposure.
    if proto not in ("tcp", "udp"):
        return ALL_PORTS
    if lo is None or hi is None or int(lo) < 0 or int(hi) < 0:
        return ALL_PORTS
    return int(lo), int(hi)


def sg_perms(permissions: list[dict]) -> list[Perm]:
    """Flatten IpPermissions / IpPermissionsEgress.

    Rules that reference other security groups or prefix lists are skipped:
    their address ranges are not in the snapshot.
    """
    out = []
    for p in permissions or []:
        proto = protocol(p.get("IpProtocol", "-1"))
        lo, hi = _port_range(proto, p.get("FromPort"), p.get("ToPort"))
        for r in p.get("IpRanges") or []:
            out.append(Perm(proto, lo, hi, cidr.parse(r["CidrIp"])))
        for r in p.get("Ipv6Ranges") or []:
            out.append(Perm(proto, lo, hi, cidr.parse(r["CidrIpv6"])))
    return out


@dataclass(frozen=True)
class NaclEntry:
    number: int
    egress: bool
    perm: Perm


def nacl_entries(acl: dict) -> list[NaclEntry]:
    out = []
    for e in acl.get("Entries") or []:
        net = e.get("CidrBlock") or e.get("Ipv6CidrBlock")
        if not net:
            continue
        proto = protocol(e.get("Protocol", "-1"))
        pr = e.get("PortRange") or {}
        lo, hi = _port_range(proto, pr.get("From"), pr.get("To"))
        perm = Perm(proto, lo, hi, cidr.parse(net), allow=e.get("RuleAction") == "allow")
        out.append(NaclEntry(int(e["RuleNumber"]), bool(e.get("Egress")), perm))
    return sorted(out, key=lambda x: (x.egress, x.number))


def sources_for(perms: list[Perm], proto: str, port: int) -> list:
    """Every address allowed to reach (proto, port) by a set of allow rules."""
    return [p.net for p in perms if p.allow and p.matches(proto, port)]


def world_open(perms: list[Perm], proto: str, port: int) -> list[int]:
    """IP versions (4, 6) for which the union of rules covers the whole internet."""
    nets = sources_for(perms, proto, port)
    return [v for v in (4, 6) if cidr.covers_world(nets, v)]


def world_open_all(perms: list[Perm]) -> list[int]:
    nets = [p.net for p in perms if p.allow and p.protocol == "all"]
    return [v for v in (4, 6) if cidr.covers_world(nets, v)]


def world_open_ports(perms: list[Perm]) -> list[str]:
    """Port ranges open to the whole internet, as strings, for reporting."""
    out = []
    for p in perms:
        if not p.allow:
            continue
        candidates = [p.net]
        if p.net.prefixlen != 0:
            # a split rule (0.0.0.0/1 + 128.0.0.0/1) only counts as a whole
            candidates = sources_for(perms, p.protocol, p.from_port)
        if cidr.covers_world(candidates, p.net.version):
            s = p.ports()
            if s not in out:
                out.append(s)
    return out


@dataclass(frozen=True)
class Widening:
    protocol: str
    from_port: int
    to_port: int
    added: tuple  # newly allowed networks
    now: tuple = ()  # everything allowed for this segment after the change
    before: tuple = ()  # what the baseline allowed for it

    def ports(self) -> str:
        return Perm(self.protocol, self.from_port, self.to_port, cidr.WORLD4).ports()


def widened(old: list[Perm], new: list[Perm]) -> list[Widening]:
    """What `new` allows that `old` did not.

    Per protocol, the port space is cut at every rule boundary (old and new),
    so each segment is either fully inside or fully outside any rule. For each
    segment the old addresses are subtracted from the union of the new ones;
    whatever is left is new exposure. Protocol "all" is only covered by an old
    "all" rule, not by a mix of tcp and udp rules.
    """
    old = [o for o in old if o.allow]
    new = [n for n in new if n.allow]
    out: list[Widening] = []
    for proto in sorted({n.protocol for n in new}):
        mine = [n for n in new if n.protocol == proto]
        cuts = set()
        for p in mine + old:
            cuts.update((p.from_port, p.to_port + 1))
        edges = sorted(c for c in cuts if 0 <= c <= 65536)
        for lo, nxt in itertools.pairwise(edges):
            hi = nxt - 1
            now = [n.net for n in mine if n.from_port <= lo and hi <= n.to_port]
            if not now:
                continue
            if proto == "all":
                had = [o.net for o in old if o.protocol == "all"]
            else:
                had = [o.net for o in old if o.covers_ports(proto, lo, hi)]
            added = cidr.subtract(now, had)
            if added:
                out.append(
                    Widening(
                        proto,
                        lo,
                        hi,
                        tuple(added),
                        tuple(cidr.collapse(now)),
                        tuple(cidr.collapse(had)),
                    )
                )
    return _merge(out)


def _merge(ws: list[Widening]) -> list[Widening]:
    """Join adjacent port segments with identical added addresses."""
    ws = sorted(ws, key=lambda w: (w.protocol, w.from_port, w.to_port))
    out: list[Widening] = []
    for w in ws:
        if out:
            last = out[-1]
            if (
                last.protocol == w.protocol
                and last.to_port + 1 >= w.from_port
                and (last.added, last.now, last.before) == (w.added, w.now, w.before)
            ):
                out[-1] = Widening(
                    w.protocol,
                    last.from_port,
                    max(last.to_port, w.to_port),
                    w.added,
                    w.now,
                    w.before,
                )
                continue
        out.append(w)
    return out
