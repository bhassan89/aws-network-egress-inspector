"""Normalised permission rules for security groups and network ACLs.

Both describe "protocol, port range, address range". Turning them into the
same flat shape lets the checks and the drift comparison share one piece of
logic for "which addresses can reach this port".
"""

from __future__ import annotations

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
