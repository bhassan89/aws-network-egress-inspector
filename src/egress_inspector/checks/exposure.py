"""Which network interfaces can be reached from the internet."""

from __future__ import annotations

from ..routing import SubnetRouting


def public_addresses(eni: dict) -> tuple[list[str], list[str]]:
    """Public IPv4 addresses and IPv6 addresses on an interface.

    IPv6 addresses in AWS are globally unique, so every one counts; whether it
    is reachable depends on the subnet having ::/0 to an internet gateway.
    """
    v4: list[str] = []
    assoc = eni.get("Association") or {}
    if assoc.get("PublicIp"):
        v4.append(assoc["PublicIp"])
    for p in eni.get("PrivateIpAddresses") or []:
        ip = (p.get("Association") or {}).get("PublicIp")
        if ip and ip not in v4:
            v4.append(ip)
    v6 = [a["Ipv6Address"] for a in eni.get("Ipv6Addresses") or [] if a.get("Ipv6Address")]
    return v4, v6


def reachable_addresses(eni: dict, subnet: SubnetRouting | None) -> list[str]:
    """Public addresses that the subnet's route table actually connects to an IGW."""
    if subnet is None:
        return []
    v4, v6 = public_addresses(eni)
    versions = {r.destination.version for r in subnet.igw_routes}
    out = []
    if 4 in versions:
        out.extend(v4)
    if 6 in versions:
        out.extend(v6)
    return out
