"""Work out which route table a subnet really uses and where its traffic goes.

A subnet uses the route table explicitly associated with it, or the VPC's main
route table when there is no explicit association. Within the table, AWS picks
the longest matching prefix, so a 0.0.0.0/0 route to NAT does not carry
anything that a more specific route already claims. `effective_targets`
replays that: it walks routes from most to least specific and hands each
target only the addresses nobody more specific took.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import cidr
from .snapshot import Snapshot, tag

PUBLIC4 = cidr.subtract([cidr.WORLD4], cidr._PRIVATE4)
PUBLIC6 = cidr.subtract([cidr.WORLD6], cidr._PRIVATE6)


@dataclass
class Route:
    destination: cidr.Network
    target_kind: str  # igw, nat, eigw, instance, tgw, pcx, vgw, gwlbe, local, other
    target_id: str


@dataclass
class SubnetRouting:
    subnet_id: str
    vpc_id: str
    name: str
    az: str
    cidrs: list
    route_table_id: str | None
    explicit: bool
    routes: list[Route] = field(default_factory=list)
    effective: dict[str, list] = field(default_factory=dict)  # target kind -> addresses

    @property
    def igw_routes(self) -> list[Route]:
        return [r for r in self.routes if r.target_kind == "igw"]

    @property
    def public(self) -> bool:
        # AWS's own definition: a subnet with a route to an internet gateway.
        return bool(self.igw_routes)

    def reaches(self, kind: str, version: int) -> list:
        return [n for n in self.effective.get(kind, []) if n.version == version]

    def unrestricted(self, kind: str, version: int) -> bool:
        """True if every public address of that IP version goes to `kind`.

        Addresses routed `local` are left out: VPC IPv6 ranges (and the odd
        VPC using public IPv4 space) are public but never leave the VPC.
        """
        public = cidr.subtract(
            PUBLIC4 if version == 4 else PUBLIC6, self.effective.get("local", [])
        )
        mine = self.reaches(kind, version)
        return bool(mine) and cidr.covers_all(mine, public)

    @property
    def nat_egress(self) -> bool:
        return not self.public and self.unrestricted("nat", 4)

    @property
    def eigw_egress(self) -> bool:
        return not self.public and self.unrestricted("eigw", 6)

    @property
    def kind(self) -> str:
        if self.route_table_id is None:
            return "unknown"
        if self.public:
            return "public"
        if self.reaches("nat", 4) or self.reaches("eigw", 6):
            return "private-nat"
        for k in ("tgw", "instance", "gwlbe", "vgw", "pcx"):
            for v in (4, 6):
                if cidr.has_public(self.reaches(k, v)):
                    return f"private-{k}"
        return "isolated"

    def egress_summary(self) -> str:
        parts = []
        for k, nets in sorted(self.effective.items()):
            if k == "local" or not cidr.has_public(nets):
                continue
            ids = sorted({r.target_id for r in self.routes if r.target_kind == k})
            parts.append(f"{k}:{'/'.join(ids)}")
        return " ".join(parts) or "-"


def _target(route: dict) -> tuple[str, str]:
    gw = route.get("GatewayId") or ""
    if gw.startswith("igw-"):
        return "igw", gw
    if gw == "local":
        return "local", gw
    if gw.startswith("vgw-"):
        return "vgw", gw
    if gw.startswith("vpce-"):
        return "gwlbe", gw
    if route.get("NatGatewayId"):
        return "nat", route["NatGatewayId"]
    if route.get("EgressOnlyInternetGatewayId"):
        return "eigw", route["EgressOnlyInternetGatewayId"]
    if route.get("TransitGatewayId"):
        return "tgw", route["TransitGatewayId"]
    if route.get("VpcPeeringConnectionId"):
        return "pcx", route["VpcPeeringConnectionId"]
    if route.get("VpcEndpointId"):
        return "gwlbe", route["VpcEndpointId"]
    if route.get("InstanceId"):
        return "instance", route["InstanceId"]
    if route.get("NetworkInterfaceId"):
        return "instance", route["NetworkInterfaceId"]
    return "other", gw or "?"


def parse_routes(rtb: dict) -> list[Route]:
    out = []
    for r in rtb.get("Routes") or []:
        if r.get("State") == "blackhole":
            continue
        dest = r.get("DestinationCidrBlock") or r.get("DestinationIpv6CidrBlock")
        if not dest:
            # prefix-list routes (gateway endpoints, managed lists) are handled separately
            continue
        kind, tid = _target(r)
        out.append(Route(cidr.parse(dest), kind, tid))
    return out


def effective_targets(routes: list[Route]) -> dict[str, list]:
    """Longest-prefix match: which addresses each target kind actually gets."""
    taken: list = []
    result: dict[str, list] = {}
    for r in sorted(routes, key=lambda r: (r.destination.version, -r.destination.prefixlen)):
        gets = cidr.subtract([r.destination], taken)
        if gets:
            result.setdefault(r.target_kind, []).extend(gets)
        taken.append(r.destination)
    return {k: cidr.collapse(v) for k, v in result.items()}


def main_route_table(snap: Snapshot, vpc_id: str) -> dict | None:
    for rtb in snap.route_tables:
        if rtb.get("VpcId") != vpc_id:
            continue
        if any(a.get("Main") for a in rtb.get("Associations") or []):
            return rtb
    return None


def route_table_for(snap: Snapshot, subnet: dict) -> tuple[dict | None, bool]:
    """Return (route table, explicitly associated)."""
    sid = subnet["SubnetId"]
    for rtb in snap.route_tables:
        for a in rtb.get("Associations") or []:
            if a.get("SubnetId") == sid and a.get("AssociationState", {}).get(
                "State", "associated"
            ) in ("associated", "associating"):
                return rtb, True
    return main_route_table(snap, subnet["VpcId"]), False


def subnet_cidrs(subnet: dict) -> list:
    nets = []
    if subnet.get("CidrBlock"):
        nets.append(cidr.parse(subnet["CidrBlock"]))
    for a in subnet.get("Ipv6CidrBlockAssociationSet") or []:
        if a.get("Ipv6CidrBlockState", {}).get("State", "associated") == "associated":
            nets.append(cidr.parse(a["Ipv6CidrBlock"]))
    return nets


def analyse_subnet(snap: Snapshot, subnet: dict) -> SubnetRouting:
    rtb, explicit = route_table_for(snap, subnet)
    routes = parse_routes(rtb) if rtb else []
    return SubnetRouting(
        subnet_id=subnet["SubnetId"],
        vpc_id=subnet["VpcId"],
        name=tag(subnet),
        az=subnet.get("AvailabilityZone", ""),
        cidrs=subnet_cidrs(subnet),
        route_table_id=rtb["RouteTableId"] if rtb else None,
        explicit=explicit,
        routes=routes,
        effective=effective_targets(routes),
    )


def analyse(snap: Snapshot) -> list[SubnetRouting]:
    return [analyse_subnet(snap, s) for s in sorted(snap.subnets, key=lambda s: s["SubnetId"])]
