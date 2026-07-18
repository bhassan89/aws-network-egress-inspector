"""NET001-NET004: subnet routing and stray public addresses."""

from __future__ import annotations

from ..findings import RULES, Finding
from ..routing import SubnetRouting
from ..snapshot import Snapshot
from .exposure import public_addresses


def _label(r: SubnetRouting) -> str:
    return f"{r.subnet_id} ({r.name})" if r.name else r.subnet_id


def check(snap: Snapshot, routing: list[SubnetRouting]) -> list[Finding]:
    out: list[Finding] = []
    by_id = {r.subnet_id: r for r in routing}
    for r in routing:
        if r.public and not r.explicit:
            dests = ", ".join(f"{x.destination} -> {x.target_id}" for x in r.igw_routes)
            out.append(
                Finding(
                    "NET001",
                    RULES["NET001"].severity,
                    r.subnet_id,
                    r.vpc_id,
                    f"{_label(r)} uses main route table {r.route_table_id}: {dests}",
                    {"route_table": r.route_table_id},
                )
            )
        if r.nat_egress:
            nats = sorted({x.target_id for x in r.routes if x.target_kind == "nat"})
            out.append(
                Finding(
                    "NET002",
                    RULES["NET002"].severity,
                    r.subnet_id,
                    r.vpc_id,
                    f"{_label(r)} all public IPv4 -> {','.join(nats)} via {r.route_table_id}",
                    {"route_table": r.route_table_id, "nat": nats},
                )
            )
        if r.eigw_egress:
            gws = sorted({x.target_id for x in r.routes if x.target_kind == "eigw"})
            out.append(
                Finding(
                    "NET003",
                    RULES["NET003"].severity,
                    r.subnet_id,
                    r.vpc_id,
                    f"{_label(r)} all public IPv6 -> {','.join(gws)} via {r.route_table_id}",
                    {"route_table": r.route_table_id},
                )
            )

    for eni in snap.interfaces:
        v4, _ = public_addresses(eni)
        r = by_id.get(eni.get("SubnetId", ""))
        if not v4 or r is None:
            continue
        if any(x.destination.version == 4 for x in r.igw_routes):
            continue
        out.append(
            Finding(
                "NET004",
                RULES["NET004"].severity,
                eni["NetworkInterfaceId"],
                eni.get("VpcId", r.vpc_id),
                f"{','.join(v4)} on {eni['NetworkInterfaceId']} in {_label(r)}, class {r.kind}",
                {"subnet": r.subnet_id},
            )
        )
    return out
