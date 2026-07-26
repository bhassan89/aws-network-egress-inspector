"""SG001-SG005: security group rules open to or from the whole internet."""

from __future__ import annotations

from ..findings import RULES, Finding
from ..perms import ADMIN_PORTS, DB_PORTS, sg_perms, world_open, world_open_all, world_open_ports
from ..routing import SubnetRouting
from ..snapshot import Snapshot, tag
from .exposure import reachable_addresses

_WORLD = {4: "0.0.0.0/0", 6: "::/0"}
_WEB = {"tcp/80", "tcp/443"}


def _world(versions: list[int]) -> str:
    return ",".join(_WORLD[v] for v in versions)


def _label(sg: dict) -> str:
    return f"{sg['GroupId']} ({sg.get('GroupName') or tag(sg)})"


def _open_ports(perms, ports: dict[int, str]) -> list[str]:
    hits = []
    for port, name in sorted(ports.items()):
        versions = world_open(perms, "tcp", port)
        if versions:
            hits.append(f"{name}/{port} from {_world(versions)}")
    return hits


def attachments(snap: Snapshot) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for eni in snap.interfaces:
        for g in eni.get("Groups") or []:
            out.setdefault(g["GroupId"], []).append(eni)
    return out


def check(snap: Snapshot, routing: list[SubnetRouting]) -> list[Finding]:
    out: list[Finding] = []
    subnets = {r.subnet_id: r for r in routing}
    attached = attachments(snap)

    for sg in sorted(snap.security_groups, key=lambda g: g["GroupId"]):
        gid, vpc = sg["GroupId"], sg.get("VpcId", "")
        ingress = sg_perms(sg.get("IpPermissions"))
        egress = sg_perms(sg.get("IpPermissionsEgress"))
        enis = attached.get(gid, [])
        ctx = {"interfaces": sorted(e["NetworkInterfaceId"] for e in enis)}

        def add(rule: str, detail: str, gid=gid, vpc=vpc, ctx=ctx) -> None:
            out.append(Finding(rule, RULES[rule].severity, gid, vpc, detail, dict(ctx)))

        all_open = world_open_all(ingress)
        if all_open:
            add("SG004", f"{_label(sg)} all protocols from {_world(all_open)}")
        else:
            admin = _open_ports(ingress, ADMIN_PORTS)
            if admin:
                add("SG002", f"{_label(sg)} {', '.join(admin)}")
            db = _open_ports(ingress, DB_PORTS)
            if db:
                add("SG003", f"{_label(sg)} {', '.join(db)}")

        eg = world_open_all(egress)
        if eg:
            add("SG001", f"{_label(sg)} all protocols to {_world(eg)}")

        risky = [p for p in world_open_ports(ingress) if p not in _WEB]
        if not risky:
            continue
        for eni in sorted(enis, key=lambda e: e["NetworkInterfaceId"]):
            addrs = reachable_addresses(eni, subnets.get(eni.get("SubnetId", "")))
            if not addrs:
                continue
            add(
                "SG005",
                f"{_label(sg)} on {eni['NetworkInterfaceId']} ({','.join(addrs)}) "
                f"in {eni.get('SubnetId')}: {','.join(risky)}",
            )
    return out
