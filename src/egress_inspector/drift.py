"""Compare a snapshot with a baseline and report what got more exposed.

Only changes that widen exposure are reported. Removed rules, deleted subnets
and narrowed ranges are fine and stay quiet.
"""

from __future__ import annotations

import math

from . import cidr
from .checks import sort
from .checks.endpoints import GATEWAY_SERVICES, gateway_services
from .checks.exposure import public_addresses, reachable_addresses
from .findings import Finding, Severity
from .perms import ADMIN_PORTS, DB_PORTS, Widening, nacl_entries, sg_perms, widened
from .routing import SubnetRouting, analyse
from .snapshot import Snapshot, tag

_SENSITIVE = set(ADMIN_PORTS) | set(DB_PORTS)


def _world_in(nets) -> bool:
    return any(cidr.covers_world(nets, v) for v in (4, 6))


def _sensitive(w: Widening) -> bool:
    if w.protocol == "all":
        return True
    return w.protocol == "tcp" and any(w.from_port <= p <= w.to_port for p in _SENSITIVE)


def _ingress_severity(w: Widening) -> Severity:
    if _world_in(w.now):
        return Severity.HIGH if _sensitive(w) else Severity.MEDIUM
    if cidr.has_public(w.added):
        return Severity.MEDIUM
    return Severity.LOW


def _egress_severity(w: Widening) -> Severity:
    if _world_in(w.now):
        return Severity.MEDIUM
    if cidr.has_public(w.added):
        return Severity.LOW
    return Severity.INFO


def _describe(w: Widening) -> str:
    was = cidr.describe(w.before) if w.before else "nothing"
    return f"{w.ports()} now {cidr.describe(w.now)}, was {was} (+{_count(cidr.size(w.added))})"


def _count(n: int) -> str:
    if n < 1 << 20:
        return f"{n} addresses"
    return f"~2^{round(math.log2(n))} addresses"


def _sg_drift(base: Snapshot, cur: Snapshot) -> list[Finding]:
    out = []
    for sg in sorted(cur.security_groups, key=lambda g: g["GroupId"]):
        gid = sg["GroupId"]
        old = base.security_group(gid)
        label = f"{gid} ({sg.get('GroupName') or tag(sg)})"
        for key, rule, sev_fn in (
            ("IpPermissions", "DRIFT002", _ingress_severity),
            ("IpPermissionsEgress", "DRIFT003", _egress_severity),
        ):
            before = sg_perms(old.get(key)) if old else []
            after = sg_perms(sg.get(key))
            for w in widened(before, after):
                if old is None and not cidr.has_public(w.added):
                    continue  # a brand-new group allowing internal ranges is normal
                out.append(
                    Finding(
                        rule,
                        sev_fn(w),
                        gid,
                        sg.get("VpcId", ""),
                        f"{label} {_describe(w)}" + (" [new group]" if old is None else ""),
                        {"ports": w.ports(), "added": [str(n) for n in w.added]},
                    )
                )
    return out


def _nacl_drift(base: Snapshot, cur: Snapshot) -> list[Finding]:
    out = []
    old_acls = {a["NetworkAclId"]: a for a in base.network_acls}
    for acl in sorted(cur.network_acls, key=lambda a: a["NetworkAclId"]):
        aid = acl["NetworkAclId"]
        old = old_acls.get(aid)
        if old is None:
            continue  # new ACLs are covered by NACL001/NACL002 in a normal scan
        for egress, word in ((False, "inbound"), (True, "outbound")):
            before = [e.perm for e in nacl_entries(old) if e.egress == egress]
            after = [e.perm for e in nacl_entries(acl) if e.egress == egress]
            for w in widened(before, after):
                if not cidr.has_public(w.added):
                    continue
                out.append(
                    Finding(
                        "DRIFT005",
                        Severity.MEDIUM if _world_in(w.now) else Severity.LOW,
                        aid,
                        acl.get("VpcId", ""),
                        f"{aid} {word} {_describe(w)}",
                        {"direction": word, "added": [str(n) for n in w.added]},
                    )
                )
    return out


def _subnet_drift(
    base: Snapshot, cur: Snapshot, br: dict[str, SubnetRouting], cr: list[SubnetRouting]
) -> list[Finding]:
    out = []
    for r in cr:
        old = br.get(r.subnet_id)
        label = f"{r.subnet_id} ({r.name})" if r.name else r.subnet_id
        if r.public and not (old and old.public):
            igws = ",".join(sorted({x.target_id for x in r.igw_routes}))
            was = old.kind if old else "new subnet"
            how = "explicit" if r.explicit else "main table"
            out.append(
                Finding(
                    "DRIFT001",
                    Severity.HIGH,
                    r.subnet_id,
                    r.vpc_id,
                    f"{label} now routes to {igws} via {r.route_table_id} ({how}), was {was}",
                    {"route_table": r.route_table_id},
                )
            )
            continue
        if r.public or old is None or old.public:
            continue
        if r.nat_egress and not old.nat_egress:
            out.append(
                Finding(
                    "DRIFT006",
                    Severity.MEDIUM,
                    r.subnet_id,
                    r.vpc_id,
                    f"{label} gained unrestricted NAT egress via {r.route_table_id}, "
                    f"was {old.kind}",
                    {"route_table": r.route_table_id},
                )
            )
        if r.nat_egress:
            lost = gateway_services(base, old.route_table_id) - gateway_services(
                cur, r.route_table_id
            )
            for svc in sorted(lost & set(GATEWAY_SERVICES)):
                out.append(
                    Finding(
                        "DRIFT006",
                        Severity.MEDIUM,
                        r.subnet_id,
                        r.vpc_id,
                        f"{label} lost {svc} gateway endpoint, {svc} traffic now goes through NAT",
                        {"route_table": r.route_table_id, "service": svc},
                    )
                )
    return out


def _eni_drift(base: Snapshot, cur: Snapshot, cr: list[SubnetRouting]) -> list[Finding]:
    out = []
    old = {e["NetworkInterfaceId"]: e for e in base.interfaces}
    subnets = {r.subnet_id: r for r in cr}
    for eni in sorted(cur.interfaces, key=lambda e: e["NetworkInterfaceId"]):
        eid = eni["NetworkInterfaceId"]
        v4, v6 = public_addresses(eni)
        before = set()
        if eid in old:
            b4, b6 = public_addresses(old[eid])
            before = set(b4) | set(b6)
        new = [a for a in v4 + v6 if a not in before]
        if not new:
            continue
        reachable = set(reachable_addresses(eni, subnets.get(eni.get("SubnetId", ""))))
        live = [a for a in new if a in reachable]
        desc = eni.get("Description") or eni.get("InterfaceType") or ""
        out.append(
            Finding(
                "DRIFT004",
                Severity.HIGH if live else Severity.MEDIUM,
                eid,
                eni.get("VpcId", ""),
                f"{eid} {','.join(new)} in {eni.get('SubnetId')}"
                + (" reachable" if live else " not routed")
                + (f" ({desc})" if desc else ""),
                {"addresses": new},
            )
        )
    return out


def compare(base: Snapshot, cur: Snapshot) -> list[Finding]:
    br = {r.subnet_id: r for r in analyse(base)}
    cr = analyse(cur)
    out: list[Finding] = []
    out.extend(_subnet_drift(base, cur, br, cr))
    out.extend(_sg_drift(base, cur))
    out.extend(_eni_drift(base, cur, cr))
    out.extend(_nacl_drift(base, cur))
    return sort(out)
