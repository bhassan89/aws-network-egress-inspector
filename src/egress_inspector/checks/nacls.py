"""NACL001/NACL002: network ACLs that allow everything.

NACL entries are evaluated in rule-number order and the first match wins.
Only entries for all protocols decide whether "everything" is allowed; an
earlier port-specific deny makes a hole but does not change the answer, so it
is mentioned in the detail.
"""

from __future__ import annotations

from .. import cidr
from ..findings import RULES, Finding
from ..perms import nacl_entries
from ..routing import SubnetRouting
from ..snapshot import Snapshot, tag

_WORLD = {4: "0.0.0.0/0", 6: "::/0"}


def allowed_all_protocols(entries) -> tuple[list, list[int]]:
    """Addresses for which all protocols are allowed, and the deciding rule numbers."""
    remaining = [cidr.WORLD4, cidr.WORLD6]
    allowed: list = []
    deciding: list[int] = []
    for e in entries:
        if e.perm.protocol != "all":
            continue
        part = cidr.intersect(remaining, [e.perm.net])
        if not part:
            continue
        if e.perm.allow:
            allowed.extend(part)
            deciding.append(e.number)
        remaining = cidr.subtract(remaining, [e.perm.net])
    return cidr.collapse(allowed), deciding


def check(snap: Snapshot, routing: list[SubnetRouting]) -> list[Finding]:
    out: list[Finding] = []
    for acl in sorted(snap.network_acls, key=lambda a: a["NetworkAclId"]):
        entries = nacl_entries(acl)
        subnets = sorted(a["SubnetId"] for a in acl.get("Associations") or [] if a.get("SubnetId"))
        name = tag(acl)
        label = acl["NetworkAclId"] + (f" ({name})" if name else "")
        if acl.get("IsDefault"):
            label += " [default]"
        for egress, rule, word in ((False, "NACL001", "from"), (True, "NACL002", "to")):
            mine = [e for e in entries if e.egress == egress]
            allowed, deciding = allowed_all_protocols(mine)
            versions = [v for v in (4, 6) if cidr.covers_world(allowed, v)]
            if not versions:
                continue
            first = min(deciding)
            holes = [
                e.number
                for e in mine
                if not e.perm.allow and e.perm.protocol != "all" and e.number < first
            ]
            detail = (
                f"{label} rule {','.join(map(str, deciding))} allows all "
                f"{word} {','.join(_WORLD[v] for v in versions)}, {len(subnets)} subnet(s)"
            )
            if holes:
                detail += f", after port-specific deny {','.join(map(str, holes))}"
            out.append(
                Finding(
                    rule,
                    RULES[rule].severity,
                    acl["NetworkAclId"],
                    acl.get("VpcId", ""),
                    detail,
                    {"subnets": subnets},
                )
            )
    return out
