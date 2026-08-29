"""VPCE001-VPCE005: VPC endpoints for traffic that would otherwise use NAT.

Only private subnets whose route table sends all public IPv4 to NAT are
considered. A private subnet with no internet route cannot reach S3 or STS at
all without an endpoint; that is an availability problem, not egress.
"""

from __future__ import annotations

import json
import re

from ..findings import RULES, Finding, Severity
from ..routing import SubnetRouting
from ..snapshot import Snapshot

GATEWAY_SERVICES = {"s3": "VPCE001", "dynamodb": "VPCE002"}
INTERFACE_SERVICES = ("sts", "ecr.api", "ecr.dkr")
_LIVE = {"available", "pending", "pendingacceptance"}
_SERVICE = re.compile(r"^(?:cn\.)?com\.amazonaws\.(?:vpce\.)?[a-z]{2}(?:-gov)?-[a-z]+-\d\.(.+)$")


def service(name: str) -> str:
    """com.amazonaws.eu-west-1.ecr.api -> ecr.api"""
    m = _SERVICE.match(name or "")
    return m.group(1) if m else name


def _live(ep: dict) -> bool:
    return str(ep.get("State", "available")).lower() in _LIVE


def _as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def full_access(policy) -> bool:
    """Allow * on * to any principal with no condition."""
    if not policy:
        return False
    if isinstance(policy, str):
        try:
            policy = json.loads(policy)
        except json.JSONDecodeError:
            return False
    for st in _as_list(policy.get("Statement")):
        if st.get("Effect") != "Allow" or st.get("Condition"):
            continue
        if "NotAction" in st or "NotResource" in st or "NotPrincipal" in st:
            continue
        principal = st.get("Principal")
        if isinstance(principal, dict):
            principal = principal.get("AWS")
        if "*" not in _as_list(principal):
            continue
        actions = _as_list(st.get("Action"))
        if not any(a == "*" or (isinstance(a, str) and a.endswith(":*")) for a in actions):
            continue
        if "*" in _as_list(st.get("Resource")):
            return True
    return False


def check(snap: Snapshot, routing: list[SubnetRouting]) -> list[Finding]:
    out: list[Finding] = []
    eps = [e for e in snap.endpoints if _live(e)]

    for vpc in snap.vpc_ids():
        nat_subnets = [r for r in routing if r.vpc_id == vpc and r.nat_egress]
        if not nat_subnets:
            continue
        mine = [e for e in eps if e.get("VpcId") == vpc]

        by_rtb: dict[str, list[SubnetRouting]] = {}
        for r in nat_subnets:
            by_rtb.setdefault(r.route_table_id, []).append(r)

        for svc, rule in GATEWAY_SERVICES.items():
            covered: set[str] = set()
            vpc_wide = False
            for e in mine:
                if service(e.get("ServiceName")) != svc:
                    continue
                if e.get("VpcEndpointType", "Gateway") == "Gateway":
                    covered.update(e.get("RouteTableIds") or [])
                elif e.get("PrivateDnsEnabled"):
                    vpc_wide = True
            if vpc_wide:
                continue
            for rtb, subs in sorted(by_rtb.items()):
                if rtb in covered:
                    continue
                ids = ",".join(s.subnet_id for s in subs)
                out.append(
                    Finding(
                        rule,
                        RULES[rule].severity,
                        rtb,
                        vpc,
                        f"no {svc} gateway endpoint on {rtb}, used by {ids}",
                        {"subnets": [s.subnet_id for s in subs]},
                    )
                )

        for svc in INTERFACE_SERVICES:
            found = [
                e
                for e in mine
                if service(e.get("ServiceName")) == svc and e.get("VpcEndpointType") == "Interface"
            ]
            if not found:
                out.append(
                    Finding(
                        "VPCE003",
                        RULES["VPCE003"].severity,
                        vpc,
                        vpc,
                        f"no {svc} interface endpoint, "
                        f"{len(nat_subnets)} private subnet(s) use NAT",
                        {"service": svc, "subnets": [s.subnet_id for s in nat_subnets]},
                    )
                )
                continue
            for e in found:
                if not e.get("PrivateDnsEnabled"):
                    out.append(
                        Finding(
                            "VPCE004",
                            RULES["VPCE004"].severity,
                            e["VpcEndpointId"],
                            vpc,
                            f"{svc} endpoint {e['VpcEndpointId']} has private DNS disabled",
                            {"service": svc},
                        )
                    )

    for e in sorted(eps, key=lambda e: e["VpcEndpointId"]):
        if not full_access(e.get("PolicyDocument")):
            continue
        svc = service(e.get("ServiceName"))
        sev = Severity.MEDIUM if svc == "s3" else RULES["VPCE005"].severity
        out.append(
            Finding(
                "VPCE005",
                sev,
                e["VpcEndpointId"],
                e.get("VpcId", ""),
                f"{svc} {e.get('VpcEndpointType', 'Gateway').lower()} endpoint "
                f"{e['VpcEndpointId']} policy allows * to any principal",
                {"service": svc},
            )
        )
    return out


def gateway_services(snap: Snapshot, route_table_id: str | None) -> set[str]:
    """Services with a live gateway endpoint attached to the route table."""
    if not route_table_id:
        return set()
    return {
        service(e.get("ServiceName"))
        for e in snap.endpoints
        if _live(e)
        and e.get("VpcEndpointType", "Gateway") == "Gateway"
        and route_table_id in (e.get("RouteTableIds") or [])
    }
