"""All scan checks. Each module exposes check(snapshot, routing) -> list[Finding]."""

from __future__ import annotations

from ..findings import Finding
from ..routing import analyse
from ..snapshot import Snapshot
from . import endpoints, nacls, security_groups, subnets

MODULES = (subnets, security_groups, nacls, endpoints)


def run(snap: Snapshot) -> list[Finding]:
    routing = analyse(snap)
    out: list[Finding] = []
    for m in MODULES:
        out.extend(m.check(snap, routing))
    return sort(out)


def sort(fs: list[Finding]) -> list[Finding]:
    return sorted(fs, key=lambda f: (-f.severity, f.rule_id, f.vpc_id, f.resource, f.detail))
