"""Table and JSON output."""

from __future__ import annotations

import json
from collections import Counter
from typing import TextIO

from .findings import Finding, Severity
from .routing import SubnetRouting

FORMATS = ("table", "json")


def _table(rows: list[list[str]], out: TextIO) -> None:
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]) - 1)]
    for r in rows:
        cells = [c.ljust(w) for c, w in zip(r, widths, strict=False)] + [r[-1]]
        out.write("  ".join(cells).rstrip() + "\n")


def table(findings: list[Finding], out: TextIO) -> None:
    if not findings:
        out.write("no findings\n")
        return
    rows = [["SEVERITY", "RULE", "RESOURCE", "VPC", "DETAIL"]]
    rows += [[str(f.severity), f.rule_id, f.resource, f.vpc_id, f.detail] for f in findings]
    _table(rows, out)


def summary(findings: list[Finding]) -> dict[str, int]:
    c = Counter(str(f.severity) for f in findings)
    return {str(s): c.get(str(s), 0) for s in sorted(Severity, reverse=True)}


def as_json(findings: list[Finding], out: TextIO, source: str = "", region: str = "") -> None:
    doc = {
        "source": source,
        "region": region,
        "summary": summary(findings),
        "findings": [f.to_dict() for f in findings],
    }
    json.dump(doc, out, indent=2, sort_keys=False)
    out.write("\n")


def write(
    fmt: str, findings: list[Finding], out: TextIO, source: str = "", region: str = ""
) -> None:
    if fmt == "json":
        as_json(findings, out, source, region)
    else:
        table(findings, out)


def subnets_table(routing: list[SubnetRouting], out: TextIO) -> None:
    rows = [["SUBNET", "NAME", "AZ", "CIDR", "ROUTE TABLE", "ASSOC", "CLASS", "EGRESS"]]
    for r in sorted(routing, key=lambda r: (r.vpc_id, r.kind, r.az, r.subnet_id)):
        rows.append(
            [
                r.subnet_id,
                r.name or "-",
                r.az,
                ",".join(str(c) for c in r.cidrs),
                r.route_table_id or "-",
                "explicit" if r.explicit else "main",
                r.kind,
                r.egress_summary(),
            ]
        )
    _table(rows, out)


def subnets_json(routing: list[SubnetRouting], out: TextIO) -> None:
    doc = [
        {
            "subnet_id": r.subnet_id,
            "vpc_id": r.vpc_id,
            "name": r.name,
            "az": r.az,
            "cidrs": [str(c) for c in r.cidrs],
            "route_table_id": r.route_table_id,
            "association": "explicit" if r.explicit else "main",
            "class": r.kind,
            "effective": {k: [str(n) for n in v] for k, v in sorted(r.effective.items())},
        }
        for r in routing
    ]
    json.dump(doc, out, indent=2)
    out.write("\n")
