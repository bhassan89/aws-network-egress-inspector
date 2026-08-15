"""Table, JSON and SARIF output."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import PurePath
from typing import TextIO

from . import __version__
from .findings import RULES, Finding, Severity
from .routing import SubnetRouting

FORMATS = ("table", "json", "sarif")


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


def _level(s: Severity) -> str:
    if s >= Severity.HIGH:
        return "error"
    if s == Severity.MEDIUM:
        return "warning"
    return "note"


_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def sarif(findings: list[Finding], out: TextIO, source: str = "") -> None:
    rules = [
        {
            "id": r.id,
            "name": r.title,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "defaultConfiguration": {"level": _level(r.severity)},
            "properties": {
                "security-severity": _SECURITY_SEVERITY[r.severity],
                "tags": ["security", "aws", "network"],
            },
        }
        for r in RULES.values()
    ]
    results = []
    for f in findings:
        loc: dict = {
            "logicalLocations": [
                {"fullyQualifiedName": f"{f.vpc_id}/{f.resource}", "kind": "resource"}
            ]
        }
        if source:
            loc["physicalLocation"] = {"artifactLocation": {"uri": PurePath(source).as_posix()}}
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _level(f.severity),
                "message": {"text": f"{f.title}: {f.detail}"},
                "locations": [loc],
                "partialFingerprints": {"resource/v1": f"{f.rule_id}/{f.resource}/{f.detail}"},
                "properties": {"security-severity": _SECURITY_SEVERITY[f.severity]},
            }
        )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "egress-inspect",
                        "informationUri": "https://github.com/bhassan89/aws-network-egress-inspector",
                        "version": __version__,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    json.dump(doc, out, indent=2)
    out.write("\n")


def write(
    fmt: str, findings: list[Finding], out: TextIO, source: str = "", region: str = ""
) -> None:
    if fmt == "json":
        as_json(findings, out, source, region)
    elif fmt == "sarif":
        sarif(findings, out, source)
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
