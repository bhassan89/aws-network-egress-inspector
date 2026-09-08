"""egress-inspect command line."""

from __future__ import annotations

import argparse
import sys
from typing import TextIO

from . import __version__, checks, drift, report
from .findings import Finding, Severity
from .routing import analyse
from .snapshot import Snapshot, SnapshotError, load

EXIT_FINDINGS = 3
EXIT_ERROR = 2


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def _common(p: argparse.ArgumentParser, formats=report.FORMATS) -> None:
    p.add_argument("-o", "--output", choices=formats, default="table", help="output format")
    p.add_argument("--vpc", metavar="VPC_ID", help="only look at this VPC")


def _filters(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--fail-on",
        type=_severity,
        metavar="SEVERITY",
        help="exit 3 if any finding is at or above this severity",
    )
    p.add_argument(
        "--min-severity",
        type=_severity,
        default=Severity.INFO,
        metavar="SEVERITY",
        help="drop findings below this severity from the output",
    )


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="egress-inspect",
        description="Audit VPC snapshots for public exposure and unrestricted egress.",
    )
    p.add_argument("--version", action="version", version=f"egress-inspect {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="report findings for a snapshot")
    s.add_argument("snapshot", help="snapshot JSON file or directory of describe-* output")
    _common(s)
    _filters(s)

    d = sub.add_parser("drift", help="report exposure added since a baseline snapshot")
    d.add_argument("snapshot", help="current snapshot")
    d.add_argument("--baseline", required=True, help="baseline snapshot to compare against")
    _common(d)
    _filters(d)

    n = sub.add_parser("subnets", help="show how each subnet is classified and why")
    n.add_argument("snapshot")
    _common(n, formats=("table", "json"))

    c = sub.add_parser("collect", help="write a snapshot from a live account (needs boto3)")
    c.add_argument("--profile")
    c.add_argument("--region")
    c.add_argument("--vpc-id", action="append", dest="vpc_ids", metavar="VPC_ID")
    c.add_argument("-w", "--write", metavar="FILE", help="output file (default stdout)")

    sub.add_parser("version", help="print the version")
    return p


def _load(path: str, vpc: str | None) -> Snapshot:
    snap = load(path)
    return snap.only_vpc(vpc) if vpc else snap


def _finish(args, findings: list[Finding], snap: Snapshot, out: TextIO) -> int:
    shown = [f for f in findings if f.severity >= args.min_severity]
    report.write(args.output, shown, out, source=snap.source, region=snap.region)
    if args.fail_on is not None and any(f.severity >= args.fail_on for f in shown):
        return EXIT_FINDINGS
    return 0


def run(argv: list[str] | None = None, out: TextIO | None = None, err: TextIO | None = None) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    args = parser().parse_args(argv)
    try:
        if args.command == "version":
            out.write(f"egress-inspect {__version__}\n")
            return 0
        if args.command == "collect":
            from .collect import CollectError, collect

            try:
                if args.write:
                    with open(args.write, "w", encoding="utf-8") as fh:
                        collect(fh, args.profile, args.region, args.vpc_ids)
                else:
                    collect(out, args.profile, args.region, args.vpc_ids)
            except CollectError as e:
                err.write(f"egress-inspect: {e}\n")
                return EXIT_ERROR
            return 0

        snap = _load(args.snapshot, args.vpc)
        if args.command == "subnets":
            routing = analyse(snap)
            if args.output == "json":
                report.subnets_json(routing, out)
            else:
                report.subnets_table(routing, out)
            return 0
        if args.command == "scan":
            return _finish(args, checks.run(snap), snap, out)
        if args.command == "drift":
            base = _load(args.baseline, args.vpc)
            return _finish(args, drift.compare(base, snap), snap, out)
    except SnapshotError as e:
        err.write(f"egress-inspect: {e}\n")
        return EXIT_ERROR
    return EXIT_ERROR


def main() -> None:
    sys.exit(run())
