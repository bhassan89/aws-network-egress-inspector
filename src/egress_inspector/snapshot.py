"""Load a VPC snapshot.

A snapshot is the raw output of the `aws ec2 describe-*` calls, either merged
into one JSON object (what `egress-inspect collect` writes) or as a directory
of the individual files:

    aws ec2 describe-subnets > snap/subnets.json
    aws ec2 describe-route-tables > snap/route-tables.json
    ...

Only the top-level keys matter, file names do not.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

KEYS = (
    "Vpcs",
    "Subnets",
    "RouteTables",
    "SecurityGroups",
    "NetworkAcls",
    "VpcEndpoints",
    "InternetGateways",
    "EgressOnlyInternetGateways",
    "NatGateways",
    "NetworkInterfaces",
)


class SnapshotError(Exception):
    pass


def tag(obj: dict, key: str = "Name") -> str:
    for t in obj.get("Tags") or []:
        if t.get("Key") == key:
            return t.get("Value", "")
    return ""


@dataclass
class Snapshot:
    data: dict
    source: str = ""
    region: str = ""
    _subnets: dict = field(default_factory=dict, repr=False)
    _rtbs: dict = field(default_factory=dict, repr=False)
    _sgs: dict = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        for k in KEYS:
            self.data.setdefault(k, [])
        self._subnets = {s["SubnetId"]: s for s in self.subnets}
        self._rtbs = {r["RouteTableId"]: r for r in self.route_tables}
        self._sgs = {g["GroupId"]: g for g in self.security_groups}
        if not self.region:
            self.region = self.data.get("Region") or _guess_region(self.data)

    # raw lists, in the shape the AWS CLI returns them
    @property
    def vpcs(self) -> list[dict]:
        return self.data["Vpcs"]

    @property
    def subnets(self) -> list[dict]:
        return self.data["Subnets"]

    @property
    def route_tables(self) -> list[dict]:
        return self.data["RouteTables"]

    @property
    def security_groups(self) -> list[dict]:
        return self.data["SecurityGroups"]

    @property
    def network_acls(self) -> list[dict]:
        return self.data["NetworkAcls"]

    @property
    def endpoints(self) -> list[dict]:
        return self.data["VpcEndpoints"]

    @property
    def nat_gateways(self) -> list[dict]:
        return self.data["NatGateways"]

    @property
    def interfaces(self) -> list[dict]:
        return self.data["NetworkInterfaces"]

    def subnet(self, subnet_id: str) -> dict | None:
        return self._subnets.get(subnet_id)

    def route_table(self, rtb_id: str) -> dict | None:
        return self._rtbs.get(rtb_id)

    def security_group(self, group_id: str) -> dict | None:
        return self._sgs.get(group_id)

    def vpc_ids(self) -> list[str]:
        ids = {v["VpcId"] for v in self.vpcs}
        ids |= {s["VpcId"] for s in self.subnets}
        return sorted(ids)

    def only_vpc(self, vpc_id: str) -> Snapshot:
        """A copy restricted to one VPC."""

        def mine(obj: dict) -> bool:
            if obj.get("VpcId") == vpc_id:
                return True
            return any(a.get("VpcId") == vpc_id for a in obj.get("Attachments") or [])

        data = {k: [o for o in self.data[k] if mine(o)] for k in KEYS}
        return Snapshot(data, source=self.source, region=self.region)


def _guess_region(data: dict) -> str:
    for s in data.get("Subnets", []):
        az = s.get("AvailabilityZone", "")
        m = re.match(r"^([a-z]{2}(?:-gov)?-[a-z]+-\d)[a-z]$", az)
        if m:
            return m.group(1)
    return ""


def _merge(into: dict, doc: dict, where: str) -> None:
    if not isinstance(doc, dict):
        raise SnapshotError(f"{where}: expected a JSON object at the top level")
    for k, v in doc.items():
        if k == "Region":
            into["Region"] = v
            continue
        if k not in KEYS:
            continue
        if not isinstance(v, list):
            raise SnapshotError(f"{where}: {k} should be a list")
        into.setdefault(k, []).extend(v)


def load(path: str | Path) -> Snapshot:
    p = Path(path)
    data: dict = {}
    if p.is_dir():
        files = sorted(p.glob("*.json"))
        if not files:
            raise SnapshotError(f"{p}: no .json files")
        for f in files:
            _merge(data, _read(f), str(f))
    else:
        _merge(data, _read(p), str(p))
    if not any(data.get(k) for k in KEYS):
        raise SnapshotError(f"{p}: none of {', '.join(KEYS)} found, is this describe-* output?")
    return Snapshot(data, source=str(path))


def _read(p: Path) -> dict:
    try:
        with p.open(encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        raise SnapshotError(f"{p}: no such file") from None
    except json.JSONDecodeError as e:
        raise SnapshotError(f"{p}: invalid JSON: {e}") from None
