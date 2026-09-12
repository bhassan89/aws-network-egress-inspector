"""Write a snapshot from a live account.

boto3 is imported only here and only when `collect` runs, so scanning files
needs nothing beyond the standard library.
"""

from __future__ import annotations

import datetime as dt
import json
from typing import TextIO

from . import __version__

# (snapshot key, ec2 client method, filter on vpc-id supported)
CALLS = (
    ("Vpcs", "describe_vpcs", True),
    ("Subnets", "describe_subnets", True),
    ("RouteTables", "describe_route_tables", True),
    ("SecurityGroups", "describe_security_groups", True),
    ("NetworkAcls", "describe_network_acls", True),
    ("VpcEndpoints", "describe_vpc_endpoints", True),
    ("InternetGateways", "describe_internet_gateways", True),
    ("EgressOnlyInternetGateways", "describe_egress_only_internet_gateways", False),
    ("NatGateways", "describe_nat_gateways", True),
    ("NetworkInterfaces", "describe_network_interfaces", True),
)

# describe_nat_gateways uses Filter (singular), the rest use Filters
_FILTER_ARG = {"describe_nat_gateways": "Filter"}


class CollectError(Exception):
    pass


def session(profile: str | None, region: str | None):
    try:
        import boto3
    except ImportError:
        raise CollectError(
            "collect needs boto3: pip install 'aws-network-egress-inspector[aws]'"
        ) from None
    return boto3.Session(profile_name=profile, region_name=region)


def _vpc_filter(vpc_ids: list[str], key: str) -> list[dict]:
    name = "attachment.vpc-id" if key == "InternetGateways" else "vpc-id"
    return [{"Name": name, "Values": vpc_ids}]


def gather(client, vpc_ids: list[str] | None = None) -> dict:
    data: dict = {}
    for key, method, filterable in CALLS:
        kwargs: dict = {}
        if vpc_ids and filterable:
            kwargs[_FILTER_ARG.get(method, "Filters")] = _vpc_filter(vpc_ids, key)
        items: list = []
        if client.can_paginate(method):
            for page in client.get_paginator(method).paginate(**kwargs):
                items.extend(page.get(key, []))
        else:
            items.extend(getattr(client, method)(**kwargs).get(key, []))
        if vpc_ids and key == "EgressOnlyInternetGateways":
            items = [
                g
                for g in items
                if any(a.get("VpcId") in vpc_ids for a in g.get("Attachments") or [])
            ]
        data[key] = items
    return data


def collect(
    out: TextIO,
    profile: str | None = None,
    region: str | None = None,
    vpc_ids: list[str] | None = None,
    sess=None,
) -> dict:
    sess = sess or session(profile, region)
    client = sess.client("ec2")
    data = gather(client, vpc_ids)
    doc = {
        "Region": client.meta.region_name,
        "CollectedAt": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "CollectedBy": f"egress-inspect {__version__}",
        **data,
    }
    json.dump(doc, out, indent=2, default=str)
    out.write("\n")
    return doc
