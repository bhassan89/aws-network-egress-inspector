import json

import pytest
from conftest import by_rule

from egress_inspector.checks.endpoints import full_access, service
from egress_inspector.findings import Severity


def test_bad_endpoints(scan):
    got = by_rule(scan("endpoints/bad.json", "VPCE"))
    # s3 gateway endpoint only on private-a
    assert [f.resource for f in got["VPCE001"]] == ["rtb-0000000000000natb"]
    # the dynamodb endpoint is deleted, so it does not count
    assert {f.resource for f in got["VPCE002"]} == {
        "rtb-00000000000000nat",
        "rtb-0000000000000natb",
    }
    assert [f.context["service"] for f in got["VPCE003"]] == ["ecr.dkr"]
    assert [f.resource for f in got["VPCE004"]] == ["vpce-0000000000000sts"]
    sevs = {f.resource: f.severity for f in got["VPCE005"]}
    assert sevs == {
        "vpce-000000000000s3gw": Severity.MEDIUM,
        "vpce-0000000000000sts": Severity.LOW,
        "vpce-00000000000ecrapi": Severity.LOW,
    }


def test_good_endpoints(scan):
    assert scan("endpoints/good.json", "VPCE") == []


def test_no_endpoint_findings_without_nat(scan):
    # isolated subnets and allow-listed NAT do not need endpoints for egress reasons
    assert scan("routes/good.json", "VPCE") == []


def test_realistic(scan):
    got = by_rule(scan("realistic/vpc-prod.json", "VPCE"))
    assert {f.resource for f in got["VPCE001"]} == {
        "rtb-0b00000000000000b",
        "rtb-0e00000000000000a",
    }
    assert [f.context["service"] for f in got["VPCE003"]] == ["ecr.dkr"]
    assert [f.resource for f in got["VPCE004"]] == ["vpce-0ec5000000000000a"]
    # the ecr.api policy names a principal, so only s3 and sts are full access
    assert {f.resource for f in got["VPCE005"]} == {
        "vpce-0s3000000000000a1",
        "vpce-0575000000000000a",
    }


@pytest.mark.parametrize(
    "name,svc",
    [
        ("com.amazonaws.eu-west-1.s3", "s3"),
        ("com.amazonaws.us-gov-west-1.ecr.dkr", "ecr.dkr"),
        ("cn.com.amazonaws.cn-north-1.sts", "sts"),
        ("com.amazonaws.vpce.eu-west-1.vpce-svc-0123", "vpce-svc-0123"),
    ],
)
def test_service(name, svc):
    assert service(name) == svc


@pytest.mark.parametrize(
    "statement,expected",
    [
        ({"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}, True),
        ({"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "s3:*", "Resource": ["*"]}, True),
        (
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "*",
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}},
            },
            False,
        ),
        ({"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}, False),
        (
            {"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "arn:aws:s3:::x/*"},
            False,
        ),
        (
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::1:root"},
                "Action": "*",
                "Resource": "*",
            },
            False,
        ),
        ({"Effect": "Deny", "Principal": "*", "Action": "*", "Resource": "*"}, False),
        (
            {
                "Effect": "Allow",
                "Principal": "*",
                "NotAction": "s3:Delete*",
                "Action": "*",
                "Resource": "*",
            },
            False,
        ),
    ],
)
def test_full_access(statement, expected):
    assert full_access(json.dumps({"Statement": [statement]})) is expected
    assert full_access({"Statement": statement}) is expected


def test_full_access_bad_input():
    assert not full_access(None)
    assert not full_access("not json")
