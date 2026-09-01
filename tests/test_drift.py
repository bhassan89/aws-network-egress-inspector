from conftest import by_rule, fixture

from egress_inspector.drift import compare
from egress_inspector.findings import Severity
from egress_inspector.snapshot import load


def drift(base, cur):
    return compare(load(fixture(base)), load(fixture(cur)))


def test_focused_drift():
    got = by_rule(drift("drift/baseline.json", "drift/current.json"))
    assert [f.resource for f in got["DRIFT001"]] == ["subnet-00000000000isol"]
    assert "(explicit), was isolated" in got["DRIFT001"][0].detail

    ingress = {f.context["ports"]: f for f in got["DRIFT002"]}
    assert ingress["tcp/22"].severity == Severity.HIGH
    assert "now 0.0.0.0/0, was 10.0.0.0/16" in ingress["tcp/22"].detail
    # port range widened inside the VPC only: reported, but low
    assert ingress["tcp/8011-8080"].severity == Severity.LOW

    (eg,) = got["DRIFT003"]
    assert eg.context["ports"] == "all"
    assert eg.severity == Severity.MEDIUM

    (eni,) = got["DRIFT004"]
    assert eni.severity == Severity.HIGH  # public subnet, so reachable
    assert eni.context["addresses"] == ["3.250.9.9"]

    (nacl,) = got["DRIFT005"]
    assert "inbound tcp/443" in nacl.detail

    (lost,) = got["DRIFT006"]
    assert lost.resource == "subnet-00000000000natb"
    assert "lost s3 gateway endpoint" in lost.detail


def test_realistic_drift():
    got = by_rule(drift("realistic/vpc-prod-baseline.json", "realistic/vpc-prod.json"))
    assert [f.resource for f in got["DRIFT001"]] == ["subnet-0a40000000000004a"]
    assert {f.resource for f in got["DRIFT002"]} == {"sg-0b5700000000000b5", "sg-0deb000000000deb0"}
    assert all(f.severity == Severity.HIGH for f in got["DRIFT002"])
    assert [f.resource for f in got["DRIFT004"]] == ["eni-0deb00000000000b1"]
    assert {f.resource for f in got["DRIFT006"]} == {
        "subnet-0a20000000000002b",  # lost s3 endpoint
        "subnet-0a50000000000005a",  # gained NAT default route
    }


def test_no_drift_against_itself():
    assert drift("realistic/vpc-prod.json", "realistic/vpc-prod.json") == []
    assert drift("drift/current.json", "drift/current.json") == []


def test_narrowing_is_quiet():
    # every change in the other direction removes exposure
    assert drift("realistic/vpc-prod.json", "realistic/vpc-prod-baseline.json") == []
    assert drift("drift/current.json", "drift/baseline.json") == []


def test_new_group_with_internal_rules_is_quiet():
    base = load(fixture("drift/baseline.json"))
    cur = load(fixture("drift/baseline.json"))
    cur.security_groups.append(
        {
            "GroupId": "sg-0new",
            "GroupName": "internal",
            "VpcId": "vpc-0f00000000000000f",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 443,
                    "ToPort": 443,
                    "IpRanges": [{"CidrIp": "10.0.0.0/16"}],
                }
            ],
            "IpPermissionsEgress": [],
        }
    )
    assert compare(base, cur) == []
