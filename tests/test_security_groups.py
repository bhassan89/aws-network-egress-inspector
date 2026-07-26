from conftest import by_rule

from egress_inspector.findings import Severity


def test_bad_groups(scan):
    got = by_rule(scan("security-groups/bad.json", "SG"))
    assert {f.resource for f in got["SG001"]} == {"sg-000000000000egress", "sg-000000000000egres6"}
    assert {f.resource for f in got["SG002"]} == {
        "sg-0000000000000admin",
        "sg-00000000000adminrg",
        "sg-0000000000000ssh6",
    }
    admin = next(f for f in got["SG002"] if f.resource == "sg-0000000000000admin")
    assert "ssh/22 from 0.0.0.0/0" in admin.detail
    assert "rdp/3389 from ::/0" in admin.detail
    assert {f.resource for f in got["SG003"]} == {"sg-000000000000000db", "sg-00000000000dbsplit"}
    assert [f.resource for f in got["SG004"]] == ["sg-000000000000allin"]
    assert got["SG004"][0].severity == Severity.CRITICAL


def test_sg004_replaces_port_findings(scan):
    got = scan("security-groups/bad.json")
    assert not [
        f for f in got if f.resource == "sg-000000000000allin" and f.rule_id in ("SG002", "SG003")
    ]


def test_sg005_public_interfaces(scan):
    got = by_rule(scan("security-groups/bad.json", "SG005"))
    details = sorted(f.detail for f in got["SG005"])
    assert len(details) == 2
    assert "eni-0000000000000pub1 (3.250.2.2)" in details[0]
    assert "tcp/22,tcp/3389" in details[0]
    # IPv6 address on a subnet with ::/0 to the IGW; tcp/443 is not listed
    assert "eni-0000000000000pub2 (2600:1f18:aaaa:bb00::31)" in details[1]
    assert details[1].endswith(": tcp/22")


def test_good_groups(scan):
    # https from anywhere, ssh from an office range, half the internet on 5432,
    # sg references, everything from RFC 1918
    assert scan("security-groups/good.json", "SG") == []


def test_realistic(scan):
    got = by_rule(scan("realistic/vpc-prod.json", "SG"))
    assert [f.resource for f in got["SG002"]] == ["sg-0b5700000000000b5"]
    assert [f.resource for f in got["SG003"]] == ["sg-0e1e000000000001e"]  # split /1 rules
    assert [f.resource for f in got["SG004"]] == ["sg-0deb000000000deb0"]
    assert {f.resource for f in got["SG005"]} == {"sg-0b5700000000000b5", "sg-0deb000000000deb0"}
    # the load balancer group is open to the world on 80/443 only
    assert not [f for fs in got.values() for f in fs if f.resource == "sg-0a1b0000000000a1b"]
