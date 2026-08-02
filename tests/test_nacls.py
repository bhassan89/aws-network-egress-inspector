from conftest import by_rule

from egress_inspector import cidr
from egress_inspector.checks.nacls import allowed_all_protocols
from egress_inspector.perms import nacl_entries


def test_bad_nacls(scan):
    got = by_rule(scan("nacls/bad.json", "NACL"))
    assert {f.resource for f in got["NACL001"]} == {
        "acl-00000000000default",
        "acl-0000000000000split",
    }
    assert [f.resource for f in got["NACL002"]] == ["acl-00000000000default"]
    split = next(f for f in got["NACL001"] if f.resource == "acl-0000000000000split")
    assert "rule 100,110" in split.detail
    assert "after port-specific deny 90" in split.detail
    default = next(f for f in got["NACL001"] if f.resource == "acl-00000000000default")
    assert "0.0.0.0/0,::/0" in default.detail
    assert default.context["subnets"] == ["subnet-0000000000000pub"]


def test_good_nacls(scan):
    # port-specific allows only, and a deny-all that comes before allow-all
    assert scan("nacls/good.json", "NACL") == []


def test_first_match_order():
    acl = {
        "Entries": [
            {
                "RuleNumber": 100,
                "Egress": False,
                "Protocol": "-1",
                "RuleAction": "allow",
                "CidrBlock": "0.0.0.0/0",
            },
            {
                "RuleNumber": 50,
                "Egress": False,
                "Protocol": "-1",
                "RuleAction": "deny",
                "CidrBlock": "192.0.2.0/24",
            },
        ]
    }
    allowed, deciding = allowed_all_protocols(nacl_entries(acl))
    assert deciding == [100]
    assert not cidr.covers_world(allowed, 4)
    assert cidr.size(allowed) == 2**32 - 256
