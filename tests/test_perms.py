from egress_inspector import cidr
from egress_inspector.perms import (
    Perm,
    nacl_entries,
    protocol,
    sg_perms,
    world_open,
    world_open_all,
    world_open_ports,
)

P = cidr.parse


def perm(proto, lo, hi, net, allow=True):
    return Perm(proto, lo, hi, P(net), allow)


def test_protocol_names():
    assert protocol("-1") == "all"
    assert protocol(6) == "tcp"
    assert protocol("17") == "udp"
    assert protocol("58") == "icmpv6"
    assert protocol("50") == "50"


def test_sg_perms_flatten_and_skip_group_refs():
    perms = sg_perms(
        [
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                "UserIdGroupPairs": [{"GroupId": "sg-1"}],
            },
            {
                "IpProtocol": "icmp",
                "FromPort": 8,
                "ToPort": -1,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            {"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": "sg-2"}]},
        ]
    )
    assert perms == [
        perm("tcp", 22, 22, "10.0.0.0/8"),
        perm("tcp", 22, 22, "::/0"),
        perm("icmp", 0, 65535, "0.0.0.0/0"),
    ]


def test_world_open_uses_union():
    perms = [perm("tcp", 3306, 3306, "0.0.0.0/1"), perm("tcp", 3300, 3310, "128.0.0.0/1")]
    assert world_open(perms, "tcp", 3306) == [4]
    assert world_open(perms, "tcp", 3301) == []
    assert world_open(perms, "udp", 3306) == []


def test_world_open_all_needs_all_protocols():
    assert world_open_all([perm("tcp", 0, 65535, "0.0.0.0/0")]) == []
    assert world_open_all([perm("all", 0, 65535, "::/0")]) == [6]


def test_world_open_ports():
    perms = [
        perm("tcp", 443, 443, "0.0.0.0/0"),
        perm("tcp", 22, 22, "10.0.0.0/8"),
        perm("udp", 500, 500, "0.0.0.0/1"),
        perm("udp", 500, 500, "128.0.0.0/1"),
    ]
    assert world_open_ports(perms) == ["tcp/443", "udp/500"]


def test_nacl_entries_sorted_and_typed():
    acl = {
        "Entries": [
            {
                "RuleNumber": 200,
                "Egress": False,
                "Protocol": "6",
                "RuleAction": "allow",
                "CidrBlock": "0.0.0.0/0",
                "PortRange": {"From": 443, "To": 443},
            },
            {
                "RuleNumber": 100,
                "Egress": False,
                "Protocol": "-1",
                "RuleAction": "deny",
                "Ipv6CidrBlock": "::/0",
            },
            {
                "RuleNumber": 100,
                "Egress": True,
                "Protocol": "-1",
                "RuleAction": "allow",
                "CidrBlock": "0.0.0.0/0",
            },
        ]
    }
    es = nacl_entries(acl)
    assert [(e.egress, e.number) for e in es] == [(False, 100), (False, 200), (True, 100)]
    assert not es[0].perm.allow
    assert es[1].perm == perm("tcp", 443, 443, "0.0.0.0/0")
