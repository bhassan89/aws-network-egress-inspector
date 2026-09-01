from egress_inspector import cidr
from egress_inspector.perms import (
    Perm,
    nacl_entries,
    protocol,
    sg_perms,
    widened,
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


def test_widened_address_range():
    old = [perm("tcp", 22, 22, "203.0.113.0/24")]
    new = [perm("tcp", 22, 22, "0.0.0.0/0")]
    (w,) = widened(old, new)
    assert (w.protocol, w.from_port, w.to_port) == ("tcp", 22, 22)
    assert w.now == (P("0.0.0.0/0"),)
    assert w.before == (P("203.0.113.0/24"),)
    assert cidr.size(w.added) == 2**32 - 256


def test_widened_port_range_only():
    old = [perm("tcp", 8000, 8010, "10.0.0.0/16")]
    new = [perm("tcp", 8000, 8080, "10.0.0.0/16")]
    (w,) = widened(old, new)
    assert (w.from_port, w.to_port) == (8011, 8080)


def test_not_widened_when_old_covers_via_several_rules():
    old = [perm("tcp", 0, 1000, "0.0.0.0/1"), perm("tcp", 0, 65535, "128.0.0.0/1")]
    new = [perm("tcp", 22, 22, "0.0.0.0/0")]
    assert widened(old, new) == []


def test_narrowing_is_not_widening():
    assert (
        widened([perm("all", 0, 65535, "0.0.0.0/0")], [perm("tcp", 443, 443, "10.0.0.0/8")]) == []
    )


def test_all_protocols_not_covered_by_tcp_and_udp():
    old = [perm("tcp", 0, 65535, "0.0.0.0/0"), perm("udp", 0, 65535, "0.0.0.0/0")]
    assert len(widened(old, [perm("all", 0, 65535, "0.0.0.0/0")])) == 1


def test_split_new_rules_are_joined():
    new = [perm("tcp", 22, 22, "0.0.0.0/1"), perm("tcp", 22, 22, "128.0.0.0/1")]
    (w,) = widened([], new)
    assert w.now == (P("0.0.0.0/0"),)


def test_deny_entries_ignored_by_widened():
    assert widened([], [perm("all", 0, 65535, "0.0.0.0/0", allow=False)]) == []
