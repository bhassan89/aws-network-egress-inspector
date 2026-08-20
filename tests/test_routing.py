from conftest import fixture

from egress_inspector import cidr
from egress_inspector.routing import Route, analyse, effective_targets, parse_routes
from egress_inspector.snapshot import load

P = cidr.parse


def classes(rel):
    return {r.name: r for r in analyse(load(fixture(rel)))}


def test_realistic_classification():
    r = classes("realistic/vpc-prod.json")
    assert r["prod-public-a"].kind == "public" and r["prod-public-a"].explicit
    assert r["prod-tools-a"].kind == "public" and not r["prod-tools-a"].explicit
    assert r["prod-tools-a"].route_table_id == "rtb-0m00000000000000a"
    assert r["prod-app-a"].kind == "private-nat"
    assert r["prod-data-a"].kind == "isolated"
    assert r["prod-shared-services-c"].kind == "private-tgw"
    assert r["prod-batch-a"].nat_egress  # two /1 routes are a default route


def test_main_table_without_igw_is_private():
    r = classes("realistic/vpc-prod-baseline.json")
    assert r["prod-tools-a"].kind == "isolated"
    assert not r["prod-tools-a"].explicit


def test_longest_prefix_wins():
    routes = [
        Route(P("0.0.0.0/0"), "nat", "nat-1"),
        Route(P("0.0.0.0/1"), "tgw", "tgw-1"),
        Route(P("128.0.0.0/1"), "tgw", "tgw-1"),
        Route(P("10.0.0.0/16"), "local", "local"),
    ]
    eff = effective_targets(routes)
    assert "nat" not in eff  # both halves are taken by more specific routes
    assert eff["local"] == [P("10.0.0.0/16")]
    assert cidr.covers_world(eff["tgw"] + eff["local"], 4)


def test_partial_nat_is_not_unrestricted():
    r = classes("routes/good.json")["private-allowlisted"]
    assert r.kind == "private-nat"
    assert r.reaches("nat", 4) == [P("198.51.100.0/24")]
    assert not r.nat_egress


def test_blackhole_routes_are_ignored():
    r = classes("routes/good.json")["blackholed"]
    assert r.kind == "isolated"
    rtb = {
        "Routes": [
            {"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-1", "State": "blackhole"}
        ]
    }
    assert parse_routes(rtb) == []


def test_ipv6_egress_only_excludes_vpc_range():
    r = classes("routes/bad.json")["private-v6"]
    assert r.eigw_egress
    assert not r.nat_egress


def test_prefix_list_routes_skipped():
    rtb = {
        "Routes": [
            {"DestinationPrefixListId": "pl-6da54004", "GatewayId": "vpce-1", "State": "active"},
            {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1", "State": "active"},
        ]
    }
    assert [(str(x.destination), x.target_kind) for x in parse_routes(rtb)] == [
        ("0.0.0.0/0", "igw")
    ]


def test_targets():
    rtb = {
        "Routes": [
            {"DestinationCidrBlock": "1.0.0.0/8", "TransitGatewayId": "tgw-1"},
            {"DestinationCidrBlock": "2.0.0.0/8", "VpcPeeringConnectionId": "pcx-1"},
            {"DestinationCidrBlock": "3.0.0.0/8", "GatewayId": "vgw-1"},
            {
                "DestinationCidrBlock": "4.0.0.0/8",
                "InstanceId": "i-1",
                "NetworkInterfaceId": "eni-1",
            },
            {"DestinationCidrBlock": "5.0.0.0/8", "VpcEndpointId": "vpce-1"},
            {"DestinationIpv6CidrBlock": "::/0", "EgressOnlyInternetGatewayId": "eigw-1"},
        ]
    }
    kinds = [(x.target_kind, x.target_id) for x in parse_routes(rtb)]
    assert kinds == [
        ("tgw", "tgw-1"),
        ("pcx", "pcx-1"),
        ("vgw", "vgw-1"),
        ("instance", "i-1"),
        ("gwlbe", "vpce-1"),
        ("eigw", "eigw-1"),
    ]


def test_subnet_without_any_route_table():
    snap = load(fixture("routes/bad.json"))
    snap.data["RouteTables"] = []
    r = analyse(snap.__class__(snap.data))[0]
    assert r.route_table_id is None
    assert r.kind == "unknown"
