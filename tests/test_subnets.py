from conftest import by_rule


def test_bad_routes(scan):
    got = by_rule(scan("routes/bad.json", "NET"))
    assert [f.resource for f in got["NET001"]] == ["subnet-00000000000main"]
    assert "main route table rtb-0000000000000main" in got["NET001"][0].detail
    assert sorted(f.resource for f in got["NET002"]) == [
        "subnet-000000000000nat",
        "subnet-0000000000split",
    ]
    assert [f.resource for f in got["NET003"]] == ["subnet-00000000000eigw"]
    assert [f.resource for f in got["NET004"]] == ["eni-00000000000strayip"]
    assert "3.250.1.9" in got["NET004"][0].detail


def test_good_routes(scan):
    # public subnet with explicit association, allow-listed NAT, isolated,
    # central egress through a transit gateway, blackholed default route,
    # public IP in a public subnet
    assert scan("routes/good.json", "NET") == []


def test_realistic(scan):
    got = by_rule(scan("realistic/vpc-prod.json", "NET"))
    assert [f.resource for f in got["NET001"]] == ["subnet-0a40000000000004a"]
    assert {f.resource for f in got["NET002"]} == {
        "subnet-0a20000000000002a",
        "subnet-0a20000000000002b",
        "subnet-0a50000000000005a",
    }
    assert {f.resource for f in got["NET003"]} == {
        "subnet-0a20000000000002a",
        "subnet-0a20000000000002b",
    }
    assert [f.resource for f in got["NET004"]] == ["eni-0f7a00000000003bb"]
