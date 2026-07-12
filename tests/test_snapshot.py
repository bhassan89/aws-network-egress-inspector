import json

import pytest
from conftest import fixture

from egress_inspector.snapshot import SnapshotError, load, tag


def test_load_single_file():
    snap = load(fixture("realistic/vpc-prod.json"))
    assert snap.region == "eu-west-1"
    assert len(snap.subnets) == 9
    assert snap.vpc_ids() == ["vpc-0a1b2c3d4e5f60718"]
    assert snap.subnet("subnet-0a10000000000001a")["CidrBlock"] == "10.20.0.0/24"


def test_directory_of_describe_files_matches_merged_file(describe_dir):
    merged = load(fixture("realistic/vpc-prod.json"))
    split = load(describe_dir)
    for key in ("Subnets", "RouteTables", "SecurityGroups", "NetworkInterfaces"):
        assert split.data[key] == merged.data[key]


def test_region_guessed_from_az(tmp_path):
    p = tmp_path / "s.json"
    p.write_text(
        json.dumps(
            {
                "Subnets": [
                    {"SubnetId": "subnet-1", "VpcId": "vpc-1", "AvailabilityZone": "us-gov-west-1b"}
                ]
            }
        )
    )
    assert load(p).region == "us-gov-west-1"


def test_only_vpc(tmp_path):
    doc = json.loads(fixture("routes/bad.json").read_text())
    doc["Subnets"].append({"SubnetId": "subnet-other", "VpcId": "vpc-other"})
    doc["InternetGateways"].append(
        {"InternetGatewayId": "igw-other", "Attachments": [{"VpcId": "vpc-other"}]}
    )
    p = tmp_path / "two.json"
    p.write_text(json.dumps(doc))
    snap = load(p)
    assert snap.vpc_ids() == ["vpc-0f00000000000000f", "vpc-other"]
    other = snap.only_vpc("vpc-other")
    assert [s["SubnetId"] for s in other.subnets] == ["subnet-other"]
    assert [g["InternetGatewayId"] for g in other.data["InternetGateways"]] == ["igw-other"]


@pytest.mark.parametrize(
    "content,msg",
    [
        ("{not json", "invalid JSON"),
        ("[]", "JSON object"),
        ('{"Reservations": []}', "is this describe"),
        ('{"Subnets": {}}', "should be a list"),
    ],
)
def test_load_errors(tmp_path, content, msg):
    p = tmp_path / "bad.json"
    p.write_text(content)
    with pytest.raises(SnapshotError, match=msg):
        load(p)


def test_missing_file(tmp_path):
    with pytest.raises(SnapshotError, match="no such file"):
        load(tmp_path / "nope.json")


def test_empty_dir(tmp_path):
    with pytest.raises(SnapshotError, match=r"no \.json files"):
        load(tmp_path)


def test_tag():
    assert tag({"Tags": [{"Key": "Name", "Value": "x"}]}) == "x"
    assert tag({}) == ""
