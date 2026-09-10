import io
import json

from conftest import fixture

from egress_inspector import checks
from egress_inspector.collect import CALLS, collect
from egress_inspector.snapshot import Snapshot


class FakePaginator:
    def __init__(self, client, method):
        self.client, self.method = client, method

    def paginate(self, **kwargs):
        self.client.calls.append((self.method, kwargs))
        key = next(k for k, m, _ in CALLS if m == self.method)
        items = self.client.data.get(key, [])
        # two pages, to make sure both are kept
        half = len(items) // 2
        yield {key: items[:half], "NextToken": "x"}
        yield {key: items[half:]}


class FakeClient:
    class meta:
        region_name = "eu-west-1"

    def __init__(self, data):
        self.data = data
        self.calls = []

    def can_paginate(self, method):
        return method != "describe_egress_only_internet_gateways"

    def get_paginator(self, method):
        return FakePaginator(self, method)

    def describe_egress_only_internet_gateways(self, **kwargs):
        self.calls.append(("describe_egress_only_internet_gateways", kwargs))
        return {"EgressOnlyInternetGateways": self.data["EgressOnlyInternetGateways"]}


class FakeSession:
    def __init__(self, client):
        self._client = client

    def client(self, name):
        assert name == "ec2"
        return self._client


def source():
    return json.loads(fixture("realistic/vpc-prod.json").read_text())


def test_collect_writes_a_scannable_snapshot():
    data = source()
    client = FakeClient(data)
    buf = io.StringIO()
    collect(buf, sess=FakeSession(client))
    doc = json.loads(buf.getvalue())
    assert doc["Region"] == "eu-west-1"
    for key, _, _ in CALLS:
        assert doc[key] == data[key], key
    expected = checks.run(Snapshot(data))
    got = checks.run(Snapshot(doc))
    assert [f.key() for f in got] == [f.key() for f in expected]


def test_collect_vpc_filter():
    data = source()
    data["EgressOnlyInternetGateways"].append(
        {"EgressOnlyInternetGatewayId": "eigw-other", "Attachments": [{"VpcId": "vpc-other"}]}
    )
    client = FakeClient(data)
    buf = io.StringIO()
    collect(buf, vpc_ids=["vpc-0a1b2c3d4e5f60718"], sess=FakeSession(client))
    calls = dict(client.calls)
    assert calls["describe_subnets"] == {
        "Filters": [{"Name": "vpc-id", "Values": ["vpc-0a1b2c3d4e5f60718"]}]
    }
    assert calls["describe_nat_gateways"] == {
        "Filter": [{"Name": "vpc-id", "Values": ["vpc-0a1b2c3d4e5f60718"]}]
    }
    assert calls["describe_internet_gateways"]["Filters"][0]["Name"] == "attachment.vpc-id"
    doc = json.loads(buf.getvalue())
    assert [g["EgressOnlyInternetGatewayId"] for g in doc["EgressOnlyInternetGateways"]] == [
        "eigw-04c3b2a1f0e9d8c7b"
    ]
