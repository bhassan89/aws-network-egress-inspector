import pytest

from egress_inspector import cidr

P = cidr.parse


def test_parse_accepts_host_bits():
    assert str(P("10.0.0.5/16")) == "10.0.0.0/16"
    assert str(P(" 2001:db8::1/64 ")) == "2001:db8::/64"


def test_collapse_merges_and_keeps_versions_apart():
    out = cidr.collapse([P("10.0.0.0/25"), P("10.0.0.128/25"), P("::/1"), P("8000::/1")])
    assert [str(n) for n in out] == ["10.0.0.0/24", "::/0"]


def test_subtract_hole_in_the_middle():
    out = cidr.subtract([P("10.0.0.0/24")], [P("10.0.0.64/26")])
    assert [str(n) for n in out] == ["10.0.0.0/26", "10.0.0.128/25"]


def test_subtract_ignores_other_version():
    assert cidr.subtract([P("10.0.0.0/8")], [P("::/0")]) == [P("10.0.0.0/8")]


def test_subtract_everything():
    assert cidr.subtract([P("10.1.0.0/16")], [P("10.0.0.0/8")]) == []


def test_intersect():
    out = cidr.intersect(
        [P("10.0.0.0/8"), P("192.168.0.0/16")], [P("10.20.0.0/16"), P("0.0.0.0/1")]
    )
    assert [str(n) for n in out] == ["10.0.0.0/8"]


@pytest.mark.parametrize(
    "nets,version,expected",
    [
        (["0.0.0.0/0"], 4, True),
        (["0.0.0.0/1", "128.0.0.0/1"], 4, True),
        (["0.0.0.0/1", "128.0.0.0/2"], 4, False),
        (["0.0.0.0/0"], 6, False),
        (["::/0"], 6, True),
        (["::/1", "8000::/1"], 6, True),
        (["10.0.0.0/8", "0.0.0.0/0"], 4, True),
    ],
)
def test_covers_world(nets, version, expected):
    assert cidr.covers_world([P(n) for n in nets], version) is expected


def test_has_public():
    assert not cidr.has_public([P("10.0.0.0/8"), P("172.16.0.0/12"), P("fd00::/8")])
    assert cidr.has_public([P("52.94.0.0/16")])
    # before python 3.13, is_private on a network only looked at the first and
    # last address, and 0.0.0.0 and 255.255.255.255 are both reserved
    assert cidr.has_public([P("0.0.0.0/0")])
    assert cidr.has_public([P("0.0.0.0/5")])
    assert not cidr.has_public([P("100.64.0.0/10")])
    assert cidr.has_public([P("2a05:d018::/32")])


def test_size_counts_overlap_once():
    assert cidr.size([P("10.0.0.0/24"), P("10.0.0.0/25")]) == 256


def test_describe_truncates():
    nets = [P(f"10.{i}.0.0/16") for i in range(0, 12, 2)]
    assert cidr.describe(nets, limit=2) == "10.0.0.0/16,10.2.0.0/16,+4 more"
