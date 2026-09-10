import io
import json

import pytest
from conftest import fixture

from egress_inspector import __version__
from egress_inspector.cli import EXIT_ERROR, EXIT_FINDINGS, run

REAL = str(fixture("realistic/vpc-prod.json"))
BASE = str(fixture("realistic/vpc-prod-baseline.json"))


def cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    code = run(list(argv), out, err)
    return code, out.getvalue(), err.getvalue()


def test_scan_table_exit_zero_without_fail_on():
    code, out, _ = cli("scan", REAL)
    assert code == 0
    assert out.startswith("SEVERITY")


@pytest.mark.parametrize(
    "fixture_name,fail_on,expected",
    [
        ("realistic/vpc-prod.json", "critical", EXIT_FINDINGS),
        ("security-groups/good.json", "low", 0),
        ("nacls/bad.json", "medium", 0),
        ("nacls/bad.json", "low", EXIT_FINDINGS),
    ],
)
def test_fail_on(fixture_name, fail_on, expected):
    code, _, _ = cli("scan", str(fixture(fixture_name)), "--fail-on", fail_on)
    assert code == expected


def test_min_severity_filters_output_and_fail_on():
    code, out, _ = cli("scan", REAL, "-o", "json", "--min-severity", "high", "--fail-on", "low")
    doc = json.loads(out)
    assert {f["severity"] for f in doc["findings"]} == {"critical", "high"}
    assert code == EXIT_FINDINGS


def test_bad_severity_is_usage_error():
    with pytest.raises(SystemExit) as e:
        cli("scan", REAL, "--fail-on", "urgent")
    assert e.value.code == 2


def test_vpc_filter():
    code, out, _ = cli("scan", REAL, "--vpc", "vpc-doesnotexist")
    assert code == 0
    assert out == "no findings\n"


def test_drift_command():
    code, out, _ = cli("drift", "--baseline", BASE, REAL, "-o", "sarif", "--fail-on", "high")
    assert code == EXIT_FINDINGS
    rules = {r["ruleId"] for r in json.loads(out)["runs"][0]["results"]}
    assert rules == {"DRIFT001", "DRIFT002", "DRIFT003", "DRIFT004", "DRIFT005", "DRIFT006"}


def test_subnets_command():
    code, out, _ = cli("subnets", REAL, "-o", "json")
    assert code == 0
    assert len(json.loads(out)) == 9


def test_directory_snapshot(describe_dir):
    code, out, _ = cli("scan", str(describe_dir), "-o", "json")
    assert code == 0
    assert len(json.loads(out)["findings"]) > 10


def test_missing_snapshot(tmp_path):
    code, out, err = cli("scan", str(tmp_path / "nope.json"))
    assert code == EXIT_ERROR
    assert "no such file" in err
    assert out == ""


def test_version():
    assert cli("version")[1] == f"egress-inspect {__version__}\n"


def test_collect_without_boto3(monkeypatch):
    import builtins

    real = builtins.__import__

    def fake(name, *a, **kw):
        if name == "boto3":
            raise ImportError(name)
        return real(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", fake)
    code, _, err = cli("collect", "--region", "eu-west-1")
    assert code == EXIT_ERROR
    assert "pip install" in err
