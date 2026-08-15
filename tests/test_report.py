import io
import json
import os
from pathlib import Path

from conftest import fixture

from egress_inspector import checks, report
from egress_inspector.findings import RULES, Severity
from egress_inspector.routing import analyse
from egress_inspector.snapshot import load

GOLDEN = Path(__file__).parent / "golden"
SOURCE = "tests/fixtures/realistic/vpc-prod.json"


def findings():
    snap = load(fixture("realistic/vpc-prod.json"))
    return checks.run(snap), snap


def render(fmt):
    fs, snap = findings()
    buf = io.StringIO()
    report.write(fmt, fs, buf, source=SOURCE, region=snap.region)
    return buf.getvalue()


def golden(name, got):
    p = GOLDEN / name
    if os.environ.get("UPDATE_GOLDEN"):
        p.parent.mkdir(exist_ok=True)
        p.write_text(got)
    assert got == p.read_text(), f"{name} changed, rerun with UPDATE_GOLDEN=1 if intended"


def test_table_golden():
    golden("vpc-prod.txt", render("table"))


def test_json_golden():
    golden("vpc-prod.json", render("json"))


def test_sarif_golden():
    golden("vpc-prod.sarif", render("sarif"))


def test_sarif_shape():
    doc = json.loads(render("sarif"))
    run = doc["runs"][0]
    ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert ids == list(RULES)
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert levels["SG004"] == "error"
    assert levels["NET001"] == "warning"
    assert levels["SG001"] == "note"
    loc = run["results"][0]["locations"][0]
    assert loc["physicalLocation"]["artifactLocation"]["uri"] == SOURCE


def test_json_summary_counts():
    doc = json.loads(render("json"))
    assert sum(doc["summary"].values()) == len(doc["findings"])
    assert doc["summary"]["critical"] == 1
    assert doc["region"] == "eu-west-1"


def test_empty_table():
    buf = io.StringIO()
    report.table([], buf)
    assert buf.getvalue() == "no findings\n"


def test_subnets_outputs():
    routing = analyse(load(fixture("realistic/vpc-prod.json")))
    buf = io.StringIO()
    report.subnets_table(routing, buf)
    lines = buf.getvalue().splitlines()
    assert lines[0].split()[:3] == ["SUBNET", "NAME", "AZ"]
    tools = next(line for line in lines if "prod-tools-a" in line)
    assert "main" in tools.split() and "public" in tools.split()

    buf = io.StringIO()
    report.subnets_json(routing, buf)
    doc = {s["name"]: s for s in json.loads(buf.getvalue())}
    # 10.0.0.0/8 goes to the transit gateway, the rest of the two /1 routes to NAT
    nat = doc["prod-batch-a"]["effective"]["nat"]
    assert "11.0.0.0/8" in nat and "128.0.0.0/1" in nat
    assert not any(n.startswith("10.") for n in nat)


def test_every_rule_has_a_severity_level():
    for r in RULES.values():
        assert isinstance(r.severity, Severity)
        assert r.description.endswith(".")
