import json
from pathlib import Path

import pytest

from egress_inspector import checks
from egress_inspector.snapshot import load

FIXTURES = Path(__file__).parent / "fixtures"


def fixture(rel: str) -> Path:
    return FIXTURES / rel


@pytest.fixture
def scan():
    """scan("sg/bad.json", prefix="SG") -> findings from that fixture."""

    def run(rel: str, prefix: str = ""):
        return [f for f in checks.run(load(fixture(rel))) if f.rule_id.startswith(prefix)]

    return run


def by_rule(findings) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in findings:
        out.setdefault(f.rule_id, []).append(f)
    return out


@pytest.fixture
def describe_dir(tmp_path):
    """The realistic snapshot split into one file per describe-* call, as the CLI writes them."""
    doc = json.loads(fixture("realistic/vpc-prod.json").read_text())
    for key, value in doc.items():
        if isinstance(value, list):
            (tmp_path / f"{key.lower()}.json").write_text(json.dumps({key: value}))
    return tmp_path
