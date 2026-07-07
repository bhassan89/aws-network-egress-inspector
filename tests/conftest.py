import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


def fixture(rel: str) -> Path:
    return FIXTURES / rel


@pytest.fixture
def describe_dir(tmp_path):
    """The realistic snapshot split into one file per describe-* call, as the CLI writes them."""
    doc = json.loads(fixture("realistic/vpc-prod.json").read_text())
    for key, value in doc.items():
        if isinstance(value, list):
            (tmp_path / f"{key.lower()}.json").write_text(json.dumps({key: value}))
    return tmp_path
