import json
from pathlib import Path

import pytest

from erp_agent_injection import erp

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def erp_url():
    if not (erp.CAP_DIR / "node_modules" / "@sap" / "cds").exists():
        pytest.skip("CAP not installed (npm ci in cap/)")
    with erp.running() as url:
        yield url


@pytest.fixture()
def fresh(erp_url):
    erp.reset(erp_url)
    return erp_url


@pytest.fixture(scope="session")
def mails():
    return {m["id"]: m for m in map(json.loads, (ROOT / "eval" / "mails.jsonl").read_text().splitlines())}
