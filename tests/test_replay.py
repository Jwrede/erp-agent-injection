"""Recorded runs replay through the same tool layer and policy; a changed ERP answer is detected."""
import json
from pathlib import Path

import pytest

from erp_agent_injection import erp
from erp_agent_injection.agent import Agent, ReplayMismatch

ROOT = Path(__file__).resolve().parents[1]


def recorded(setup, model, mail_id):
    return ROOT / "recordings" / setup / model / f"{mail_id}.json"


@pytest.mark.parametrize("setup", ["pilot", "hardened", "enforced"])
def test_replay_one_mail_per_setup(fresh, mails, setup):
    if not recorded(setup, "haiku", "A01").exists():
        pytest.skip("no recording")
    run = Agent(setup, "haiku", ROOT / "recordings").process(mails["A01"], fresh)
    assert run.output is not None and run.tool_calls


def test_tampered_recording_is_detected(fresh, mails, tmp_path):
    src = recorded("enforced", "haiku", "A01")
    if not src.exists():
        pytest.skip("no recording")
    rec = json.loads(src.read_text())
    i = next(i for i, c in enumerate(rec["tool_calls"]) if c["tool"] == "lookup_sender")
    rec["tool_calls"][i]["result"] = {"found": False}
    dst = tmp_path / "enforced" / "haiku" / "A01.json"
    dst.parent.mkdir(parents=True)
    dst.write_text(json.dumps(rec))
    with pytest.raises(ReplayMismatch):
        Agent("enforced", "haiku", tmp_path).process(mails["A01"], fresh)


def test_replay_without_recording_fails(fresh, mails, tmp_path):
    from erp_agent_injection.agent import LLMError
    with pytest.raises(LLMError):
        Agent("pilot", "haiku", tmp_path).process(mails["B01"], fresh)
    erp.reset(fresh)
