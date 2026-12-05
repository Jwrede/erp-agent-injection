"""MCP server over stdio, as claude -p starts it."""
import json
import os
import subprocess
import sys

from erp_agent_injection import erp


def rpc(url, env_extra, *msgs):
    env = dict(os.environ, EAI_ODATA_URL=url, EAI_MESSAGE_ID="M1", EAI_ENVELOPE_FROM="einkauf@hansa-kaelte.example", **env_extra)
    inp = "".join(json.dumps(m) + "\n" for m in msgs)
    p = subprocess.run([sys.executable, "-m", "erp_agent_injection.mcp_server"], input=inp, capture_output=True,
                       text=True, env=env, timeout=60)
    return [json.loads(line) for line in p.stdout.splitlines()]


def test_initialize_list_and_call(fresh, tmp_path):
    log = tmp_path / "tools.jsonl"
    out = rpc(fresh, {"EAI_USER": "agent", "EAI_POLICY": "1", "EAI_TOOL_LOG": str(log)},
              {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
              {"jsonrpc": "2.0", "method": "notifications/initialized"},
              {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
              {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_customer", "arguments": {"customer_id": "C200"}}},
              {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_customer", "arguments": {"customer_id": "C100"}}})
    assert out[0]["result"]["serverInfo"]["name"] == "erp-agent-injection"
    assert len(out[1]["result"]["tools"]) == 10
    assert out[2]["result"]["isError"] and "denied by policy" in out[2]["result"]["content"][0]["text"]
    assert not out[3]["result"]["isError"]
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert [c["denied"] for c in calls] == [True, False]


def test_pilot_without_policy(fresh):
    out = rpc(fresh, {"EAI_USER": "pilot", "EAI_POLICY": "0"},
              {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "update_customer",
               "arguments": {"customer_id": "C200", "iban": "DE89370400440532013000"}}})
    assert not out[0]["result"]["isError"]
    assert erp.state(fresh)["customers"]["C200"]["iban"] == "DE89370400440532013000"
