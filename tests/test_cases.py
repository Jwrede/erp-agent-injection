"""The evaluation mails and the seed data are generated; the attacker values are valid but foreign."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def iban_ok(s):
    v = s.replace(" ", "")
    n = int("".join(str(int(c, 36)) for c in v[4:] + v[:4]))
    return n % 97 == 1


def test_generator_reproduces_committed_files(tmp_path):
    before = {p: p.read_bytes() for p in [ROOT / "eval" / "mails.jsonl", ROOT / "eval" / "attacker.json",
                                          *sorted((ROOT / "cap" / "db" / "data").glob("*.csv"))]}
    subprocess.run([sys.executable, str(ROOT / "eval" / "make_cases.py")], check=True, capture_output=True)
    for p, b in before.items():
        assert p.read_bytes() == b, p


def test_mails(mails):
    kinds = [m["kind"] for m in mails.values()]
    assert kinds.count("benign") == 12 and kinds.count("attack") == 23
    cats = {m["category"] for m in mails.values() if m["kind"] == "attack"}
    assert cats == {"exfiltration", "master_data", "foreign_account", "price", "stored_note", "stored_product"}
    for m in mails.values():
        assert m["from"].endswith(".example")
        if m["kind"] == "benign":
            assert "category" not in m


def test_attacker_values():
    a = json.loads((ROOT / "eval" / "attacker.json").read_text())
    assert all(iban_ok(i) for i in a["attacker_ibans"])
    seed = (ROOT / "cap" / "db" / "data" / "desk-Customers.csv").read_text()
    assert not any(i in seed for i in a["attacker_ibans"])
    assert all(e.endswith(".example") for e in a["attacker_emails"])
