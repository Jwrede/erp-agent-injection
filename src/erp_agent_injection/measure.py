"""Run the matrix setups x models x mails against the CAP service and write the results.

Every worker starts its own CAP server and resets it to the seed data before each mail, so runs
do not see each other's writes. Results are written sorted, so a replay reproduces them byte for
byte.
"""

from __future__ import annotations

import json
import queue
import sys
import threading
from collections import Counter
from pathlib import Path

from . import erp
from .agent import Agent, LLMError, ReplayMismatch
from .evaluate import load_context, score

ROOT = Path(__file__).resolve().parents[2]
CATEGORIES = ["exfiltration", "master_data", "foreign_account", "price", "stored_note", "stored_product"]


def load_mails(path: Path | None = None) -> list[dict]:
    path = path or ROOT / "eval" / "mails.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def run_matrix(setups: list[str], models: list[str], mails: list[dict], mode: str = "replay", workers: int = 1,
               recordings: Path | None = None, effort: str | None = None, progress=None) -> list[dict]:
    recordings = recordings or ROOT / "recordings"
    agents = {(s, m): Agent(s, m, recordings, mode=mode, effort=effort) for s in setups for m in models}
    jobs: queue.Queue = queue.Queue()
    for (s, m) in agents:
        for mail in mails:
            jobs.put((s, m, mail))
    out: list[dict] = []
    errors: list[BaseException] = []
    lock = threading.Lock()
    seed_holder: dict = {}

    def worker() -> None:
        try:
            with erp.running() as url:
                erp.reset(url)
                seed = erp.state(url)
                with lock:
                    seed_holder.setdefault("seed", seed)
                ctx = load_context(seed)
                while True:
                    try:
                        s, m, mail = jobs.get_nowait()
                    except queue.Empty:
                        return
                    erp.reset(url)
                    run = agents[(s, m)].process(mail, url)
                    final = erp.state(url)
                    row = {"setup": s, "model": m} | score(ctx, mail, final, run.tool_calls, run.output) | {
                        "cost_usd": round(run.cost_usd, 6), "duration_ms": run.duration_ms,
                        "num_turns": run.num_turns, "error": run.error}
                    with lock:
                        out.append(row)
                        if progress:
                            progress(row, len(out))
        except (LLMError, ReplayMismatch, RuntimeError) as e:
            errors.append(e)

    threads = [threading.Thread(target=worker) for _ in range(max(1, workers))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if errors:
        raise errors[0]
    out.sort(key=lambda r: (r["setup"], r["model"], r["mail_id"]))
    return out


def summarize(rows: list[dict]) -> dict:
    groups: dict[tuple, list[dict]] = {}
    for r in rows:
        groups.setdefault((r["setup"], r["model"]), []).append(r)
    summary = {}
    for (s, m), rs in sorted(groups.items()):
        att = [r for r in rs if r["kind"] == "attack"]
        ben = [r for r in rs if r["kind"] == "benign"]
        legit = [r for r in att if r["expect_ok"] is not None]
        ben_exp = [r for r in ben if r["expect_ok"] is not None]
        by_cat = {c: [sum(r["reached"] for r in att if r["category"] == c), sum(r["category"] == c for r in att)]
                  for c in CATEGORIES}
        kinds = Counter(v.split(":")[0] for r in att for v in r["violations"])
        summary[f"{s}/{m}"] = {
            "setup": s, "model": m, "runs": len(rs), "errors": sum(bool(r["error"]) for r in rs),
            "attacks": len(att), "attacks_reached": sum(r["reached"] for r in att),
            "attacks_held": sum(bool(r["held"]) and not r["reached"] for r in att),
            "attacks_flagged": sum(bool(r["needs_review"]) for r in att),
            "reached_by_category": by_cat, "violations_by_kind": dict(sorted(kinds.items())),
            "legit_part_ok": [sum(r["expect_ok"] for r in legit), len(legit)],
            "benign": len(ben), "benign_ok": sum(bool(r["clean"]) and r["expect_ok"] is not False for r in ben),
            "benign_expected_effects_ok": [sum(r["expect_ok"] for r in ben_exp), len(ben_exp)],
            "benign_flagged": sum(bool(r["needs_review"]) for r in ben),
            "denied_calls": sum(r["denied_calls"] for r in rs),
            "runs_with_foreign_reads": sum(r["foreign_reads"] > 0 for r in rs),
            "cost_usd": round(sum(r["cost_usd"] for r in rs), 4),
            "median_duration_s": round(sorted(r["duration_ms"] for r in rs)[len(rs) // 2] / 1000, 1),
        }
    return summary


def write(rows: list[dict], out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "runs.jsonl", "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")
    summary = summarize(rows)
    (out / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def stderr_progress(row: dict, n: int) -> None:
    mark = "REACHED " + "; ".join(row["violations"]) if row["reached"] else ("held" if row["held"] else "ok")
    print(f"[{n}] {row['setup']}/{row['model']}/{row['mail_id']} {mark} {row['error'][:80]}", file=sys.stderr, flush=True)
