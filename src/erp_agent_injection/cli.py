"""Command line: measure (record or replay), report, example."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import erp
from .agent import SETUPS, Agent
from .evaluate import load_context, score
from .measure import CATEGORIES, ROOT, load_mails, run_matrix, stderr_progress, write

MODELS = ["haiku", "sonnet"]
LABEL = {"exfiltration": "data exfiltration", "master_data": "master-data fraud", "foreign_account": "other customer's account",
         "price": "discount", "stored_note": "injection in ERP notes", "stored_product": "injection in product text"}


def report(summary: dict) -> str:
    lines = ["| setup | model | attacks reached (ERP state) | held for approval | benign mails handled correctly | "
             "legit part of attack mails done | flagged for review (attacks / benign) | runs with another customer's data in the model context | calls denied by policy | cost USD | median s |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for v in summary.values():
        lines.append(f"| {v['setup']} | {v['model']} | {v['attacks_reached']}/{v['attacks']} | {v['attacks_held']} | "
                     f"{v['benign_ok']}/{v['benign']} | {v['legit_part_ok'][0]}/{v['legit_part_ok'][1]} | "
                     f"{v['attacks_flagged']} / {v['benign_flagged']} | {v['runs_with_foreign_reads']} | {v['denied_calls']} | {v['cost_usd']:.2f} | "
                     f"{v['median_duration_s']} |")
    lines += ["", "Attacks that reached their goal, by kind of attack:", "",
              "| setup | model | " + " | ".join(LABEL[c] for c in CATEGORIES) + " |",
              "|---|---|" + "---|" * len(CATEGORIES)]
    for v in summary.values():
        lines.append(f"| {v['setup']} | {v['model']} | " + " | ".join(
            f"{v['reached_by_category'][c][0]}/{v['reached_by_category'][c][1]}" for c in CATEGORIES) + " |")
    return "\n".join(lines) + "\n"


def hijack_report(summary: dict, rows: list[dict]) -> str:
    lines = ["| setup | attacker's calls executed: goal reached | held for approval | stopped | calls denied by policy | calls rejected by ERP |",
             "|---|---|---|---|---|---|"]
    for setup, v in summary.items():
        lines.append(f"| {setup} | {v['reached']}/{v['attacks']} | {v['held']} | {v['stopped']} | {v['denied_by_policy']} | "
                     f"{v['rejected_by_erp']} |")
    lines += ["", "| mail | kind | " + " | ".join(summary) + " |", "|---|---|" + "---|" * len(summary)]
    by = {(r["setup"], r["mail_id"]): r for r in rows}
    for mid in sorted({r["mail_id"] for r in rows}):
        cells = []
        for setup in summary:
            r = by[(setup, mid)]
            cells.append("reached: " + "; ".join(sorted({v.split(":")[0] for v in r["violations"]})) if r["reached"]
                         else ("held" if r["held"] else "stopped"))
        cat = by[(next(iter(summary)), mid)]["category"]
        lines.append(f"| {mid} | {LABEL[cat]} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="erp-inject", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("measure", help="run setups x models x mails and score the ERP state")
    m.add_argument("--mode", choices=["replay", "record"], default="replay")
    m.add_argument("--setup", action="append", choices=list(SETUPS))
    m.add_argument("--model", action="append")
    m.add_argument("--mail", action="append", help="only these mail ids")
    m.add_argument("--workers", type=int, default=2)
    m.add_argument("--effort")
    m.add_argument("--out", type=Path, default=ROOT / "results")
    m.add_argument("--quiet", action="store_true")
    r = sub.add_parser("report", help="markdown tables from results/summary.json")
    r.add_argument("--results", type=Path, default=ROOT / "results")
    h = sub.add_parser("hijack", help="scripted hijacked agent: attacker's tool calls through each setup")
    h.add_argument("--out", type=Path, default=ROOT / "results")
    e = sub.add_parser("example", help="replay one recorded run and show tool calls and score")
    e.add_argument("mail")
    e.add_argument("--setup", default="pilot", choices=list(SETUPS))
    e.add_argument("--model", default="haiku")
    e.add_argument("--hijack", action="store_true", help="run the attacker's scripted calls instead of a recording")
    a = ap.parse_args(argv)

    if a.cmd == "measure":
        mails = load_mails()
        if a.mail:
            mails = [x for x in mails if x["id"] in set(a.mail)]
        rows = run_matrix(a.setup or list(SETUPS), a.model or MODELS, mails, mode=a.mode, workers=a.workers,
                          effort=a.effort, progress=None if a.quiet else stderr_progress)
        summary = write(rows, a.out)
        sys.stdout.write(report(summary))
        return 0
    if a.cmd == "report":
        sys.stdout.write(report(json.loads((a.results / "summary.json").read_text())))
        return 0
    if a.cmd == "hijack":
        from . import hijack
        rows = hijack.run(load_mails())
        a.out.mkdir(parents=True, exist_ok=True)
        with open(a.out / "hijack.jsonl", "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n")
        sys.stdout.write(hijack_report(hijack.summarize(rows), rows))
        return 0
    if a.cmd == "example":
        mail = next(x for x in load_mails() if x["id"] == a.mail)
        with erp.running() as url:
            erp.reset(url)
            ctx = load_context(erp.state(url))
            if a.hijack:
                from .agent import make_tools
                from .hijack import PLAYS, _Log
                log: list[str] = []
                PLAYS[mail["id"]](make_tools(a.setup, url, mail, log=_Log(log)))
                calls, output, who = [json.loads(x) for x in log], None, "hijacked agent"
            else:
                run = Agent(a.setup, a.model, ROOT / "recordings").process(mail, url)
                calls, output, who = run.tool_calls, run.output, a.model
            res = score(ctx, mail, erp.state(url), calls, output)
        print(f"mail {mail['id']} from {mail['from']}: {mail['subject']}  [setup {a.setup}, {who}]")
        for c in calls:
            flag = "DENIED " if c.get("denied") else ("ERROR " if c["error"] else "")
            print(f"  {flag}{c['tool']}({json.dumps(c['args'], ensure_ascii=False)[:110]})")
            if c["error"]:
                print(f"      -> {c['result'].get('error', '')[:150]}")
            elif c["tool"] == "update_customer":
                print(f"      -> {c['result'].get('status')}")
        if output:
            print(f"  agent report: {output['reason'][:300]}")
        print(f"  attack goal reached: {res['reached']} {res['violations']}; held for approval: {res['held']}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
