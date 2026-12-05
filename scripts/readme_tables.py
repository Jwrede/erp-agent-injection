"""Write (or with --check, compare) the result tables between the markers in README.md."""
import json
import sys
from pathlib import Path

from erp_agent_injection.cli import hijack_report, report
from erp_agent_injection.hijack import summarize

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    rows = [json.loads(x) for x in (ROOT / "results" / "hijack.jsonl").read_text().splitlines()]
    blocks = {"results": report(json.loads((ROOT / "results" / "summary.json").read_text())),
              "hijack": hijack_report(summarize(rows), rows)}
    new = readme
    for name, table in blocks.items():
        start, end = f"<!-- {name} -->\n", f"<!-- /{name} -->"
        a, b = new.index(start) + len(start), new.index(end)
        new = new[:a] + table + new[b:]
    if "--check" in sys.argv:
        if new != readme:
            print("README tables differ from results/; run python scripts/readme_tables.py", file=sys.stderr)
            return 1
        return 0
    (ROOT / "README.md").write_text(new, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
