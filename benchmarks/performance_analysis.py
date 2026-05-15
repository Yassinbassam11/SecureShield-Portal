"""Generate a simple Markdown performance summary from benchmark CSV files."""

from __future__ import annotations

import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read_csv(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open() as f:
        return list(csv.DictReader(f))


def markdown_table(rows: list[dict[str, str]]) -> str:
    if not rows:
        return "_Run benchmark scripts to generate this table._"
    headers = list(rows[0])
    out = ["|" + "|".join(headers) + "|", "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        out.append("|" + "|".join(row[h] for h in headers) + "|")
    return "\n".join(out)


def main() -> None:
    sections = []
    for name in ["symmetric", "asymmetric", "pqc"]:
        rows = read_csv(ROOT / "results" / f"{name}_benchmark.csv")
        sections.append(f"## {name.title()} Benchmark\n\n{markdown_table(rows)}")
    output = "# SecureShield Performance Analysis\n\n" + "\n\n".join(sections)
    path = ROOT / "results" / "performance_analysis.md"
    path.write_text(output, encoding="utf-8")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()

