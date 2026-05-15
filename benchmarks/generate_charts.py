"""Generate simple SVG benchmark charts without third-party libraries."""

from __future__ import annotations

import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"


def read_rows(name: str) -> list[dict[str, str]]:
    with (RESULTS / name).open(newline="") as f:
        return list(csv.DictReader(f))


def bar_chart(rows: list[dict[str, str]], metric: str, title: str, output: Path) -> None:
    width = 980
    row_h = 46
    left = 260
    top = 70
    chart_w = 620
    height = top + row_h * len(rows) + 70
    values = [float(r[metric]) for r in rows]
    max_value = max(values) if values else 1.0
    colors = ["#2563eb", "#059669", "#dc2626", "#7c3aed", "#ea580c", "#0891b2"]

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="40" y="38" font-family="Arial" font-size="24" font-weight="700" fill="#111827">{title}</text>',
        f'<line x1="{left}" y1="{top - 20}" x2="{left}" y2="{height - 45}" stroke="#374151" stroke-width="1"/>',
    ]

    for i, row in enumerate(rows):
        y = top + i * row_h
        value = float(row[metric])
        bar_w = 1 if max_value == 0 else int((value / max_value) * chart_w)
        label = row["operation"]
        parts.extend(
            [
                f'<text x="40" y="{y + 19}" font-family="Arial" font-size="14" fill="#111827">{label}</text>',
                f'<rect x="{left}" y="{y}" width="{bar_w}" height="26" rx="3" fill="{colors[i % len(colors)]}"/>',
                f'<text x="{left + bar_w + 8}" y="{y + 19}" font-family="Arial" font-size="14" fill="#111827">{value:.6g}</text>',
            ]
        )

    parts.append("</svg>")
    output.write_text("\n".join(parts), encoding="utf-8")


def main() -> None:
    RESULTS.mkdir(exist_ok=True)
    bar_chart(read_rows("symmetric_benchmark.csv"), "seconds", "Symmetric Runtime Comparison (seconds)", RESULTS / "symmetric_runtime.svg")
    bar_chart(read_rows("symmetric_benchmark.csv"), "peak_kib", "Symmetric Peak Memory (KiB)", RESULTS / "symmetric_memory.svg")
    bar_chart(read_rows("asymmetric_benchmark.csv"), "seconds", "ElGamal Runtime Comparison (seconds)", RESULTS / "asymmetric_runtime.svg")
    bar_chart(read_rows("pqc_benchmark.csv"), "seconds", "PQC vs ElGamal Runtime Comparison (seconds)", RESULTS / "pqc_runtime.svg")
    print("wrote SVG charts to results/")


if __name__ == "__main__":
    main()

