"""Write the cargo-llvm-cov line coverage as a metric for the Statistics workflow."""

import json
import sys
from pathlib import Path
from typing import cast

ARGUMENT_COUNT = 3
Summary = dict[str, list[dict[str, dict[str, dict[str, float]]]]]


def line_coverage(summary: Summary) -> float | None:
    lines = summary["data"][0]["totals"]["lines"]
    return round(lines["percent"], 2) if lines["count"] else None


def write_metrics(summary_path: Path, output_dir: Path) -> None:
    summary = cast("Summary", json.loads(summary_path.read_text(encoding="utf-8")))
    output_dir.mkdir(parents=True, exist_ok=True)
    metric = {"id": "coverage", "label": "coverage", "value": line_coverage(summary), "kind": "percent", "badge": True}
    _ = (output_dir / "coverage.json").write_text(json.dumps(metric, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str]) -> int:
    if len(argv) != ARGUMENT_COUNT:
        print("Usage: write-coverage-metrics.py <llvm-cov-summary.json> <output-dir>", file=sys.stderr)
        return 2
    write_metrics(Path(argv[1]), Path(argv[2]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception as error:  # A crash is a technical failure, never a FAIL verdict.
        print(f"ERROR: {type(error).__name__}: {error}", file=sys.stderr)
        sys.exit(2)
