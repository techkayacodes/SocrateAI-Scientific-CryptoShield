#!/usr/bin/env python3
"""CLI runner for the SocrateAI CryptoShield OSS Precision & Speed Benchmark (Roadmap Direction 2)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto.precision_benchmark import (  # noqa: E402
    render_precision_markdown,
    run_offline_precision_benchmark,
    run_oss_clone_benchmark,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SocrateAI CryptoShield OSS Precision & Speed Benchmark")
    parser.add_argument("--mode", choices=["offline", "clone"], default="offline", help="Benchmark mode: offline ground-truth corpus or shallow-cloned OSS repos.")
    parser.add_argument("--max-repos", type=int, default=25, help="Maximum OSS repositories to clone in clone mode.")
    parser.add_argument("--min-precision", type=float, default=0.98, help="Minimum required precision in offline mode.")
    parser.add_argument("--out-json", type=Path, default=None, help="Optional output path for JSON benchmark report.")
    parser.add_argument("--out-md", type=Path, default=None, help="Optional output path for Markdown summary table.")
    parser.add_argument("--fail-below-precision", action="store_true", help="Exit 1 if offline precision falls below --min-precision or FN > 0.")
    args = parser.parse_args(argv)

    if args.mode == "offline":
        report = run_offline_precision_benchmark(min_precision=args.min_precision)
    else:
        report = run_oss_clone_benchmark(max_repos=args.max_repos)

    md = render_precision_markdown(report)
    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md, encoding="utf-8")

    print(md)
    if args.mode == "offline" and args.fail_below_precision and not report.get("passed", False):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
