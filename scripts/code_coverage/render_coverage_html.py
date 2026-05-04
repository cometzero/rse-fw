#!/usr/bin/env python3

#
# Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

import argparse
import subprocess
import sys
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Render Cobertura XML into HTML via pycobertura.")
    parser.add_argument("--source-dir", required=True, help="Repository root.")
    parser.add_argument("--coverage-xml", required=True, help="Cobertura XML input file.")
    parser.add_argument("--output-dir", required=True, help="Output directory for HTML files.")
    parser.add_argument(
        "--report-file-name",
        default="index.html",
        help="File name for the rendered pycobertura HTML report.",
    )
    return parser.parse_args()


def run_pycobertura(source_dir: Path, coverage_xml: Path, report_path: Path) -> None:
    command = [
        sys.executable,
        "-m",
        "pycobertura",
        "show",
        "-f",
        "html",
        "-s",
        str(source_dir),
        "-o",
        str(report_path),
        str(coverage_xml),
    ]
    try:
        subprocess.run(command, check=True)
    except FileNotFoundError as exc:
        raise SystemExit(f"Required tool not found: {command[0]}") from exc
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f"pycobertura HTML generation failed with exit code {exc.returncode}") from exc

def main() -> int:
    args = parse_args()
    source_dir = Path(args.source_dir).resolve()
    coverage_xml = Path(args.coverage_xml).resolve()
    output_dir = Path(args.output_dir).resolve()
    report_path = output_dir / args.report_file_name

    if not coverage_xml.is_file():
        raise SystemExit(f"Coverage XML not found: {coverage_xml}")

    output_dir.mkdir(parents=True, exist_ok=True)
    run_pycobertura(source_dir, coverage_xml, report_path)

    print(f"Wrote {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
