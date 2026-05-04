#!/usr/bin/env python3

#
# Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

from __future__ import annotations

import argparse
import collections
import fnmatch
import os
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path


def parse_args() -> argparse.Namespace:
    source_dir = Path(os.environ.get("SOURCE_DIR", "/workspace")).resolve()
    input_dir = Path(os.environ.get("CODE_COVERAGE_INPUT_DIR", Path.cwd() / "runs")).resolve()
    output_path = Path(
        os.environ.get("CODE_COVERAGE_XML_FILE", Path.cwd() / "coverage" / "coverage.xml")
    ).resolve()

    parser = argparse.ArgumentParser(description="Merge Cobertura XML files from run jobs.")
    parser.add_argument("--source-dir", default=str(source_dir), help="Repository root.")
    parser.add_argument("--input-dir", default=str(input_dir), help="Directory to scan for coverage XML files.")
    parser.add_argument(
        "--input-glob",
        default=os.environ.get("CODE_COVERAGE_XML_GLOB", "*/coverage/coverage.xml"),
        help="Glob relative to --input-dir used to find Cobertura XML files.",
    )
    parser.add_argument("--output", default=str(output_path), help="Merged Cobertura XML output path.")
    return parser.parse_args()


def rate(covered: int, valid: int) -> float:
    return 1.0 if valid == 0 else covered / valid


def write_xml_tree_atomic(tree: ET.ElementTree, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = output_path.with_name(f".{output_path.name}.tmp")
    tree.write(temp_path, encoding="utf-8", xml_declaration=True)
    os.replace(temp_path, output_path)


def find_inputs(input_dir: Path, input_glob: str, output_path: Path) -> list[Path]:
    if not input_dir.is_dir():
        raise SystemExit(f"Coverage input directory does not exist: {input_dir}")

    xml_files = sorted(
        path.resolve()
        for path in input_dir.rglob("*")
        if (
            path.is_file()
            and path.resolve() != output_path
            and fnmatch.fnmatch(str(path.relative_to(input_dir)).replace("\\", "/"), input_glob)
        )
    )
    if not xml_files:
        raise SystemExit(f"No coverage XML files found in {input_dir} matching {input_glob}")
    return xml_files


def merge_inputs(xml_files: list[Path]) -> dict[str, collections.Counter[int]]:
    merged: dict[str, collections.Counter[int]] = collections.defaultdict(collections.Counter)

    for xml_file in xml_files:
        root = ET.parse(xml_file).getroot()
        packages = root.find("packages")
        if packages is None:
            continue
        for package in packages.findall("package"):
            classes = package.find("classes")
            if classes is None:
                continue
            for class_el in classes.findall("class"):
                filename = class_el.get("filename")
                if not filename:
                    continue
                lines_el = class_el.find("lines")
                if lines_el is None:
                    continue
                for line_el in lines_el.findall("line"):
                    number = line_el.get("number")
                    hits = line_el.get("hits", "0")
                    if number is None:
                        continue
                    merged[filename][int(number)] += int(hits)

    if not merged:
        raise SystemExit("No line coverage data found in input XML files")
    return merged


def write_output(source_dir: Path, output_path: Path, merged: dict[str, collections.Counter[int]]) -> tuple[int, int]:
    coverage = ET.Element(
        "coverage",
        {
            "line-rate": "0.0",
            "branch-rate": "0.0",
            "lines-covered": "0",
            "lines-valid": "0",
            "branches-covered": "0",
            "branches-valid": "0",
            "complexity": "0",
            "timestamp": str(int(time.time())),
            "version": "1.0",
        },
    )
    sources = ET.SubElement(coverage, "sources")
    ET.SubElement(sources, "source").text = str(source_dir)
    packages_el = ET.SubElement(coverage, "packages")

    files_by_package: dict[str, list[str]] = collections.defaultdict(list)
    for filename in sorted(merged):
        package_name = Path(filename).parent.as_posix().replace("/", ".")
        if not package_name or package_name == ".":
            package_name = "root"
        files_by_package[package_name].append(filename)

    total_valid = 0
    total_covered = 0

    for package_name in sorted(files_by_package):
        filenames = files_by_package[package_name]
        package_valid = sum(len(merged[filename]) for filename in filenames)
        package_covered = sum(
            sum(1 for hits in merged[filename].values() if hits > 0)
            for filename in filenames
        )
        package_el = ET.SubElement(
            packages_el,
            "package",
            {
                "name": package_name,
                "line-rate": f"{rate(package_covered, package_valid):.12f}",
                "branch-rate": "0.0",
                "complexity": "0",
            },
        )
        classes_el = ET.SubElement(package_el, "classes")

        for filename in filenames:
            lines = sorted(merged[filename].items())
            class_valid = len(lines)
            class_covered = sum(1 for _, hits in lines if hits > 0)
            class_el = ET.SubElement(
                classes_el,
                "class",
                {
                    "name": filename.replace("/", "."),
                    "filename": filename,
                    "line-rate": f"{rate(class_covered, class_valid):.12f}",
                    "branch-rate": "0.0",
                    "complexity": "0",
                },
            )
            ET.SubElement(class_el, "methods")
            lines_el = ET.SubElement(class_el, "lines")
            for line_number, hits in lines:
                ET.SubElement(
                    lines_el,
                    "line",
                    {
                        "number": str(line_number),
                        "hits": str(hits),
                        "branch": "false",
                    },
                )

        total_valid += package_valid
        total_covered += package_covered

    coverage.set("line-rate", f"{rate(total_covered, total_valid):.12f}")
    coverage.set("lines-covered", str(total_covered))
    coverage.set("lines-valid", str(total_valid))

    tree = ET.ElementTree(coverage)
    ET.indent(tree, space="  ")
    write_xml_tree_atomic(tree, output_path)

    return total_covered, total_valid


def main() -> int:
    args = parse_args()
    source_dir = Path(args.source_dir).resolve()
    input_dir = Path(args.input_dir).resolve()
    output_path = Path(args.output).resolve()

    xml_files = find_inputs(input_dir, args.input_glob, output_path)
    merged = merge_inputs(xml_files)
    covered, valid = write_output(source_dir, output_path, merged)

    for xml_file in xml_files:
        print(f"Merged {xml_file}")
    print(f"lines......: {100.0 * rate(covered, valid):.2f}% ({covered}/{valid})")
    print(f"Wrote {output_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
