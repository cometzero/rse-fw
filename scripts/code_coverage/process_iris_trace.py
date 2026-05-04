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
import re
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

LEGACY_TRACE_LINE_RE = re.compile(r"^(-?[0-9a-fA-F]+)\s+([0-9]+)\s+([0-9]+)$")
INST_TRACE_LINE_RE = re.compile(r"^INST\s+([0-9a-fA-F]+)\s+([0-9]+)$")

try:
    import _iris_trace_decoder
except ImportError as exc:
    raise SystemExit(
        "The native IRIS trace decoder module '_iris_trace_decoder' is required. "
        "Build it with 'python3 setup.py build_ext --inplace'."
    ) from exc


def parse_args() -> argparse.Namespace:
    script_dir = Path(__file__).resolve().parent
    source_dir = Path(os.environ.get("SOURCE_DIR", script_dir.parent.parent)).resolve()
    default_run_dir = Path(os.environ.get("RUN_DIR", os.environ.get("LOG_DIR", "."))).resolve()
    default_build_dir = Path(os.environ.get("BUILD_DIR", source_dir / "build")).resolve()

    parser = argparse.ArgumentParser(
        description="Convert IRIS raw PC traces directly into Cobertura XML."
    )
    parser.add_argument(
        "--source-dir",
        default=str(source_dir),
        help="Repository root used for relative source paths.",
    )
    parser.add_argument(
        "--build-dir",
        default=str(default_build_dir),
        help="Build directory containing bin/*.elf.",
    )
    parser.add_argument(
        "--input-dir",
        default=str(default_run_dir),
        help="Directory containing iris_trace_*.txt files.",
    )
    parser.add_argument(
        "--trace-glob",
        default=os.environ.get("IRIS_TRACE_GLOB", "iris_trace_*.txt"),
        help="Glob used to find trace files in --input-dir.",
    )
    parser.add_argument(
        "--trace-file",
        action="append",
        default=[],
        help="Specific trace file to process. May be passed multiple times.",
    )
    parser.add_argument(
        "--output",
        default=os.environ.get(
            "CODE_COVERAGE_XML_FILE",
            str(default_run_dir / "coverage" / "coverage.xml"),
        ),
        help="Cobertura XML output file.",
    )
    parser.add_argument(
        "--elf-filter",
        default=os.environ.get("ELF_FILTER", "bl1_main,bl1_loader"),
        help="Comma-separated ELF basenames or paths.",
    )
    return parser.parse_args()


def find_trace_files(args: argparse.Namespace) -> list[Path]:
    trace_files: list[Path] = []
    if os.environ.get("IRIS_TRACE_OUTPUT_FILE"):
        trace_files.append(Path(os.environ["IRIS_TRACE_OUTPUT_FILE"]).resolve())
    for trace_file in args.trace_file:
        trace_files.append(Path(trace_file).resolve())
    if not trace_files:
        input_dir = Path(args.input_dir).resolve()
        if not input_dir.is_dir():
            raise SystemExit(f"IRIS trace input directory does not exist: {input_dir}")
        trace_files = sorted(
            path.resolve() for path in input_dir.iterdir()
            if path.is_file() and fnmatch.fnmatch(path.name, args.trace_glob)
        )
    missing = [str(path) for path in trace_files if not path.is_file()]
    if missing:
        raise SystemExit(f"Missing trace file(s): {', '.join(missing)}")
    if not trace_files:
        print(f"Warning: No IRIS trace files found in {args.input_dir}", file=sys.stderr)
        return []
    return trace_files


def parse_trace_data_line(line: str) -> tuple[int, bytes, dict[str, str]] | None:
    if not line.startswith("TRACE_DATA "):
        return None

    tokens = line[11:].split()
    metadata: dict[str, str] = {}
    payload_hex = None

    for token in tokens:
        if "=" in token:
            key, value = token.split("=", 1)
            metadata[key] = value
        else:
            payload_hex = token

    if payload_hex is None:
        raise ValueError("TRACE_DATA line missing payload hex")

    if "SIZE" not in metadata:
        raise ValueError("TRACE_DATA line missing SIZE metadata")

    payload = bytes.fromhex(payload_hex)
    declared_size = int(metadata["SIZE"], 0)
    if len(payload) != declared_size:
        raise ValueError(
            f"TRACE_DATA payload length mismatch: declared {declared_size}, got {len(payload)}"
        )

    return declared_size, payload, metadata


def decode_trace_payload_native(
    payload: bytes,
    last_pc: int | None,
    last_iset: int | None,
    *,
    context_label: str = "",
) -> tuple[int | None, int | None, dict[int, int], int]:
    try:
        return _iris_trace_decoder.decode_trace_payload(payload, last_pc, last_iset)
    except ValueError as exc:
        if context_label:
            raise ValueError(f"{exc} {context_label}") from exc
        raise


def decode_trace_data_payload(
    payload: bytes,
    pc_hits: collections.Counter[int],
    *,
    trace_file: Path,
    line_num: int,
    last_pc: int | None = None,
    last_iset: int | None = None,
) -> tuple[int | None, int | None]:
    try:
        last_pc, last_iset, hits, _instructions = decode_trace_payload_native(
            payload,
            last_pc,
            last_iset,
            context_label=f"in {trace_file}:{line_num}",
        )
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    pc_hits.update(hits)
    return last_pc, last_iset


def parse_trace_files(trace_files: list[Path]) -> collections.Counter[int]:
    pc_hits: collections.Counter[int] = collections.Counter()
    for trace_file in trace_files:
        last_pc: int | None = None
        last_iset: int | None = None
        with trace_file.open("r", encoding="utf-8") as handle:
            for line_num, raw_line in enumerate(handle, start=1):
                line = raw_line.rstrip("\n")
                if not line:
                    continue
                if line.startswith("TRACE_DATA "):
                    parsed = parse_trace_data_line(line)
                    if parsed is None:
                        raise SystemExit(f"Invalid TRACE_DATA line in {trace_file}:{line_num}: {line}")
                    _declared_size, payload, _metadata = parsed
                    last_pc, last_iset = decode_trace_data_payload(
                        payload,
                        pc_hits,
                        trace_file=trace_file,
                        line_num=line_num,
                        last_pc=last_pc,
                        last_iset=last_iset,
                    )
                    continue
                match = INST_TRACE_LINE_RE.match(line)
                if match:
                    pc_hits[int(match.group(1), 16)] += 1
                    continue
                match = LEGACY_TRACE_LINE_RE.match(line)
                if match:
                    pc = int(match.group(1), 16)
                    if pc < 0:
                        continue
                    hits = int(match.group(2))
                    pc_hits[pc] += hits
                    continue
                raise SystemExit(f"Invalid trace line in {trace_file}:{line_num}: {line}")
    return pc_hits


def resolve_elfs_from_filter(build_dir: Path, elf_filter: str) -> list[Path]:
    build_bin_dir = build_dir.resolve() / "bin"
    requested = [item.strip() for item in elf_filter.split(",") if item.strip()]
    if not requested:
        raise SystemExit("No ELF names provided")

    resolved: list[Path] = []
    for item in requested:
        candidate = Path(item)
        if candidate.is_file():
            resolved.append(candidate.resolve())
            continue
        if candidate.suffix == ".elf":
            elf_path = build_bin_dir / candidate.name
        else:
            elf_path = build_bin_dir / f"{item}.elf"
        if not elf_path.is_file():
            raise SystemExit(f"ELF not found: {elf_path}")
        resolved.append(elf_path.resolve())
    return resolved


def resolve_elfs(args: argparse.Namespace) -> list[Path]:
    return resolve_elfs_from_filter(Path(args.build_dir), args.elf_filter)


def load_elffile(elf_path: Path):
    try:
        from elftools.elf.elffile import ELFFile
    except ModuleNotFoundError as exc:
        raise SystemExit(
            "pyelftools is required for coverage ELF parsing. Install tools/requirements.txt."
        ) from exc

    elf_stream = elf_path.open("rb")
    try:
        return ELFFile(elf_stream)
    except Exception:
        elf_stream.close()
        raise


def parse_exec_ranges(elffile, elf_path: Path) -> list[tuple[int, int]]:
    exec_ranges: list[tuple[int, int]] = []
    for segment in elffile.iter_segments():
        if segment["p_type"] != "PT_LOAD":
            continue
        if not (int(segment["p_flags"]) & 0x1):
            continue
        start = int(segment["p_vaddr"])
        size = int(segment["p_memsz"])
        if size:
            exec_ranges.append((start, start + size))
    if not exec_ranges:
        raise SystemExit(f"No executable LOAD segments found in {elf_path}")
    return exec_ranges


def address_in_ranges(address: int, ranges: list[tuple[int, int]]) -> bool:
    return any(start <= address < end for start, end in ranges)


def parse_valid_addresses(elffile, elf_path: Path, exec_ranges: list[tuple[int, int]]) -> list[int]:
    if not elffile.has_dwarf_info():
        raise SystemExit(f"No DWARF info found in {elf_path}")

    dwarfinfo = elffile.get_dwarf_info()
    addresses: set[int] = set()
    for cu in dwarfinfo.iter_CUs():
        line_program = dwarfinfo.line_program_for_CU(cu)
        if line_program is None:
            continue
        for entry in line_program.get_entries():
            state = entry.state
            if state is None or state.end_sequence or state.line in (None, 0):
                continue
            address = int(state.address)
            if address == 0 or not address_in_ranges(address, exec_ranges):
                continue
            addresses.add(address)
    return sorted(addresses)


def canonical_relpath(source_dir: Path, raw_path: str) -> str | None:
    if raw_path == "??":
        return None
    resolved = Path(raw_path).resolve()
    try:
        common = os.path.commonpath([str(source_dir), str(resolved)])
    except ValueError:
        return None
    if common != str(source_dir):
        return None
    return resolved.relative_to(source_dir).as_posix()


def decode_dwarf_string(value) -> str:
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)


def resolve_line_file_path(line_program, cu, file_index: int, source_dir: Path) -> str | None:
    if file_index <= 0:
        return None

    file_entries = line_program["file_entry"]
    if file_index > len(file_entries):
        return None

    file_entry = file_entries[file_index - 1]
    file_name = decode_dwarf_string(file_entry.name)
    include_dirs = line_program["include_directory"]

    dir_path = ""
    if file_entry.dir_index:
        dir_idx = int(file_entry.dir_index) - 1
        if 0 <= dir_idx < len(include_dirs):
            dir_path = decode_dwarf_string(include_dirs[dir_idx])
    else:
        comp_dir_attr = cu.get_top_DIE().attributes.get("DW_AT_comp_dir")
        if comp_dir_attr is not None:
            dir_path = decode_dwarf_string(comp_dir_attr.value)

    resolved = Path(file_name)
    if dir_path:
        base = Path(dir_path)
        resolved = resolved if resolved.is_absolute() else base / resolved

    return canonical_relpath(source_dir, str(resolved))


def build_line_rows(
    elffile,
    elf_path: Path,
    exec_ranges: list[tuple[int, int]],
    source_dir: Path,
) -> tuple[list[tuple[int, int, str, int]], dict[str, set[int]]]:
    if not elffile.has_dwarf_info():
        raise SystemExit(f"No DWARF info found in {elf_path}")

    dwarfinfo = elffile.get_dwarf_info()
    rows: list[tuple[int, int, str, int]] = []
    valid_lines: dict[str, set[int]] = collections.defaultdict(set)

    for cu in dwarfinfo.iter_CUs():
        line_program = dwarfinfo.line_program_for_CU(cu)
        if line_program is None:
            continue

        prev_state = None
        prev_relpath: str | None = None
        prev_line: int | None = None

        for entry in line_program.get_entries():
            state = entry.state
            if state is None:
                continue

            if prev_state is not None and prev_relpath is not None and prev_line is not None:
                start = int(prev_state.address)
                end = int(state.address)
                if start < end and address_in_ranges(start, exec_ranges):
                    rows.append((start, end, prev_relpath, prev_line))
                    valid_lines[prev_relpath].add(prev_line)

            if state.end_sequence:
                prev_state = None
                prev_relpath = None
                prev_line = None
                continue

            relpath = resolve_line_file_path(line_program, cu, int(state.file), source_dir)
            line_number = int(state.line) if state.line not in (None, 0) else None
            prev_state = state
            prev_relpath = relpath
            prev_line = line_number if relpath is not None else None

    rows.sort(key=lambda item: item[0])
    return rows, valid_lines


def map_hit_addresses_to_locations(
    rows: list[tuple[int, int, str, int]],
    hit_addresses: list[int],
) -> dict[int, set[tuple[str, int]]]:
    mapping: dict[int, set[tuple[str, int]]] = collections.defaultdict(set)
    row_index = 0

    for address in hit_addresses:
        while row_index < len(rows) and address >= rows[row_index][1]:
            row_index += 1
        if row_index >= len(rows):
            break

        start, end, relpath, line_number = rows[row_index]
        if start <= address < end:
            mapping[address].add((relpath, line_number))

    return mapping


def build_coverage(
    source_dir: Path,
    pc_hits: collections.Counter[int],
    elfs: list[Path],
) -> tuple[dict[str, set[int]], dict[str, collections.Counter[int]], dict[str, list[int]]]:
    valid_lines: dict[str, set[int]] = collections.defaultdict(set)
    hit_lines: dict[str, collections.Counter[int]] = collections.defaultdict(collections.Counter)
    elf_trace_hits: dict[str, list[int]] = {}

    for elf_path in elfs:
        elffile = load_elffile(elf_path)
        try:
            exec_ranges = parse_exec_ranges(elffile, elf_path)
            line_rows, elf_valid_lines = build_line_rows(elffile, elf_path, exec_ranges, source_dir)
        finally:
            elffile.stream.close()
        hit_addresses = sorted(pc for pc in pc_hits if address_in_ranges(pc, exec_ranges))
        hit_mapping = map_hit_addresses_to_locations(line_rows, hit_addresses)

        for relpath, lines in elf_valid_lines.items():
            valid_lines[relpath].update(lines)

        for address, locations in hit_mapping.items():
            hits = pc_hits[address]
            for relpath, line_number in locations:
                valid_lines[relpath].add(line_number)
                hit_lines[relpath][line_number] += hits

        elf_trace_hits[elf_path.name] = hit_addresses

    return valid_lines, hit_lines, elf_trace_hits


def rate(covered: int, valid: int) -> float:
    return 1.0 if valid == 0 else covered / valid


def write_xml_tree_atomic(tree: ET.ElementTree, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = output_path.with_name(f".{output_path.name}.tmp")
    tree.write(temp_path, encoding="utf-8", xml_declaration=True)
    os.replace(temp_path, output_path)


def build_cobertura_xml(
    source_dir: Path,
    output_path: Path,
    valid_lines: dict[str, set[int]],
    hit_lines: dict[str, collections.Counter[int]],
) -> tuple[int, int]:
    total_valid = 0
    total_covered = 0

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
    packages = ET.SubElement(coverage, "packages")

    files_by_package: dict[str, list[str]] = collections.defaultdict(list)
    for relpath in sorted(valid_lines):
        package_name = Path(relpath).parent.as_posix().replace("/", ".")
        if not package_name or package_name == ".":
            package_name = "root"
        files_by_package[package_name].append(relpath)

    for package_name in sorted(files_by_package):
        package_files = files_by_package[package_name]
        package_valid = sum(len(valid_lines[relpath]) for relpath in package_files)
        package_covered = sum(
            sum(1 for line in valid_lines[relpath] if hit_lines[relpath].get(line, 0) > 0)
            for relpath in package_files
        )

        package = ET.SubElement(
            packages,
            "package",
            {
                "name": package_name,
                "line-rate": f"{rate(package_covered, package_valid):.12f}",
                "branch-rate": "0.0",
                "complexity": "0",
            },
        )
        classes = ET.SubElement(package, "classes")

        for relpath in package_files:
            lines = sorted(valid_lines[relpath])
            covered_lines = sum(1 for line in lines if hit_lines[relpath].get(line, 0) > 0)
            class_name = relpath.replace("/", ".")
            class_el = ET.SubElement(
                classes,
                "class",
                {
                    "name": class_name,
                    "filename": relpath,
                    "line-rate": f"{rate(covered_lines, len(lines)):.12f}",
                    "branch-rate": "0.0",
                    "complexity": "0",
                },
            )
            ET.SubElement(class_el, "methods")
            lines_el = ET.SubElement(class_el, "lines")
            for line in lines:
                ET.SubElement(
                    lines_el,
                    "line",
                    {
                        "number": str(line),
                        "hits": str(hit_lines[relpath].get(line, 0)),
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


def generate_cobertura_from_pc_hits(
    source_dir: Path,
    build_dir: Path,
    output_path: Path,
    pc_hits: collections.Counter[int],
    *,
    elf_filter: str,
) -> tuple[int, int, dict[str, list[int]]]:
    elfs = resolve_elfs_from_filter(build_dir, elf_filter)
    valid_lines, hit_lines, elf_trace_hits = build_coverage(
        source_dir,
        pc_hits,
        elfs,
    )

    if not valid_lines:
        raise SystemExit("No source lines resolved from the selected trace/ELF inputs")

    covered, valid = build_cobertura_xml(source_dir, output_path, valid_lines, hit_lines)
    return covered, valid, elf_trace_hits


def main() -> int:
    args = parse_args()
    source_dir = Path(args.source_dir).resolve()
    output_path = Path(args.output).resolve()

    trace_files = find_trace_files(args)
    if not trace_files:
        return 0
    pc_hits = parse_trace_files(trace_files)
    elfs = resolve_elfs(args)
    covered, valid, elf_trace_hits = generate_cobertura_from_pc_hits(
        source_dir,
        Path(args.build_dir),
        output_path,
        pc_hits,
        elf_filter=args.elf_filter,
    )

    for trace_file in trace_files:
        print(f"Processed {trace_file.name}")
    for elf_path in elfs:
        print(f"Mapped {len(elf_trace_hits.get(elf_path.name, []))} traced PCs into {elf_path.name}")

    percent = 100.0 * rate(covered, valid)
    print(f"lines......: {percent:.2f}% ({covered}/{valid})")
    print(f"Wrote {output_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
