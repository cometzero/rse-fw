#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#

"""
Check BL1 ROM-facing error-code usage against the generated build metadata.

The checker intentionally works from build artifacts rather than from the
source tree alone:
1. BL1 loader/main map files define the ROM-linked object set in scope.
2. compile_commands.json maps those objects back to source files.
3. error_codes_mapping.csv provides the valid direct ROM-facing codes.
4. error_code_types.json provides the valid enum types for variables passed to
   FATAL_ERR()/NONFATAL_ERR().

Within those source files the checker extracts:
- direct FATAL_ERR()/NONFATAL_ERR() calls,
- direct return statements,
- enough surrounding function/block context to apply conservative static rules.

The deterministic checks implemented here are:
- a ROM-facing identifier must exist in the generated CSV,
- FATAL_ERR()/NONFATAL_ERR() may only use a direct CSV code or a variable of a
  generated valid error-code type,
- a direct return of a CSV error code must have a matching
  FATAL_ERR()/NONFATAL_ERR() earlier in the same lexical block.
- a PSA Crypto API consumer must emit a valid FATAL_ERR()/NONFATAL_ERR() in
  the same failure branch that handles a checked PSA failure.

Anything that looks ROM-facing but cannot be classified confidently is reported
as unresolved rather than guessed.
"""

import argparse
import bisect
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path


ARCHIVE_OBJECT_RE = re.compile(
    r"^(?P<archive>.+\.a)\((?P<member>[^()]+\.o)\)$")
IDENTIFIER_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
MAP_ARCHIVE_RE = re.compile(r"\S+\.a\([^()]+\.o\)")
MAP_OBJECT_RE = re.compile(r"\S+\.o\b")
MACRO_RE = re.compile(r"\b(FATAL_ERR|NONFATAL_ERR)\s*\(")
IF_RE = re.compile(r"\bif\s*\(")
RETURN_RE = re.compile(r"\breturn\b")
CAST_PREFIX_RE = re.compile(
    r"^\(\s*(?:enum\s+)?[A-Za-z_][A-Za-z0-9_\s\*]*\)\s*")
FUNCTION_DEF_RE = re.compile(
    r"(?:^|\n)\s*"
    r"(?P<return_type>("
    r"?:[A-Za-z_][A-Za-z0-9_\s\*]*?"
    r"|enum\s+[A-Za-z_][A-Za-z0-9_]*"
    r"))"
    r"\s+"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
    r"\s*\((?P<params>[^;{}]*)\)\s*\{",
    re.MULTILINE,
)
DECLARATOR_NAME_RE = re.compile(
    r"(?:^|,)\s*(?:\*+\s*)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b")
DIRECT_CONSTANT_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")

ERROR_CODE_PREFIXES = (
    "TFM_PLAT_ERR_",
    "KMU_ERROR_",
    "LCM_ERROR_",
    "MHU_V_2_X_ERR_",
    "MHU_V_3_X_ERR_",
    "MHU_ERR_",
    "ATU_ERR_",
    "INTEGRITY_CHECKER_ERROR_",
    "DCSU_ERROR_",
    "CC3XX_ERR_",
    "SAM_ERROR_",
    "CFI_ERR_",
    "UART_CMSDK_ERR_",
    "UART_PL011_ERR_",
    "CALIPTRA_ERROR_",
)

KNOWN_NON_ERROR_VALUES = {
    0x0,
    0xFFFFFFFF,
}

KNOWN_NON_ERROR_IDENTIFIERS = {
    "TFM_PLAT_ERR_GPT_STRNCMP_COMPARISON_FAILED",
    "DCSU_ERROR_WAIT_UNEXPECTED_COMMAND",
    "DCSU_ERROR_POLL_ANY_RX_NO_COMMAND_PENDING",
    "DCSU_ERROR_POLL_RX_UNEXPECTED_COMMAND_PENDING",
    "DCSU_ERROR_POLL_TX_NO_RESPONSE_PENDING",
    "DCSU_ERROR_GET_FIELD_OFFSET_INVALID_FIELD",
    "DCSU_ERROR_GET_FIELD_SIZE_INVALID_FIELD",
    "DCSU_ERROR_GENERATE_SOC_UNIQUE_ID_NOT_SUPPORTED",
    "DCSU_ERROR_SET_SB_TRUSTED_SOC_UID_STATUS_FAILED",
    "DCSU_ERROR_READ_COD_DATA_NOT_SUPPORTED",
    "DCSU_ERROR_WRITE_OTP_SOC_UID_STATUS_FAILED",
    "DCSU_ERROR_WRITE_OTP_FIELD_OFFSET_LOOKUP_FAILED",
    "DCSU_ERROR_RX_WRITE_FIELD_OFFSET_LOOKUP_FAILED",
    "DCSU_ERROR_READ_WRITE_OTP_UNALIGNED_ACCESS_TOO_LARGE",
    "DCSU_ERROR_READ_OTP_READ_FAILED",
    "DCSU_ERROR_WRITE_OTP_RMW_READ_FAILED",
    "DCSU_ERROR_WRITE_OTP_WRITE_FAILED",
    "DCSU_ERROR_WRITE_ZERO_COUNT_OTP_WRITE_FAILED",
    "DCSU_ERROR_WRITE_ZERO_COUNT_VERIFY_FAILED",
}

IGNORED_MISSING_IDENTIFIER_SUFFIXES = (
    "_NONE",
    "_SUCCESS",
    "_FORCE_UINT_SIZE",
)

IGNORED_MACRO_ARGUMENT_EXPRESSIONS = (
    "LOOKUP_ERROR_CODE(item, ret)",
    "expected_hash->mismatch_err",
    "expected_hash->size_mismatch_err",
)

OFFSET_RE = re.compile(r"offset (?P<offset>\d+)")

"""
  The following does not match:
  - bare calls with no assignment
  - wrappers/macros around PSA calls e.g FIH
  - more complex forms like foo = bar(psa_hash_compute(...))
"""
PSA_STATUS_ASSIGN_RE = re.compile(
    r"(?P<lhs>\b[A-Za-z_][A-Za-z0-9_]*\b)\s*=\s*"
    r"(?P<api>(?:psa_[a-z0-9_]+|bl1_psa_[a-z0-9_]+))\s*\(",
)

EXCLUDED_SOURCE_SUFFIXES = (
    "lib/ext/thin-psa-crypto-core/thin_psa_crypto_core.c",
    "platform/ext/target/arm/rse/common/bl1/cc3xx/cc3xx_rom_crypto.c",
)
EXCLUDED_PSA_FAILURE_CHECK_PATH_PREFIXES = (
    "lib/ext/tf-psa-crypto",
    "bl1/bl1_main/pq_crypto/",
    "platform/ext/target/arm/drivers/cc3xx/",
)


@dataclass(frozen=True)
class CompileEntry:
    output_rel: str
    output_name: str
    source_path: Path


@dataclass(frozen=True)
class Occurrence:
    """Extracted macro use or return statement with its checking context."""
    kind: str
    macro: str | None
    source_path: Path
    line: int
    offset: int
    expression: str
    function_name: str | None
    function_return_type: str | None
    tracked_function: bool
    tracked_names: frozenset[str]
    tracked_log_names: frozenset[str]
    block_path: tuple[int, ...]


@dataclass(frozen=True)
class FunctionContext:
    """Function span plus tracked variable names discovered in it."""
    name: str
    return_type: str
    start: int
    end: int
    open_brace: int
    tracked_function: bool
    tracked_names: frozenset[str]
    tracked_log_names: frozenset[str]


@dataclass(frozen=True)
class PsaFailureCheck:
    """One checked PSA failure branch tied to a specific API call."""
    source_path: Path
    line: int
    offset: int
    api_name: str
    status_name: str
    condition: str
    function_name: str | None
    block_start: int
    block_end: int


@dataclass(frozen=True)
class ResolutionFailure:
    map_path: Path
    object_ref: str
    reason: str


class SourceParseError(RuntimeError):
    """Raised when the checker cannot safely parse a source construct."""


def normalize_expression_for_grouping(expression: str) -> str:
    return " ".join(expression.split())


def print_grouped_occurrences(
    title: str,
    occurrences: list[Occurrence],
    sample_limit: int = 3,
) -> None:
    grouped = defaultdict(list)
    for occurrence in occurrences:
        grouped[
            normalize_expression_for_grouping(occurrence.expression)
        ].append(occurrence)

    print(
        f"\n{title}: {len(occurrences)} across "
        f"{len(grouped)} distinct expression(s)"
    )
    for expression, grouped_occurrences in sorted(
        grouped.items(),
        key=lambda item: (-len(item[1]), item[0]),
    ):
        print(f"  {expression}: {len(grouped_occurrences)} use(s)")
        for occurrence in grouped_occurrences[:sample_limit]:
            print(report_occurrence("    ", occurrence))
        remaining = len(grouped_occurrences) - sample_limit
        if remaining > 0:
            print(f"    ... {remaining} more occurrence(s)")


def print_grouped_resolution_failures(
    title: str,
    failures: list[ResolutionFailure],
    sample_limit: int = 5,
) -> None:
    grouped = defaultdict(list)
    for failure in failures:
        grouped[failure.reason].append(failure)

    print(f"\n{title}: {len(failures)}")
    for reason, grouped_failures in sorted(
        grouped.items(),
        key=lambda item: (-len(item[1]), item[0]),
    ):
        print(f"  {reason}: {len(grouped_failures)} reference(s)")
        for failure in grouped_failures[:sample_limit]:
            print(f"    {failure.map_path}: {failure.object_ref}")
        remaining = len(grouped_failures) - sample_limit
        if remaining > 0:
            print(f"    ... {remaining} more reference(s)")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        description=(
            "Check BL1 ROM-facing error code usage against the generated "
            "error_codes_mapping.csv."
        ),
    )
    parser.add_argument(
        "--build-dir",
        required=True,
        type=Path,
        help=(
            "Path to the SPE build directory, for example "
            "build_tc4/build-spe"
        ),
    )
    parser.add_argument(
        "--compile-commands",
        type=Path,
        help="Path to compile_commands.json",
    )
    parser.add_argument(
        "--error-codes-csv",
        type=Path,
        help="Path to error_codes_mapping.csv",
    )
    parser.add_argument(
        "--error-code-types-json",
        type=Path,
        help="Path to generated valid ROM-facing error-code types JSON",
    )
    parser.add_argument(
        "--bl1-loader-map",
        action="append",
        dest="bl1_loader_maps",
        type=Path,
        help="Path to a BL1 loader map file. Can be passed more than once.",
    )
    parser.add_argument(
        "--bl1-main-map",
        action="append",
        dest="bl1_main_maps",
        type=Path,
        help="Path to a BL1 main map file. Can be passed more than once.",
    )
    parser.add_argument(
        "--fail-on-unresolved",
        action="store_true",
        help=(
            "Treat unresolved log/return expressions and map references "
            "as errors"
        ),
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help=(
            "Print resolved source coverage and unresolved expression "
            "details"
        ),
    )
    parser.add_argument(
        "--stage",
        action="append",
        choices=("bl1_loader", "bl1_main"),
        help="Restrict the check to one or more BL1 stages. Defaults to both.",
    )
    return parser.parse_args()


def normalize_posix_path(path: str) -> str:
    path = path.replace("\\", "/")
    is_absolute = path.startswith("/")
    parts = []
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    normalized = "/".join(parts)
    if is_absolute:
        return f"/{normalized}"
    return normalized


def find_repo_root(start: Path) -> Path:
    for candidate in (start, *start.parents):
        if (candidate / ".git").exists():
            return candidate
    raise RuntimeError(f"Could not locate repository root from {start}")


def find_existing_path(paths: list[Path], label: str) -> Path:
    for path in paths:
        if path.exists():
            return path
    checked = ", ".join(str(path) for path in paths)
    raise FileNotFoundError(f"Could not find {label}. Checked: {checked}")


def find_generated_build_artifact(
    build_dir: Path,
    candidate_paths: list[Path],
    filename: str,
) -> Path:
    """
    Resolve generated files from the build tree while tolerating
    platform-specific binary-dir nesting such as
    platform/target/common/common/config.
    """
    for path in candidate_paths:
        if path.exists():
            return path

    matches = sorted(
        path.resolve()
        for path in build_dir.rglob(filename)
        if path.is_file()
    )
    if len(matches) == 1:
        return matches[0]

    checked = ", ".join(str(path) for path in candidate_paths)
    if matches:
        found = ", ".join(str(path) for path in matches)
        raise FileNotFoundError(
            f"Could not uniquely resolve {filename}. Checked: {checked}. "
            f"Found multiple matches: {found}"
        )

    raise FileNotFoundError(f"Could not find {filename}. Checked: {checked}")


def resolve_default_inputs(
    args: argparse.Namespace,
) -> tuple[Path, Path, Path, list[Path], list[Path]]:
    """Resolve generated inputs from the build directory unless overridden."""
    build_dir = args.build_dir.resolve()
    stages = set(args.stage or ["bl1_loader", "bl1_main"])

    compile_commands = (
        args.compile_commands or build_dir / "compile_commands.json"
    )
    compile_commands = compile_commands.resolve()

    csv_path = args.error_codes_csv or find_generated_build_artifact(
        build_dir,
        [
            build_dir /
            "platform/target/common/config/error_codes_mapping.csv",
            build_dir /
            "platform/target/common/common/config/error_codes_mapping.csv",
            build_dir /
            "platform/config/error_codes_mapping.csv",
        ],
        "error_codes_mapping.csv",
    )
    csv_path = csv_path.resolve()

    error_code_types_json = (
        args.error_code_types_json or find_generated_build_artifact(
            build_dir,
            [
                build_dir
                / "platform/target/common/config/error_code_types.json",
                build_dir
                / "platform/target/common/common/config/error_code_types.json",
                build_dir / "platform/config/error_code_types.json",
            ],
            "error_code_types.json",
        )
    )
    error_code_types_json = error_code_types_json.resolve()

    bl1_loader_maps = []
    if "bl1_loader" in stages:
        bl1_loader_maps = args.bl1_loader_maps or [
            build_dir / "bin/bl1_loader.map"]

    bl1_main_maps = []
    if "bl1_main" in stages:
        bl1_main_maps = args.bl1_main_maps or [build_dir / "bin/bl1_main.map"]
    default_unpatchable = build_dir / "bin/bl1_main_unpatchable.map"
    if (
        "bl1_main" in stages
        and not args.bl1_main_maps
        and default_unpatchable.exists()
    ):
        bl1_main_maps.append(default_unpatchable)

    for map_path in [*bl1_loader_maps, *bl1_main_maps]:
        if not map_path.exists():
            raise FileNotFoundError(f"Map file not found: {map_path}")

    return (
        compile_commands,
        csv_path,
        error_code_types_json,
        [path.resolve() for path in bl1_loader_maps],
        [path.resolve() for path in bl1_main_maps],
    )


def load_error_code_csv(csv_path: Path) -> dict[str, int]:
    codes = {}
    for line in csv_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        parts = [part.strip() for part in stripped.split(",")]
        if len(parts) < 2:
            raise ValueError(f"Malformed CSV line in {csv_path}: {line}")

        name = parts[0]
        value = int(parts[1], 16)
        codes[name] = value

    return codes


def load_valid_error_code_types(json_path: Path) -> tuple[str, ...]:
    """Load the build-generated allow-list for ROM-facing variable types."""
    data = json.loads(json_path.read_text(encoding="utf-8"))
    type_names = data.get("valid_error_code_types")
    if not isinstance(
        type_names, list
    ) or not all(isinstance(name, str) for name in type_names):
        raise ValueError(
            f"Malformed valid_error_code_types payload in {json_path}"
        )
    return tuple(type_names)


def resolve_source_path(
    source_path: Path,
    build_dir: Path,
    repo_root: Path,
) -> Path:
    if source_path.exists():
        return source_path.resolve()

    if source_path.is_absolute():
        parts = list(source_path.parts)
        if "workspace" in parts:
            suffix = parts[parts.index("workspace") + 1:]
            candidate = repo_root.joinpath(*suffix)
            if candidate.exists():
                return candidate.resolve()

        if "build-spe" in parts:
            suffix = parts[parts.index("build-spe") + 1:]
            candidate = build_dir.joinpath(*suffix)
            if candidate.exists():
                return candidate.resolve()

        if "api_ns" in parts:
            suffix = parts[parts.index("api_ns") + 1:]
            candidate = build_dir.parent / "api_ns"
            candidate = candidate.joinpath(*suffix)
            if candidate.exists():
                return candidate.resolve()

        return source_path

    candidate = (repo_root / source_path).resolve()
    if candidate.exists():
        return candidate

    return source_path


def load_compile_entries(
    compile_commands_path: Path,
    build_dir: Path,
    repo_root: Path,
) -> list[CompileEntry]:
    """Build tables that map linker objects back to original source files."""
    entries = []
    raw_entries = json.loads(
        compile_commands_path.read_text(encoding="utf-8")
    )
    for item in raw_entries:
        output = item.get("output")
        source_file = item.get("file")
        if not output or not source_file:
            continue

        source_path = resolve_source_path(
            Path(source_file), build_dir, repo_root)
        output_rel = normalize_posix_path(output)
        entries.append(
            CompileEntry(
                output_rel=output_rel,
                output_name=Path(output_rel).name,
                source_path=source_path,
            )
        )

    return entries


def parse_map_object_refs(map_path: Path) -> set[str]:
    refs = set()
    for line in map_path.read_text(
        encoding="utf-8",
        errors="replace",
    ).splitlines():
        archive_matches = MAP_ARCHIVE_RE.findall(line)
        refs.update(normalize_posix_path(match) for match in archive_matches)

        line_without_archives = MAP_ARCHIVE_RE.sub(" ", line)
        for match in MAP_OBJECT_RE.findall(line_without_archives):
            refs.add(normalize_posix_path(match))

    return refs


def choose_unique_source(
    candidates: list[CompileEntry],
    map_path: Path,
    object_ref: str,
    failures: list[ResolutionFailure],
) -> Path | None:
    unique_sources = sorted({entry.source_path for entry in candidates})
    if len(unique_sources) == 1:
        return unique_sources[0]

    failures.append(
        ResolutionFailure(
            map_path=map_path,
            object_ref=object_ref,
            reason="ambiguous compile_commands match",
        )
    )
    return None


def resolve_map_ref_to_source(
    object_ref: str,
    map_path: Path,
    by_output: dict[str, list[CompileEntry]],
    by_name: dict[str, list[CompileEntry]],
    failures: list[ResolutionFailure],
) -> tuple[Path | None, bool]:
    """Resolve one linker-map object reference to the source file."""
    direct_matches = by_output.get(object_ref, [])
    if direct_matches:
        source_path = choose_unique_source(
            direct_matches, map_path, object_ref, failures)
        return source_path, source_path is None

    archive_match = ARCHIVE_OBJECT_RE.match(object_ref)
    if not archive_match:
        suffix_matches = [
            entry
            for output_rel, candidates in by_output.items()
            if output_rel.endswith(object_ref)
            for entry in candidates
        ]
        if suffix_matches:
            source_path = choose_unique_source(
                suffix_matches, map_path, object_ref, failures)
            return source_path, source_path is None
        basename_matches = by_name.get(Path(object_ref).name, [])
        if basename_matches:
            source_path = choose_unique_source(
                basename_matches, map_path, object_ref, failures)
            return source_path, source_path is None
        return None, False

    archive_path = Path(archive_match.group("archive"))
    member_name = archive_match.group("member")
    candidates = by_name.get(member_name, [])
    if not candidates:
        return None, False

    target_name = archive_path.name
    if target_name.startswith("lib") and target_name.endswith(".a"):
        target_name = target_name[3:-2]
    else:
        target_name = target_name.removesuffix(".a")

    archive_dir = normalize_posix_path(str(archive_path.parent))

    filtered = [
        entry
        for entry in candidates
        if target_name and target_name in entry.output_rel
    ]
    if not filtered and archive_dir not in ("", "."):
        filtered = [
            entry for entry in candidates if archive_dir in entry.output_rel
        ]
    if not filtered:
        filtered = candidates

    source_path = choose_unique_source(
        filtered, map_path, object_ref, failures)
    return source_path, source_path is None


def blank_macro_definitions(text: str) -> str:
    """
    Blank #define bodies while preserving offsets.

    This keeps helper macros such as enum-to-string tables out of the
    log/return parser entirely. They are outside the ROM error-code policy
    scope, and their internal statement style should not affect checker
    behavior.
    """
    result = list(text)
    offset = 0
    in_define = False

    for line in text.splitlines(keepends=True):
        stripped = line.lstrip()
        if not in_define and stripped.startswith("#define"):
            in_define = True

        if in_define:
            for index, char in enumerate(line):
                if char not in ("\n", "\r"):
                    result[offset + index] = " "

            in_define = line.rstrip("\r\n").endswith("\\")

        offset += len(line)

    return "".join(result)


def sanitize_source(text: str) -> str:
    """Blank comments and string literals while preserving offsets."""
    text = blank_macro_definitions(text)
    result = list(text)
    index = 0
    length = len(text)

    while index < length:
        char = text[index]
        nxt = text[index + 1] if index + 1 < length else ""

        if char == "/" and nxt == "/":
            result[index] = " "
            result[index + 1] = " "
            index += 2
            while index < length and text[index] != "\n":
                result[index] = " "
                index += 1
            continue

        if char == "/" and nxt == "*":
            result[index] = " "
            result[index + 1] = " "
            index += 2
            while index < length:
                if (
                    text[index] == "*"
                    and index + 1 < length
                    and text[index + 1] == "/"
                ):
                    result[index] = " "
                    result[index + 1] = " "
                    index += 2
                    break

                if text[index] != "\n":
                    result[index] = " "
                index += 1
            continue

        if char in ("'", '"'):
            quote = char
            result[index] = " "
            index += 1
            while index < length:
                current = text[index]
                if current == "\\" and index + 1 < length:
                    result[index] = " "
                    result[index + 1] = (
                        " " if text[index + 1] != "\n" else "\n"
                    )
                    index += 2
                    continue

                if current == quote:
                    result[index] = " "
                    index += 1
                    break

                if current != "\n":
                    result[index] = " "
                index += 1
            continue

        index += 1

    return "".join(result)


def find_matching_paren(text: str, open_index: int) -> int:
    depth = 1
    index = open_index + 1
    while index < len(text):
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index
        index += 1

    raise ValueError(f"Unmatched '(' at offset {open_index}")


def find_matching_brace(text: str, open_index: int) -> int:
    depth = 1
    index = open_index + 1
    while index < len(text):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
        index += 1

    raise ValueError(f"Unmatched '{{' at offset {open_index}")


def find_statement_end(text: str, start_index: int) -> int:
    depth = 0
    index = start_index
    while index < len(text):
        char = text[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth > 0:
                depth -= 1
        elif char == ";" and depth == 0:
            return index
        index += 1

    raise ValueError(f"Unmatched return statement at offset {start_index}")


def build_line_starts(text: str) -> list[int]:
    starts = [0]
    for index, char in enumerate(text):
        if char == "\n":
            starts.append(index + 1)
    return starts


def offset_to_line(line_starts: list[int], offset: int) -> int:
    return bisect.bisect_right(line_starts, offset)


def extract_offset(message: str, fallback: int) -> int:
    match = OFFSET_RE.search(message)
    if not match:
        return fallback
    return int(match.group("offset"))


def build_source_parse_error(
    source_path: Path,
    original: str,
    line_starts: list[int],
    offset: int,
    reason: str,
) -> SourceParseError:
    bounded_offset = min(max(offset, 0), max(len(original) - 1, 0))
    line = offset_to_line(line_starts or [0], bounded_offset)
    line_start = (line_starts or [0])[line - 1]
    column = bounded_offset - line_start + 1
    line_end = original.find("\n", line_start)
    if line_end == -1:
        line_end = len(original)

    snippet = " ".join(original[line_start:line_end].strip().split())
    if not snippet:
        snippet = "<blank line>"
    if len(snippet) > 160:
        snippet = f"{snippet[:157]}..."

    return SourceParseError(
        f"{source_path}:{line}:{column}: {reason}. Source: {snippet}"
    )


def normalize_type_text(type_text: str) -> str:
    normalized = " ".join(type_text.replace("*", " ").split())
    tokens = [
        token
        for token in normalized.split()
        if token not in {
            "const",
            "volatile",
            "static",
            "inline",
            "register",
            "extern",
        }
    ]
    if tokens[:1] == ["enum"] and len(tokens) >= 2:
        return tokens[1]
    if not tokens:
        return ""
    return tokens[-1]


def is_tracked_type_text(
    type_text: str,
    tracked_type_names: tuple[str, ...],
) -> bool:
    return normalize_type_text(type_text) in tracked_type_names


def extract_declared_names(declarations: str) -> set[str]:
    names = set()
    for part in declarations.split(","):
        candidate = part.strip()
        if not candidate:
            continue
        match = re.search(
            r"(?:\*+\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[|=|$)",
            candidate)
        if match:
            names.add(match.group(1))
    return names


def extract_tracked_names_for_types(
    text: str,
    type_names: tuple[str, ...],
) -> set[str]:
    names = set()
    for type_name in type_names:
        pattern = re.compile(
            (
                rf"\b(?:enum\s+)?{re.escape(type_name)}\b\s+"
                rf"(?P<decls>[^;(){{}}]+?)(?=[;,)])"
            )
        )
        for match in pattern.finditer(text):
            names.update(extract_declared_names(match.group("decls")))
    return names


def parse_function_contexts(
    sanitized: str,
    tracked_type_names: tuple[str, ...],
) -> list[FunctionContext]:
    """Find function bodies and ROM-facing typed variables declared in each."""
    contexts = []
    for match in FUNCTION_DEF_RE.finditer(sanitized):
        open_brace = match.end() - 1
        try:
            close_brace = find_matching_brace(sanitized, open_brace)
        except ValueError:
            continue
        return_type = match.group("return_type").strip()
        params = match.group("params")
        body = sanitized[open_brace + 1: close_brace]
        tracked_names = extract_tracked_names_for_types(
            params, tracked_type_names)
        tracked_names.update(
            extract_tracked_names_for_types(
                body, tracked_type_names))
        contexts.append(
            FunctionContext(
                name=match.group("name"),
                return_type=return_type,
                start=match.start(),
                end=close_brace + 1,
                open_brace=open_brace,
                tracked_function=is_tracked_type_text(
                    return_type,
                    tracked_type_names),
                tracked_names=frozenset(tracked_names),
                tracked_log_names=frozenset(tracked_names),
            ))
    return contexts


def find_function_context(
    contexts: list[FunctionContext],
    offset: int,
) -> FunctionContext | None:
    for context in contexts:
        if context.start <= offset < context.end:
            return context
    return None


def get_block_path(
    text: str,
    context: FunctionContext | None,
    offset: int,
) -> tuple[int, ...]:
    """Return the lexical brace stack at an offset within the function."""
    if context is None:
        return ()

    stack = [context.open_brace]
    for index in range(context.open_brace + 1, offset):
        char = text[index]
        if char == "{":
            stack.append(index)
        elif char == "}":
            if len(stack) > 1:
                stack.pop()
    return tuple(stack)


def extract_occurrences(
    source_path: Path,
    tracked_type_names: tuple[str, ...],
) -> list[Occurrence]:
    """Extract macro calls and returns with function and block metadata."""
    original = source_path.read_text(encoding="utf-8", errors="replace")
    sanitized = sanitize_source(original)
    line_starts = build_line_starts(original)
    try:
        contexts = parse_function_contexts(sanitized, tracked_type_names)
    except ValueError as err:
        raise build_source_parse_error(
            source_path,
            original,
            line_starts,
            extract_offset(str(err), 0),
            f"Could not parse function structure ({err})",
        ) from err

    tracked_names = frozenset(
        extract_tracked_names_for_types(
            sanitized, tracked_type_names))

    occurrences = []

    for match in MACRO_RE.finditer(sanitized):
        context = find_function_context(contexts, match.start())
        macro = match.group(1)
        open_index = match.end() - 1
        try:
            close_index = find_matching_paren(sanitized, open_index)
            block_path = get_block_path(sanitized, context, match.start())
        except ValueError as err:
            raise build_source_parse_error(
                source_path,
                original,
                line_starts,
                match.start(),
                f"Could not parse {macro}() invocation ({err})",
            ) from err

        expression = original[open_index + 1: close_index].strip()
        occurrences.append(
            Occurrence(
                kind="log",
                macro=macro,
                source_path=source_path,
                line=offset_to_line(
                    line_starts,
                    match.start()),
                offset=match.start(),
                expression=expression,
                function_name=context.name if context else None,
                function_return_type=(
                    context.return_type if context else None
                ),
                tracked_function=(
                    context.tracked_function if context else False
                ),
                tracked_names=(
                    context.tracked_names if context else tracked_names
                ),
                tracked_log_names=(
                    context.tracked_log_names if context else tracked_names
                ),
                block_path=block_path,
            ))

    for match in RETURN_RE.finditer(sanitized):
        context = find_function_context(contexts, match.start())
        index = match.end()
        while index < len(sanitized) and sanitized[index].isspace():
            index += 1

        if index < len(sanitized) and sanitized[index] == ";":
            continue

        try:
            end_index = find_statement_end(sanitized, index)
            block_path = get_block_path(sanitized, context, match.start())
        except ValueError as err:
            raise build_source_parse_error(
                source_path,
                original,
                line_starts,
                match.start(),
                f"Could not parse return statement ({err})",
            ) from err

        expression = original[index:end_index].strip()
        occurrences.append(
            Occurrence(
                kind="return",
                macro=None,
                source_path=source_path,
                line=offset_to_line(
                    line_starts,
                    match.start()),
                offset=match.start(),
                expression=expression,
                function_name=context.name if context else None,
                function_return_type=(
                    context.return_type if context else None
                ),
                tracked_function=(
                    context.tracked_function if context else False
                ),
                tracked_names=(
                    context.tracked_names if context else tracked_names
                ),
                tracked_log_names=(
                    context.tracked_log_names if context else tracked_names
                ),
                block_path=block_path,
            ))

    return occurrences


def condition_checks_psa_failure(
    condition: str,
    status_name: str,
) -> bool:
    escaped_name = re.escape(status_name)
    return bool(
        re.search(rf"\b{escaped_name}\b\s*!=\s*PSA_SUCCESS\b", condition)
        or re.search(rf"\bPSA_SUCCESS\b\s*!=\s*\b{escaped_name}\b", condition)
    )


def extract_psa_failure_checks(
    source_path: Path,
    tracked_type_names: tuple[str, ...],
) -> list[PsaFailureCheck]:
    """
    Find immediate checked PSA failure branches.

    The intent is conservative: only match the common caller pattern
    `status = psa_foo(...); if (status != PSA_SUCCESS) { ... }`
    (or the BL1 PSA wrapper equivalent) when the `if` immediately follows the
    call statement apart from whitespace/comments.
    """
    original = source_path.read_text(encoding="utf-8", errors="replace")
    sanitized = sanitize_source(original)
    line_starts = build_line_starts(original)
    try:
        contexts = parse_function_contexts(sanitized, tracked_type_names)
    except ValueError as err:
        raise build_source_parse_error(
            source_path,
            original,
            line_starts,
            extract_offset(str(err), 0),
            f"Could not parse function structure ({err})",
        ) from err

    checks = []
    for match in PSA_STATUS_ASSIGN_RE.finditer(sanitized):
        context = find_function_context(contexts, match.start())
        open_index = match.end() - 1
        try:
            close_index = find_matching_paren(sanitized, open_index)
            statement_end = find_statement_end(sanitized, close_index + 1)
        except ValueError as err:
            raise build_source_parse_error(
                source_path,
                original,
                line_starts,
                match.start(),
                f"Could not parse PSA call statement ({err})",
            ) from err

        index = statement_end + 1
        while index < len(sanitized) and sanitized[index].isspace():
            index += 1

        if_match = IF_RE.match(sanitized, index)
        if if_match is None:
            continue

        condition_open = if_match.end() - 1
        try:
            condition_close = find_matching_paren(sanitized, condition_open)
        except ValueError as err:
            raise build_source_parse_error(
                source_path,
                original,
                line_starts,
                if_match.start(),
                f"Could not parse PSA failure condition ({err})",
            ) from err

        condition = original[condition_open + 1:condition_close].strip()
        status_name = match.group("lhs")
        if not condition_checks_psa_failure(condition, status_name):
            continue

        body_start = condition_close + 1
        while body_start < len(sanitized) and sanitized[body_start].isspace():
            body_start += 1

        if body_start >= len(sanitized):
            continue

        try:
            if sanitized[body_start] == "{":
                body_end = find_matching_brace(sanitized, body_start) + 1
            else:
                body_end = find_statement_end(sanitized, body_start) + 1
        except ValueError as err:
            raise build_source_parse_error(
                source_path,
                original,
                line_starts,
                body_start,
                f"Could not parse PSA failure handler ({err})",
            ) from err

        checks.append(
            PsaFailureCheck(
                source_path=source_path,
                line=offset_to_line(line_starts, if_match.start()),
                offset=if_match.start(),
                api_name=match.group("api"),
                status_name=status_name,
                condition=condition,
                function_name=context.name if context else None,
                block_start=body_start,
                block_end=body_end,
            )
        )

    return checks


def strip_outer_parentheses(expression: str) -> str:
    expr = expression.strip()
    while expr.startswith("(") and expr.endswith(")"):
        depth = 0
        balanced = True
        for index, char in enumerate(expr):
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0 and index != len(expr) - 1:
                    balanced = False
                    break
        if not balanced or depth != 0:
            break
        expr = expr[1:-1].strip()
    return expr


def strip_leading_casts(expression: str) -> str:
    expr = expression.strip()
    while True:
        match = CAST_PREFIX_RE.match(expr)
        if not match:
            return expr
        expr = expr[match.end():].strip()


def looks_like_error_code(identifier: str) -> bool:
    return identifier.startswith(ERROR_CODE_PREFIXES)


def should_ignore_missing_identifier(identifier: str) -> bool:
    return identifier.endswith(IGNORED_MISSING_IDENTIFIER_SUFFIXES)


def should_ignore_macro_argument_expression(expression: str) -> bool:
    normalized = normalize_expression_for_grouping(
        strip_outer_parentheses(
            strip_leading_casts(
                strip_outer_parentheses(expression)
            )
        )
    )
    return normalized in IGNORED_MACRO_ARGUMENT_EXPRESSIONS


def looks_like_named_constant(identifier: str) -> bool:
    return bool(DIRECT_CONSTANT_RE.fullmatch(identifier))


def classify_expression(
    expression: str,
    known_codes: dict[str, int],
) -> tuple[list[str], list[str], str | None]:
    """
    Classify an expression into known codes, missing codes, or an identifier.
    """
    identifiers = IDENTIFIER_RE.findall(expression)
    referenced_codes = sorted(
        {
            identifier
            for identifier in identifiers
            if identifier in known_codes
        }
    )
    unknown_prefixed = sorted(
        {
            identifier
            for identifier in identifiers
            if (
                looks_like_error_code(identifier)
                and identifier not in known_codes
                and not should_ignore_missing_identifier(identifier)
            )
        }
    )

    normalized = strip_outer_parentheses(
        strip_leading_casts(
            strip_outer_parentheses(expression)
        )
    )
    direct_identifier = (
        normalized
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", normalized)
        else None
    )

    return referenced_codes, unknown_prefixed, direct_identifier


def should_ignore_ref(object_ref: str) -> bool:
    return (
        object_ref.startswith("*")
        or object_ref.startswith("(")
        or "EXCLUDE_FILE" in object_ref
        or object_ref.startswith("/home/")
        or object_ref.startswith("/usr/")
    )


def should_exclude_source_path(source_path: Path) -> bool:
    normalized = source_path.as_posix()
    return any(
        normalized.endswith(suffix)
        for suffix in EXCLUDED_SOURCE_SUFFIXES
    )


def should_exclude_psa_failure_check_path(
    source_path: Path,
    repo_root: Path,
) -> bool:
    try:
        relative_path = source_path.resolve().relative_to(repo_root)
    except ValueError:
        return False

    normalized = relative_path.as_posix()
    return any(
        normalized.startswith(prefix)
        for prefix in EXCLUDED_PSA_FAILURE_CHECK_PATH_PREFIXES
    )


def should_exclude_psa_error_occurrence(
    occurrence: Occurrence,
    expression: str,
    repo_root: Path,
) -> bool:
    if not should_exclude_psa_failure_check_path(
        occurrence.source_path,
        repo_root,
    ):
        return False

    return any(
        identifier.startswith("PSA_ERROR_")
        for identifier in IDENTIFIER_RE.findall(expression)
    )


def expression_mentions_error_type(
    expression: str,
    tracked_type_names: tuple[str, ...],
) -> bool:
    markers = set(tracked_type_names)
    markers.update(f"enum {type_name}" for type_name in tracked_type_names)
    return any(marker in expression for marker in markers)


def expression_uses_tracked_names(
    expression: str,
    tracked_names: frozenset[str],
) -> bool:
    return any(
        identifier in tracked_names
        for identifier in IDENTIFIER_RE.findall(expression)
    )


def is_invalid_macro_usage(
    occurrence: Occurrence,
    referenced_codes: list[str],
    unknown_prefixed: list[str],
    direct_identifier: str | None,
) -> bool:
    """
    Macro uses are strict by design.

    A FATAL_ERR()/NONFATAL_ERR() call is only accepted when it contains a
    direct CSV-backed code or a plain variable whose type is in the
    generated allow-list.
    Anything else is deterministic misuse, not merely unresolved.
    """
    if occurrence.kind != "log":
        return False

    if should_ignore_macro_argument_expression(occurrence.expression):
        return False

    if referenced_codes or unknown_prefixed:
        return False

    if direct_identifier and direct_identifier in occurrence.tracked_log_names:
        return False

    return True


def has_matching_log_before_return(
    return_occurrence: Occurrence,
    code_name: str,
    logged_code_occurrences: dict[
        tuple[Path, str], dict[str, list[Occurrence]]
    ],
) -> bool:
    """
    Enforce the strict direct-return policy conservatively.

    "Same branch" is approximated as "same lexical brace stack, earlier in the
    same function". This deliberately avoids full control-flow reconstruction.
    """
    if return_occurrence.function_name is None:
        return False

    key = (return_occurrence.source_path, return_occurrence.function_name)
    matching_logs = logged_code_occurrences.get(key, {}).get(code_name, [])
    return any(
        log_occurrence.offset < return_occurrence.offset
        and log_occurrence.block_path == return_occurrence.block_path
        for log_occurrence in matching_logs
    )


def has_valid_log_in_psa_failure_block(
    check: PsaFailureCheck,
    acceptable_log_occurrences: dict[
        tuple[Path, str | None], list[Occurrence]
    ],
) -> bool:
    key = (check.source_path, check.function_name)
    return any(
        check.block_start <= occurrence.offset < check.block_end
        for occurrence in acceptable_log_occurrences.get(key, [])
    )


def is_relevant_occurrence(
    occurrence: Occurrence,
    expression: str,
    referenced_codes: list[str],
    unknown_prefixed: list[str],
    direct_identifier: str | None,
    tracked_type_names: tuple[str, ...],
    repo_root: Path,
) -> bool:
    """Filter out irrelevant returns while keeping macro uses in scope."""
    if should_exclude_psa_error_occurrence(
        occurrence,
        expression,
        repo_root,
    ):
        return False

    if (
        occurrence.kind == "log"
        and should_ignore_macro_argument_expression(expression)
    ):
        return False

    if referenced_codes or unknown_prefixed:
        return True

    if (
        direct_identifier
        and looks_like_error_code(direct_identifier)
        and not should_ignore_missing_identifier(direct_identifier)
    ):
        return True

    if occurrence.kind == "log":
        return True

    if expression_uses_tracked_names(expression, occurrence.tracked_names):
        return True

    if expression_mentions_error_type(expression, tracked_type_names):
        return True

    return bool(
        occurrence.tracked_function
        and direct_identifier
        and looks_like_named_constant(direct_identifier)
        and not should_ignore_missing_identifier(direct_identifier)
    )


def report_occurrence(prefix: str, occurrence: Occurrence) -> str:
    location = f"{occurrence.source_path}:{occurrence.line}"
    if occurrence.kind == "log":
        return (
            f"{prefix}{location}: "
            f"{occurrence.macro}({occurrence.expression})"
        )
    return f"{prefix}{location}: return {occurrence.expression};"


def report_psa_failure_check(
    prefix: str,
    check: PsaFailureCheck,
) -> str:
    location = f"{check.source_path}:{check.line}"
    return (
        f"{prefix}{location}: "
        f"{check.api_name}() failure branch `{check.condition}`"
    )


def main() -> int:
    args = parse_args()
    script_path = Path(__file__).resolve()
    repo_root = find_repo_root(script_path.parent)

    try:
        (
            compile_commands_path,
            csv_path,
            error_code_types_json,
            bl1_loader_maps,
            bl1_main_maps,
        ) = resolve_default_inputs(args)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    error_codes = load_error_code_csv(csv_path)
    tracked_type_names = load_valid_error_code_types(error_code_types_json)
    compile_entries = load_compile_entries(
        compile_commands_path, args.build_dir.resolve(), repo_root)

    by_output = defaultdict(list)
    by_name = defaultdict(list)
    for entry in compile_entries:
        by_output[entry.output_rel].append(entry)
        by_name[entry.output_name].append(entry)

    source_paths = set()
    resolution_failures: list[ResolutionFailure] = []

    for map_path in [*bl1_loader_maps, *bl1_main_maps]:
        for object_ref in sorted(parse_map_object_refs(map_path)):
            source_path, resolution_recorded = resolve_map_ref_to_source(
                object_ref=object_ref,
                map_path=map_path,
                by_output=by_output,
                by_name=by_name,
                failures=resolution_failures,
            )
            if source_path is None:
                if not resolution_recorded and not should_ignore_ref(
                        object_ref):
                    resolution_failures.append(
                        ResolutionFailure(
                            map_path=map_path,
                            object_ref=object_ref,
                            reason="no compile_commands match",
                        )
                    )
                continue

            if (
                source_path.suffix == ".c"
                and source_path.exists()
                and not should_exclude_source_path(source_path)
            ):
                source_paths.add(source_path)

    occurrences = []
    psa_failure_checks = []
    for source_path in sorted(source_paths):
        occurrences.extend(
            extract_occurrences(
                source_path,
                tracked_type_names))
        if not should_exclude_psa_failure_check_path(source_path, repo_root):
            psa_failure_checks.extend(
                extract_psa_failure_checks(
                    source_path,
                    tracked_type_names))

    # Deterministic failures are separated from unresolved results so the build
    # can fail only on violations we can justify confidently.
    missing_code_occurrences: list[tuple[Occurrence, str]] = []
    invalid_macro_occurrences: list[Occurrence] = []
    missing_log_for_return_occurrences: list[tuple[Occurrence, str]] = []
    missing_log_for_psa_failures: list[PsaFailureCheck] = []
    unresolved_occurrences: list[Occurrence] = []
    used_codes = defaultdict(list)
    logged_code_occurrences = defaultdict(lambda: defaultdict(list))
    acceptable_log_occurrences = defaultdict(list)

    classified_occurrences = []
    for occurrence in occurrences:
        (
            referenced_codes,
            unknown_prefixed,
            direct_identifier,
        ) = classify_expression(occurrence.expression, error_codes)
        classified_occurrences.append(
            (occurrence, referenced_codes, unknown_prefixed, direct_identifier)
        )

        if occurrence.kind != "log":
            continue

        if (
            not unknown_prefixed
            and not is_invalid_macro_usage(
                occurrence,
                referenced_codes,
                unknown_prefixed,
                direct_identifier,
            )
        ):
            acceptable_log_occurrences[
                (occurrence.source_path, occurrence.function_name)
            ].append(occurrence)

        if direct_identifier and direct_identifier in error_codes:
            logged_code_occurrences[
                (occurrence.source_path, occurrence.function_name)
            ][direct_identifier].append(occurrence)

    # Second pass applies the policy checks now that we know which direct codes
    # are logged where.
    for (
        occurrence,
        referenced_codes,
        unknown_prefixed,
        direct_identifier,
    ) in classified_occurrences:

        if not is_relevant_occurrence(
            occurrence,
            occurrence.expression,
            referenced_codes,
            unknown_prefixed,
            direct_identifier,
            tracked_type_names,
            repo_root,
        ):
            continue

        for code_name in referenced_codes:
            used_codes[code_name].append(occurrence)

        if unknown_prefixed:
            for code_name in unknown_prefixed:
                missing_code_occurrences.append((occurrence, code_name))
            continue

        if (
            occurrence.kind == "return"
            and direct_identifier
            and direct_identifier in error_codes
            and direct_identifier not in KNOWN_NON_ERROR_IDENTIFIERS
            and error_codes[direct_identifier] not in KNOWN_NON_ERROR_VALUES
            and not has_matching_log_before_return(
                occurrence,
                direct_identifier,
                logged_code_occurrences,
            )
        ):
            missing_log_for_return_occurrences.append(
                (occurrence, direct_identifier))
            continue

        if referenced_codes:
            continue

        if is_invalid_macro_usage(
            occurrence,
            referenced_codes,
            unknown_prefixed,
            direct_identifier,
        ):
            invalid_macro_occurrences.append(occurrence)
            continue

        if (
            direct_identifier
            and looks_like_error_code(direct_identifier)
            and not should_ignore_missing_identifier(direct_identifier)
        ):
            missing_code_occurrences.append((occurrence, direct_identifier))
            continue

        if (
            direct_identifier
            and looks_like_named_constant(direct_identifier)
            and not should_ignore_missing_identifier(direct_identifier)
            and occurrence.tracked_function
        ):
            missing_code_occurrences.append((occurrence, direct_identifier))
            continue

        unresolved_occurrences.append(occurrence)

    for check in psa_failure_checks:
        if not has_valid_log_in_psa_failure_block(
            check,
            acceptable_log_occurrences,
        ):
            missing_log_for_psa_failures.append(check)

    duplicate_value_groups = []
    codes_by_value = defaultdict(set)
    for code_name in used_codes:
        value = error_codes[code_name]
        if value in KNOWN_NON_ERROR_VALUES:
            continue
        codes_by_value[value].add(code_name)

    for value, names in sorted(codes_by_value.items()):
        if len(names) > 1:
            duplicate_value_groups.append((value, sorted(names)))

    has_deterministic_failures = bool(
        missing_code_occurrences
        or invalid_macro_occurrences
        or missing_log_for_return_occurrences
        or missing_log_for_psa_failures
        or duplicate_value_groups
    )
    has_unresolved_failures = args.fail_on_unresolved and bool(
        unresolved_occurrences or resolution_failures
    )

    print(
        (
            "Scanned {} source files from {} BL1 loader map(s) and "
            "{} BL1 main map(s)."
        ).format(
            len(source_paths),
            len(bl1_loader_maps),
            len(bl1_main_maps),
        )
    )
    print(f"Compile commands: {compile_commands_path}")
    print(f"Error code CSV:   {csv_path}")
    print(f"Error code types: {error_code_types_json}")

    if args.verbose:
        print("\nSource coverage:")
        for source_path in sorted(source_paths):
            print(f"  {source_path}")

    if duplicate_value_groups:
        print("\nDuplicate ROM-facing numeric values in used direct codes:")
        for value, names in duplicate_value_groups:
            joined = ", ".join(names)
            print(f"  0x{value:08x}: {joined}")

    if missing_code_occurrences:
        print(
            "\nDirect ROM-facing identifiers not present in "
            "error_codes_mapping.csv:"
        )
        missing_by_code = defaultdict(list)
        for occurrence, code_name in missing_code_occurrences:
            missing_by_code[code_name].append(occurrence)

        for code_name in sorted(missing_by_code):
            print(f"  {code_name}: {len(missing_by_code[code_name])} use(s)")
            for occurrence in missing_by_code[code_name]:
                print(report_occurrence("    ", occurrence))

    if invalid_macro_occurrences:
        print(
            "\nFATAL_ERR()/NONFATAL_ERR() arguments that are not direct "
            "CSV codes and not tracked unique-code types:"
        )
        print_grouped_occurrences(
            "Invalid macro argument uses",
            invalid_macro_occurrences,
        )

    if missing_log_for_return_occurrences:
        print(
            "\nDirect ROM-facing returns without a matching "
            "FATAL_ERR()/NONFATAL_ERR() earlier in the same function block:"
        )
        missing_log_by_code = defaultdict(list)
        for occurrence, code_name in missing_log_for_return_occurrences:
            missing_log_by_code[code_name].append(occurrence)

        for code_name in sorted(missing_log_by_code):
            print(
                f"  {code_name}: {len(missing_log_by_code[code_name])} "
                "use(s)"
            )
            for occurrence in missing_log_by_code[code_name]:
                print(report_occurrence("    ", occurrence))

    if missing_log_for_psa_failures:
        print(
            "\nPSA Crypto failure branches without a matching "
            "FATAL_ERR()/NONFATAL_ERR() in the same failure block:"
        )
        missing_psa_by_api = defaultdict(list)
        for check in missing_log_for_psa_failures:
            missing_psa_by_api[check.api_name].append(check)

        for api_name in sorted(missing_psa_by_api):
            print(
                f"  {api_name}: {len(missing_psa_by_api[api_name])} "
                "use(s)"
            )
            for check in missing_psa_by_api[api_name]:
                print(report_psa_failure_check("    ", check))

    if unresolved_occurrences and args.verbose:
        label = "Unresolved log/return expressions"
        if args.fail_on_unresolved:
            label += " (treated as failures)"
        print(f"\n{label}: {len(unresolved_occurrences)}")
        for occurrence in unresolved_occurrences:
            print(report_occurrence("  ", occurrence))
    elif unresolved_occurrences and args.fail_on_unresolved:
        print_grouped_occurrences(
            "Unresolved log/return expressions (treated as failures)",
            unresolved_occurrences,
        )
    elif unresolved_occurrences:
        print(
            "\n{} unresolved log/return expressions omitted. "
            "Re-run with --verbose to inspect them.".format(
                len(unresolved_occurrences)
            )
        )

    if resolution_failures and args.verbose:
        label = "Map references that could not be resolved to a source file"
        if args.fail_on_unresolved:
            label += " (treated as failures)"
        print(f"\n{label}: {len(resolution_failures)}")
        for failure in resolution_failures:
            print(
                f"  {failure.map_path}: "
                f"{failure.object_ref} ({failure.reason})"
            )
    elif resolution_failures and args.fail_on_unresolved:
        print_grouped_resolution_failures(
            (
                "Map references that could not be resolved to a source file "
                "(treated as failures)"
            ),
            resolution_failures,
        )
    elif resolution_failures:
        print(
            "\n{} map references could not be resolved to a source file. "
            "Re-run with --verbose to inspect them.".format(
                len(resolution_failures)
            )
        )

    deterministic_finding_count = (
        len(duplicate_value_groups)
        + len(missing_code_occurrences)
        + len(invalid_macro_occurrences)
        + len(missing_log_for_return_occurrences)
        + len(missing_log_for_psa_failures)
    )
    unresolved_finding_count = (
        len(unresolved_occurrences) + len(resolution_failures)
    )
    build_failing_finding_count = deterministic_finding_count
    if args.fail_on_unresolved:
        build_failing_finding_count += unresolved_finding_count

    print("\nSummary:")
    print(
        "  Duplicate direct-code value groups: "
        f"{len(duplicate_value_groups)}"
    )
    print(f"  Missing CSV identifier uses: {len(missing_code_occurrences)}")
    print(f"  Invalid macro argument uses: {len(invalid_macro_occurrences)}")
    print(
        "  Direct returns missing FATAL_ERR()/NONFATAL_ERR(): "
        f"{len(missing_log_for_return_occurrences)}"
    )
    print(
        "  PSA failure branches missing FATAL_ERR()/NONFATAL_ERR(): "
        f"{len(missing_log_for_psa_failures)}"
    )
    print(f"  Total findings: {deterministic_finding_count}")
    if args.verbose:
        print(f"  Unresolved expressions: {len(unresolved_occurrences)}")
        print(f"  Unresolved map references: {len(resolution_failures)}")
        print(f"  Build-failing findings: {build_failing_finding_count}")

    if not has_deterministic_failures and not has_unresolved_failures:
        print(
            "\nNo deterministic ROM-facing error code violations found "
            "in the BL1 loader/main source set."
        )
        return 0

    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (FileNotFoundError, RuntimeError, ValueError) as err:
        print(f"ERROR: {err}", file=sys.stderr)
        sys.exit(2)
