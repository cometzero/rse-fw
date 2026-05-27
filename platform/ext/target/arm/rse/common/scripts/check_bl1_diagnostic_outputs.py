#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#

"""
Check that BL1 failure diagnostics are statically distinguishable.

The DCSU-visible failure output is the combination of BOOT_INFO and
SW_DEFINED1. A reused error code is acceptable when the active postcode is
different, and a reused postcode is acceptable when the error code is different.
This checker reports sites where the static tuple:

    (major postcode, minor postcode, error)

is identical for more than one DCSU-reporting failure site.
"""

import argparse
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, replace
from pathlib import Path

try:
    from . import check_bl1_rom_error_codes as rom
except ImportError:
    import check_bl1_rom_error_codes as rom


POSTCODE_RE = re.compile(r"\brse_set_(?P<kind>major|minor)_postcode\s*\(")
CALL_RE = re.compile(r"\b(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(")
FIH_CALL_RE = re.compile(r"\bFIH_CALL\s*\(")
DIRECT_REPORT_RE = re.compile(
    r"\b(?P<name>"
    r"rse_report_error_code"
    r"|rse_bl1_main_error_state"
    r"|boot_platform_error_state"
    r")\s*\("
)

WRAPPER_ERROR_STATE_FUNCTIONS = {
    "boot_platform_error_state",
    "rse_bl1_main_error_state",
}
UNKNOWN_MAJOR_POSTCODE = "UNKNOWN_MAJOR_POSTCODE"
UNKNOWN_MINOR_POSTCODE = "UNKNOWN_MINOR_POSTCODE"

NON_FUNCTION_CALL_NAMES = {
    "ARRAY_SIZE",
    "FIH_CALL",
    "FIH_NOT_EQ",
    "FIH_PANIC",
    "FATAL_ERR",
    "NONFATAL_ERR",
    "assert",
    "case",
    "do",
    "for",
    "if",
    "return",
    "sizeof",
    "switch",
    "while",
}


@dataclass(frozen=True)
class FunctionDefinition:
    name: str
    source_path: Path
    is_static: bool


FunctionKey = tuple[str, Path | None]


@dataclass(frozen=True)
class PostcodeSet:
    kind: str
    source_path: Path
    line: int
    offset: int
    function_name: str | None
    expression: str


@dataclass(frozen=True)
class DiagnosticSite:
    kind: str
    source_path: Path
    line: int
    offset: int
    function_name: str | None
    expression: str
    major: str
    minor: str
    error_key: str
    error_label: str
    call_path: tuple[str, ...] = ()


@dataclass(frozen=True)
class CallSite:
    callee_name: str
    callee_key: FunctionKey
    caller_key: FunctionKey
    source_path: Path
    line: int
    offset: int
    function_name: str | None
    major: str
    minor: str


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        description=(
            "Check that BL1 DCSU failure diagnostics have a unique static "
            "error/postcode output."
        ),
    )
    parser.add_argument(
        "--build-dir",
        required=True,
        type=Path,
        help="Path to the SPE build directory, for example build_tc4/build-spe",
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
        "--stage",
        action="append",
        choices=("bl1_loader", "bl1_main"),
        help="Restrict the check to one or more BL1 stages. Defaults to both.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print source coverage and all diagnostic sites",
    )
    parser.add_argument(
        "--fail-on-unknown-postcode",
        action="store_true",
        help=(
            "Treat duplicate error reports with no statically known minor "
            "postcode as failures"
        ),
    )
    parser.add_argument(
        "--fail-on-unknown-error",
        action="store_true",
        help=(
            "Treat duplicate postcode reports with no statically known error "
            "value as failures"
        ),
    )
    parser.add_argument(
        "--duplicate-group-limit",
        type=int,
        default=20,
        help="Maximum number of duplicate groups to print per category",
    )
    return parser.parse_args()


def resolve_source_paths(
    args: argparse.Namespace,
) -> tuple[set[Path], list[rom.ResolutionFailure], Path, Path]:
    repo_root = rom.find_repo_root(Path(__file__).resolve().parent)
    build_dir = args.build_dir.resolve()
    (
        compile_commands_path,
        csv_path,
        error_code_types_json,
        bl1_loader_maps,
        bl1_main_maps,
    ) = rom.resolve_default_inputs(args)

    compile_entries = rom.load_compile_entries(
        compile_commands_path,
        build_dir,
        repo_root,
    )
    by_output = defaultdict(list)
    by_name = defaultdict(list)
    for entry in compile_entries:
        by_output[entry.output_rel].append(entry)
        by_name[entry.output_name].append(entry)

    resolution_failures = []
    source_paths = set()
    for map_path in [*bl1_loader_maps, *bl1_main_maps]:
        for object_ref in sorted(rom.parse_map_object_refs(map_path)):
            source_path, had_failure = rom.resolve_map_ref_to_source(
                object_ref,
                map_path,
                by_output,
                by_name,
                resolution_failures,
            )
            if source_path is None:
                if had_failure:
                    continue
                resolution_failures.append(
                    rom.ResolutionFailure(
                        map_path=map_path,
                        object_ref=object_ref,
                        reason="no compile_commands match",
                    )
                )
                continue
            if (
                source_path.suffix == ".c"
                and source_path.exists()
                and not rom.should_exclude_source_path(source_path)
            ):
                source_paths.add(source_path)

    return source_paths, resolution_failures, csv_path, error_code_types_json


def extract_postcode_sets(
    source_path: Path,
    tracked_type_names: tuple[str, ...],
) -> list[PostcodeSet]:
    original = source_path.read_text(encoding="utf-8", errors="replace")
    sanitized = rom.sanitize_source(original)
    line_starts = rom.build_line_starts(original)
    contexts = rom.parse_function_contexts(sanitized, tracked_type_names)

    events = []
    for match in POSTCODE_RE.finditer(sanitized):
        open_index = match.end() - 1
        close_index = rom.find_matching_paren(sanitized, open_index)
        context = rom.find_function_context(contexts, match.start())
        events.append(
            PostcodeSet(
                kind=match.group("kind"),
                source_path=source_path,
                line=rom.offset_to_line(line_starts, match.start()),
                offset=match.start(),
                function_name=context.name if context else None,
                expression=original[open_index + 1: close_index].strip(),
            )
        )

    return events


def function_is_static(return_type: str) -> bool:
    return "static" in return_type.split()


def get_function_definitions(
    source_path: Path,
    tracked_type_names: tuple[str, ...],
) -> list[FunctionDefinition]:
    sanitized = rom.sanitize_source(
        source_path.read_text(encoding="utf-8", errors="replace")
    )
    return [
        FunctionDefinition(
            name=context.name,
            source_path=source_path,
            is_static=function_is_static(context.return_type),
        )
        for context in rom.parse_function_contexts(sanitized, tracked_type_names)
    ]


def function_key_for_name(
    source_path: Path,
    function_name: str | None,
    static_function_sources_by_name: dict[str, set[Path]],
) -> FunctionKey | None:
    if function_name is None:
        return None

    if source_path in static_function_sources_by_name.get(function_name, set()):
        return (function_name, source_path)

    return (function_name, None)


def resolve_callee_key(
    source_path: Path,
    callee_name: str,
    global_function_names: set[str],
    static_function_sources_by_name: dict[str, set[Path]],
) -> FunctionKey | None:
    if source_path in static_function_sources_by_name.get(callee_name, set()):
        return (callee_name, source_path)

    if callee_name in global_function_names:
        return (callee_name, None)

    return None


def get_active_postcodes_at(
    postcode_sets: list[PostcodeSet],
    function_name: str | None,
    offset: int,
) -> tuple[str, str]:
    major = UNKNOWN_MAJOR_POSTCODE
    minor = UNKNOWN_MINOR_POSTCODE

    for event in sorted(postcode_sets, key=lambda item: item.offset):
        if event.offset >= offset:
            break
        if event.function_name != function_name:
            continue
        if event.kind == "major":
            major = event.expression
        else:
            minor = event.expression

    return major, minor


def get_first_macro_arg(text: str) -> str | None:
    first_arg = text.split(",", maxsplit=1)[0].strip()
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", first_arg):
        return first_arg
    return None


def extract_call_sites(
    source_path: Path,
    tracked_type_names: tuple[str, ...],
    global_function_names: set[str],
    static_function_sources_by_name: dict[str, set[Path]],
) -> list[CallSite]:
    original = source_path.read_text(encoding="utf-8", errors="replace")
    sanitized = rom.sanitize_source(original)
    line_starts = rom.build_line_starts(original)
    contexts = rom.parse_function_contexts(sanitized, tracked_type_names)
    postcode_sets = extract_postcode_sets(source_path, tracked_type_names)

    call_sites = []
    for context in contexts:
        caller_key = function_key_for_name(
            source_path,
            context.name,
            static_function_sources_by_name,
        )
        for match in CALL_RE.finditer(
            sanitized,
            context.open_brace + 1,
            context.end,
        ):
            callee_name = match.group("name")
            if callee_name in NON_FUNCTION_CALL_NAMES:
                continue

            callee_key = resolve_callee_key(
                source_path,
                callee_name,
                global_function_names,
                static_function_sources_by_name,
            )
            if callee_key is None or caller_key is None:
                continue

            major, minor = get_active_postcodes_at(
                postcode_sets,
                context.name,
                match.start(),
            )
            call_sites.append(
                CallSite(
                    callee_name=callee_name,
                    callee_key=callee_key,
                    caller_key=caller_key,
                    source_path=source_path,
                    line=rom.offset_to_line(line_starts, match.start()),
                    offset=match.start(),
                    function_name=context.name,
                    major=major,
                    minor=minor,
                )
            )

        for match in FIH_CALL_RE.finditer(
            sanitized,
            context.open_brace + 1,
            context.end,
        ):
            open_index = match.end() - 1
            close_index = rom.find_matching_paren(sanitized, open_index)
            callee_name = get_first_macro_arg(
                original[open_index + 1: close_index]
            )
            if callee_name is None:
                continue

            callee_key = resolve_callee_key(
                source_path,
                callee_name,
                global_function_names,
                static_function_sources_by_name,
            )
            if callee_key is None or caller_key is None:
                continue

            major, minor = get_active_postcodes_at(
                postcode_sets,
                context.name,
                match.start(),
            )
            call_sites.append(
                CallSite(
                    callee_name=callee_name,
                    callee_key=callee_key,
                    caller_key=caller_key,
                    source_path=source_path,
                    line=rom.offset_to_line(line_starts, match.start()),
                    offset=match.start(),
                    function_name=context.name,
                    major=major,
                    minor=minor,
                )
            )

    return call_sites


def extract_direct_reports(
    source_path: Path,
    tracked_type_names: tuple[str, ...],
) -> list[rom.Occurrence]:
    original = source_path.read_text(encoding="utf-8", errors="replace")
    sanitized = rom.sanitize_source(original)
    line_starts = rom.build_line_starts(original)
    contexts = rom.parse_function_contexts(sanitized, tracked_type_names)

    reports = []
    for match in DIRECT_REPORT_RE.finditer(sanitized):
        open_index = match.end() - 1
        close_index = rom.find_matching_paren(sanitized, open_index)
        context = rom.find_function_context(contexts, match.start())
        expression = original[open_index + 1: close_index].strip()

        if (
            context is not None
            and context.name == match.group("name")
            and match.group("name") in WRAPPER_ERROR_STATE_FUNCTIONS
        ):
            continue

        if context is not None and context.name in WRAPPER_ERROR_STATE_FUNCTIONS:
            continue

        if match.group("name") == "rse_report_error_code" and expression == "0":
            continue

        reports.append(
            rom.Occurrence(
                kind=match.group("name"),
                macro=None,
                source_path=source_path,
                line=rom.offset_to_line(line_starts, match.start()),
                offset=match.start(),
                expression=expression,
                function_name=context.name if context else None,
                function_return_type=context.return_type if context else None,
                tracked_function=context.tracked_function if context else False,
                tracked_names=context.tracked_names if context else frozenset(),
                tracked_log_names=(
                    context.tracked_log_names if context else frozenset()
                ),
                block_path=(
                    rom.get_block_path(sanitized, context, match.start())
                    if context
                    else ()
                ),
            )
        )

    return reports


def get_active_postcodes(
    postcode_sets: list[PostcodeSet],
    occurrence: rom.Occurrence,
) -> tuple[str, str]:
    return get_active_postcodes_at(
        postcode_sets,
        occurrence.function_name,
        occurrence.offset,
    )


def error_key_for_expression(
    expression: str,
    error_codes: dict[str, int],
) -> tuple[str, str]:
    referenced_codes, _unknown_prefixed, direct_identifier = rom.classify_expression(
        expression,
        error_codes,
    )

    if direct_identifier in error_codes:
        return (
            f"value:0x{error_codes[direct_identifier]:08x}",
            direct_identifier,
        )

    if len(referenced_codes) == 1:
        code_name = next(iter(referenced_codes))
        return (f"value:0x{error_codes[code_name]:08x}", code_name)

    expression = rom.normalize_expression_for_grouping(expression)
    return (f"expr:{expression}", expression)


def diagnostic_sites_for_source(
    source_path: Path,
    tracked_type_names: tuple[str, ...],
    error_codes: dict[str, int],
) -> list[DiagnosticSite]:
    postcode_sets = extract_postcode_sets(source_path, tracked_type_names)
    log_occurrences = [
        occurrence
        for occurrence in rom.extract_occurrences(source_path, tracked_type_names)
        if occurrence.kind == "log"
    ]
    report_occurrences = extract_direct_reports(
        source_path, tracked_type_names)

    sites = []
    for occurrence in [*log_occurrences, *report_occurrences]:
        major, minor = get_active_postcodes(postcode_sets, occurrence)
        error_key, error_label = error_key_for_expression(
            occurrence.expression,
            error_codes,
        )
        sites.append(
            DiagnosticSite(
                kind=occurrence.macro or occurrence.kind,
                source_path=occurrence.source_path,
                line=occurrence.line,
                offset=occurrence.offset,
                function_name=occurrence.function_name,
                expression=occurrence.expression,
                major=major,
                minor=minor,
                error_key=error_key,
                error_label=error_label,
            )
        )

    return sites


def report_site(prefix: str, site: DiagnosticSite) -> str:
    function = site.function_name or "<unknown>"
    text = (
        f"{prefix}{site.source_path.name}:{
            site.line}: {site.kind}({site.expression}) "
        f"in {function}; major={site.major}, minor={site.minor}, "
        f"error={site.error_label}"
    )
    if site.call_path:
        text += "; called from " + " <- ".join(site.call_path)
    return text


def has_known_postcode(site: DiagnosticSite) -> bool:
    return site.minor != UNKNOWN_MINOR_POSTCODE


def has_known_error(site: DiagnosticSite) -> bool:
    return site.error_key.startswith("value:")


def print_duplicate_groups(
    title: str,
    groups: list[list[DiagnosticSite]],
    sample_limit: int = 5,
    group_limit: int | None = None,
) -> None:
    print(f"\n{title}:")
    sorted_groups = sorted(
        groups,
        key=lambda entries: (
            entries[0].major,
            entries[0].minor,
            entries[0].error_key,
        ),
    )
    printed_groups = sorted_groups
    if group_limit is not None and group_limit >= 0:
        printed_groups = sorted_groups[:group_limit]

    for group in printed_groups:
        first = group[0]
        print(
            f"  major={first.major}, minor={first.minor}, "
            f"error={first.error_label}: {len(group)} site(s)"
        )
        for site in group[:sample_limit]:
            print(report_site("    ", site))
        remaining = len(group) - sample_limit
        if remaining > 0:
            print(f"    ... {remaining} more site(s)")

    remaining_groups = len(sorted_groups) - len(printed_groups)
    if remaining_groups > 0:
        print(f"  ... {remaining_groups} more duplicate group(s)")


def call_path_entry(call_site: CallSite) -> str:
    function = call_site.function_name or "<unknown>"
    return f"{call_site.source_path.name}:{call_site.line}:{function}()"


def expand_site_through_callers(
    site: DiagnosticSite,
    callers_by_callee: dict[FunctionKey, list[CallSite]],
    current_function_key: FunctionKey | None,
    stack: tuple[FunctionKey, ...] = (),
) -> list[DiagnosticSite]:
    if has_known_postcode(site):
        return [site]

    if current_function_key is None or current_function_key in stack:
        return [site]

    callers = callers_by_callee.get(current_function_key, [])
    if not callers:
        return [site]

    expanded_sites = []
    for call_site in callers:
        major = site.major
        if major == UNKNOWN_MAJOR_POSTCODE:
            major = call_site.major

        minor = site.minor
        if minor == UNKNOWN_MINOR_POSTCODE:
            minor = call_site.minor

        expanded_site = replace(
            site,
            major=major,
            minor=minor,
            call_path=(*site.call_path, call_path_entry(call_site)),
        )
        expanded_sites.extend(
            expand_site_through_callers(
                expanded_site,
                callers_by_callee,
                call_site.caller_key,
                (*stack, current_function_key),
            )
        )

    return expanded_sites


def expand_sites_through_callers(
    sites: list[DiagnosticSite],
    callers_by_callee: dict[FunctionKey, list[CallSite]],
    static_function_sources_by_name: dict[str, set[Path]],
) -> list[DiagnosticSite]:
    expanded_sites = []
    for site in sites:
        expanded_sites.extend(
            expand_site_through_callers(
                site,
                callers_by_callee,
                function_key_for_name(
                    site.source_path,
                    site.function_name,
                    static_function_sources_by_name,
                ),
            )
        )

    return expanded_sites


def main() -> int:
    args = parse_args()
    source_paths, resolution_failures, csv_path, error_code_types_json = (
        resolve_source_paths(args)
    )
    error_codes = rom.load_error_code_csv(csv_path)
    tracked_type_names = rom.load_valid_error_code_types(error_code_types_json)

    function_definitions = []
    for source_path in sorted(source_paths):
        function_definitions.extend(
            get_function_definitions(source_path, tracked_type_names)
        )

    global_function_names = {
        definition.name
        for definition in function_definitions
        if not definition.is_static
    }
    static_function_sources_by_name = defaultdict(set)
    for definition in function_definitions:
        if definition.is_static:
            static_function_sources_by_name[definition.name].add(
                definition.source_path
            )

    callers_by_callee = defaultdict(list)
    for source_path in sorted(source_paths):
        for call_site in extract_call_sites(
            source_path,
            tracked_type_names,
            global_function_names,
            static_function_sources_by_name,
        ):
            callers_by_callee[call_site.callee_key].append(call_site)

    raw_sites = []
    for source_path in sorted(source_paths):
        raw_sites.extend(
            diagnostic_sites_for_source(
                source_path,
                tracked_type_names,
                error_codes,
            )
        )
    sites = expand_sites_through_callers(
        raw_sites,
        callers_by_callee,
        static_function_sources_by_name,
    )

    grouped_sites = defaultdict(list)
    for site in sites:
        grouped_sites[(site.major, site.minor, site.error_key)].append(site)

    duplicate_groups = [
        group for group in grouped_sites.values() if len(group) > 1
    ]
    deterministic_duplicate_groups = [
        group
        for group in duplicate_groups
        if has_known_postcode(group[0]) and has_known_error(group[0])
    ]
    unknown_postcode_duplicate_groups = [
        group for group in duplicate_groups if not has_known_postcode(group[0])
    ]
    unknown_error_duplicate_groups = [
        group
        for group in duplicate_groups
        if has_known_postcode(group[0]) and not has_known_error(group[0])
    ]

    print(f"Scanned {len(source_paths)} source files.")
    print(f"Error code CSV:   {csv_path}")
    print(f"Error code types: {error_code_types_json}")

    if args.verbose:
        print("\nSource coverage:")
        for source_path in sorted(source_paths):
            print(f"  {source_path.name}")
        print("\nDiagnostic sites:")
        for site in sorted(sites, key=lambda item: (item.source_path, item.line)):
            print(report_site("  ", site))

    if deterministic_duplicate_groups:
        print_duplicate_groups(
            "Duplicate BL1 diagnostic outputs",
            deterministic_duplicate_groups,
            group_limit=args.duplicate_group_limit,
        )

    if unknown_postcode_duplicate_groups and args.verbose:
        print_duplicate_groups(
            "Duplicate error reports without a statically known postcode",
            unknown_postcode_duplicate_groups,
            group_limit=args.duplicate_group_limit,
        )

    if unknown_error_duplicate_groups and args.verbose:
        print_duplicate_groups(
            "Duplicate postcode reports without a statically known error",
            unknown_error_duplicate_groups,
            group_limit=args.duplicate_group_limit,
        )

    if resolution_failures and args.verbose:
        rom.print_grouped_resolution_failures(
            "Map references that could not be resolved to a source file",
            resolution_failures,
        )

    print("\nSummary:")
    print(f"  Raw diagnostic sites: {len(raw_sites)}")
    print(f"  Expanded diagnostic sites: {len(sites)}")
    print(
        "  Duplicate diagnostic output groups: "
        f"{len(deterministic_duplicate_groups)}"
    )
    print(
        "  Duplicate groups with unknown postcode: "
        f"{len(unknown_postcode_duplicate_groups)}"
    )
    print(
        "  Duplicate groups with unknown error: "
        f"{len(unknown_error_duplicate_groups)}"
    )
    print(f"  Unresolved map references: {len(resolution_failures)}")

    if deterministic_duplicate_groups or (
        args.fail_on_unknown_postcode and unknown_postcode_duplicate_groups
    ) or (
        args.fail_on_unknown_error and unknown_error_duplicate_groups
    ):
        return 1

    print("\nNo duplicate BL1 diagnostic outputs found.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (FileNotFoundError, RuntimeError, ValueError) as err:
        print(f"ERROR: {err}", file=sys.stderr)
        sys.exit(2)
