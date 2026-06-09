#!/usr/bin/env python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
# -------------------------------------------------------------------------------

from __future__ import annotations

import argparse
import datetime
import json
import os
import sys

from collections import Counter
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
PYTHON_FRAMEWORK_TYPE = "Python Framework"
REGRESSION_TYPE = "Regression"
UNSPECIFIED_COMPONENT = "<unspecified>"


def _parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Compare the tests returned by tests/all.py --list-all-tests "
            "against the Python Framework entries in test_plan.json, and "
            "report implementation coverage per Component."
        ),
        epilog=(
            "Example:\n"
            "  python3 tests/report_test_plan_implementation.py --show-missing"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--show-missing",
        action="store_true",
        help="Print test IDs missing from either side of the comparison",
    )
    parser.add_argument(
        "--show-mismatches",
        dest="show_mismatches",
        action="store_true",
        help=(
            "Print tests where test_plan.json Description differs from the "
            "test description returned by tests/all.py --list-all-tests, "
            "and report Fuzz plan entries that are not implemented as FuzzTest"
        ),
    )
    return parser.parse_args()


def _plan_entries_from_test_plan(
    test_plan,
    test_plan_name: str,
) -> tuple[dict[str, dict], Counter[str], int]:
    if not isinstance(test_plan, list):
        raise ValueError(f"{test_plan_name} must contain a JSON array")

    plan_entries = {}
    components = Counter()
    regression_count = 0

    for index, entry in enumerate(test_plan, start=1):
        if not isinstance(entry, dict):
            raise ValueError(f"{test_plan_name}:{index}: plan entry must be an object")

        if entry.get("Type") == REGRESSION_TYPE:
            regression_count += 1

        if entry.get("Type") != PYTHON_FRAMEWORK_TYPE:
            continue

        test_id = entry.get("ID")
        component = entry.get("Component")

        if not isinstance(test_id, str) or not test_id:
            raise ValueError(
                f"{test_plan_name}:{index}: plan entry is missing a string ID"
            )

        if not isinstance(component, str):
            raise ValueError(
                f"{test_plan_name}:{index}: plan entry is missing a Component"
            )

        if not component:
            component = UNSPECIFIED_COMPONENT
            entry = dict(entry)
            entry["Component"] = component

        plan_entries[test_id] = entry
        components[component] += 1

    return plan_entries, components, regression_count


def _load_plan_entries(
    test_plan_path: Path,
) -> tuple[dict[str, dict], Counter[str], int]:
    with test_plan_path.open("r", encoding="utf-8") as test_plan_file:
        test_plan = json.load(test_plan_file)

    return _plan_entries_from_test_plan(test_plan, str(test_plan_path))


def _ci_sha1() -> str | None:
    return os.environ.get("CI_COMMIT_SHA")


def _collect_implemented_test_metadata() -> dict[str, dict[str, object]]:
    import tests.all as all_tests
    import test_framework.framework as framework

    framework.testsuites.clear()

    for test_module in all_tests._get_test_modules():
        for test_suite in test_module.get_suites():
            framework.add_test_suite(test_suite)

    framework._assign_test_ids()
    framework._validate_test_ids()

    metadata = {}
    for test_suite in framework.testsuites:
        for test in test_suite.tests:
            if test.id is None:
                continue

            metadata[test.id] = {
                "test_name": test.name,
                "suite_name": test_suite.name,
                "is_fuzz_test": isinstance(test, framework.FuzzTest),
            }

    return metadata


def _format_component_summary(
    planned_by_component: Counter[str],
    implemented_by_component: Counter[str],
) -> str:
    component_names = sorted(planned_by_component)
    lines = [
        "Per-component implementation summary:",
        (
            f"{'Component':<24} {'Planned':>7} {'Implemented':>11} "
            f"{'Missing':>7} {'Coverage':>9}"
        ),
    ]

    for component in component_names:
        planned = planned_by_component[component]
        implemented = implemented_by_component[component]
        missing = planned - implemented
        coverage = 100.0 * implemented / planned if planned else 0.0
        lines.append(
            f"{component:<24} {planned:>7} {implemented:>11} "
            f"{missing:>7} {coverage:>8.1f}%"
        )

    return "\n".join(lines) + "\n\n"


def _print_test_id_group(title: str, test_ids: list[str]):
    _print_test_id_group_with_metadata(title, test_ids, None)


def _print_test_id_group_with_metadata(
    title: str,
    test_ids: list[str],
    metadata: dict[str, str] | None,
):
    if not test_ids:
        return

    print(f"\n{title} ({len(test_ids)}):")
    for test_id in test_ids:
        suffix = ""
        if metadata and test_id in metadata:
            suffix = f" [{metadata[test_id]}]"
        print(f"  {test_id}{suffix}")


def _normalize_description(value: str) -> str:
    return " ".join(value.split())


def _find_description_mismatches(
    plan_entries: dict[str, dict],
    implemented_tests: dict[str, dict[str, object]],
) -> list[str]:
    mismatches = []

    for test_id in sorted(set(plan_entries) & set(implemented_tests)):
        plan_description = plan_entries[test_id].get("Description", "")
        implemented_description = implemented_tests[test_id]["test_name"]

        if _normalize_description(plan_description) != _normalize_description(
            implemented_description
        ):
            mismatches.append(
                f"{test_id}: plan={plan_description!r} implemented={implemented_description!r}"
            )

    return mismatches


def _find_fuzz_mismatches(
    plan_entries: dict[str, dict],
    implemented_tests: dict[str, dict[str, object]],
) -> list[str]:
    mismatches = []

    for test_id in sorted(set(plan_entries) & set(implemented_tests)):
        planned_fuzz = plan_entries[test_id].get("Fuzz", False)
        implemented_fuzz = implemented_tests[test_id]["is_fuzz_test"]

        if planned_fuzz and not implemented_fuzz:
            mismatches.append(
                f"{test_id}: plan has Fuzz=true but implemented test is not a FuzzTest"
            )

        if not planned_fuzz and implemented_fuzz:
            mismatches.append(
                f"{test_id}: plan has Fuzz=false but implemented test is a FuzzTest"
            )

    return mismatches


def format_summary(
    plan_entries: dict[str, dict],
    planned_by_component: Counter[str],
    regression_count: int,
    implemented_tests: dict[str, dict[str, object]],
) -> str:
    listed_ids = set(implemented_tests)
    planned_ids = set(plan_entries)
    implemented_in_plan = sorted(planned_ids & listed_ids)
    missing_from_implementation = sorted(planned_ids - listed_ids)
    missing_from_plan = sorted(listed_ids - planned_ids)
    generated_at = datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")
    sha1 = _ci_sha1()
    implemented_by_component = Counter(
        plan_entries[test_id]["Component"] for test_id in implemented_in_plan
    )
    lines = [
        "",
        "Test plan implementation report",
        "===============================",
        "",
        f"Generated at                   : {generated_at}",
    ]

    if sha1:
        lines.append(f"rse_fw SHA1                    : {sha1}")
    lines.extend(
        [
            f"Planned Python Framework tests : {len(planned_ids)}",
            f"Planned Regression tests       : {regression_count}",
            f"Implemented via tests/all.py   : {len(listed_ids)}",
            f"Implemented and in plan        : {len(implemented_in_plan)}",
            f"Planned but not implemented    : {len(missing_from_implementation)}",
            f"Implemented but not in plan    : {len(missing_from_plan)}",
            "",
            _format_component_summary(planned_by_component, implemented_by_component),
        ]
    )

    return "\n".join(lines)


def main() -> int:
    args = _parse_args()

    plan_entries, planned_by_component, regression_count = _load_plan_entries(
        SCRIPT_DIR / "test_plan.json"
    )
    implemented_tests = _collect_implemented_test_metadata()

    listed_ids = set(implemented_tests)
    planned_ids = set(plan_entries)

    implemented_in_plan = sorted(planned_ids & listed_ids)
    missing_from_implementation = sorted(planned_ids - listed_ids)
    missing_from_plan = sorted(listed_ids - planned_ids)
    missing_from_implementation_components = {
        test_id: plan_entries[test_id]["Component"]
        for test_id in missing_from_implementation
    }
    missing_from_plan_names = {
        test_id: str(implemented_tests[test_id]["test_name"])
        for test_id in missing_from_plan
    }
    description_mismatches = _find_description_mismatches(plan_entries, implemented_tests)
    fuzz_mismatches = _find_fuzz_mismatches(plan_entries, implemented_tests)
    print(
        format_summary(
            plan_entries,
            planned_by_component,
            regression_count,
            implemented_tests,
        ),
        end="",
    )
    if args.show_mismatches:
        print(f"Description mismatches         : {len(description_mismatches)}")
        print(f"Fuzz mismatches                : {len(fuzz_mismatches)}")
        print()

    if args.show_missing:
        _print_test_id_group_with_metadata(
            "Planned but not implemented",
            missing_from_implementation,
            missing_from_implementation_components,
        )
        _print_test_id_group_with_metadata(
            "Implemented but not in plan",
            missing_from_plan,
            missing_from_plan_names,
        )

    if args.show_mismatches and description_mismatches:
        print(f"ERROR: Description mismatches ({len(description_mismatches)}):")
        for line in description_mismatches:
            print(f"  {line}")

    if args.show_mismatches and fuzz_mismatches:
        print(f"ERROR: Fuzz mismatches ({len(fuzz_mismatches)}):")
        for line in fuzz_mismatches:
            print(f"  {line}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
