#!/usr/bin/env python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

from __future__ import annotations

import argparse
import json
import sys

from collections import Counter

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

import report_test_plan_implementation as report


PYTHON_FRAMEWORK_TYPE = "Python Framework"
WORK_IN_PROGRESS_TESTS = {
    "RSE_TEST_BOOT_0002": "TODO-JIRA",
    "RSE_TEST_BOOT_0003": "TODO-JIRA",
    "RSE_TEST_BOOT_0004": "TODO-JIRA",
    "RSE_TEST_BOOT_0005": "TODO-JIRA",
    "RSE_TEST_BOOT_0006": "TODO-JIRA",
    "RSE_TEST_BOOT_0008": "TODO-JIRA",
    "RSE_TEST_BOOT_0009": "TODO-JIRA",
    "RSE_TEST_BOOT_0010": "TODO-JIRA",
    "RSE_TEST_BOOT_0011": "TODO-JIRA",
    "RSE_TEST_BOOT_0012": "TODO-JIRA",
    "RSE_TEST_BOOT_0013": "TODO-JIRA",
    "RSE_TEST_BOOT_0014": "TODO-JIRA",
    "RSE_TEST_BOOT_0015": "TODO-JIRA",
    "RSE_TEST_BOOT_0016": "TODO-JIRA",
    "RSE_TEST_BOOT_0017": "TODO-JIRA",
    "RSE_TEST_BOOT_0020": "TODO-JIRA",
    "RSE_TEST_BOOT_0021": "TODO-JIRA",
    "RSE_TEST_BOOT_0022": "TODO-JIRA",
    "RSE_TEST_BOOT_0023": "TODO-JIRA",
    "RSE_TEST_BOOT_0024": "TODO-JIRA",
    "RSE_TEST_BRINGUP_HELPERS_0001": "TODO-JIRA",
    "RSE_TEST_BRINGUP_HELPERS_0002": "TODO-JIRA",
    "RSE_TEST_BRINGUP_HELPERS_0003": "TODO-JIRA",
    "RSE_TEST_BRINGUP_HELPERS_0004": "TODO-JIRA",
    "RSE_TEST_BRINGUP_HELPERS_0005": "TODO-JIRA",
    "RSE_TEST_DCSU_0008": "TODO-JIRA",
    "RSE_TEST_DCSU_0012": "TODO-JIRA",
    "RSE_TEST_DCSU_0013": "TODO-JIRA",
    "RSE_TEST_DCSU_0014": "TODO-JIRA",
    "RSE_TEST_DCSU_0015": "TODO-JIRA",
    "RSE_TEST_DCSU_0016": "TODO-JIRA",
    "RSE_TEST_DCSU_0017": "TODO-JIRA",
    "RSE_TEST_DCSU_0018": "TODO-JIRA",
    "RSE_TEST_DCSU_0019": "TODO-JIRA",
    "RSE_TEST_DCSU_0020": "TODO-JIRA",
    "RSE_TEST_DCSU_0021": "TODO-JIRA",
    "RSE_TEST_DCSU_0022": "TODO-JIRA",
    "RSE_TEST_DCSU_0023": "TODO-JIRA",
    "RSE_TEST_DCSU_0024": "TODO-JIRA",
    "RSE_TEST_DCSU_0025": "TODO-JIRA",
    "RSE_TEST_DCSU_0026": "TODO-JIRA",
    "RSE_TEST_DCSU_0027": "TODO-JIRA",
    "RSE_TEST_DCSU_0028": "TODO-JIRA",
    "RSE_TEST_DCSU_0029": "TODO-JIRA",
    "RSE_TEST_DCSU_0030": "TODO-JIRA",
    "RSE_TEST_DCSU_0031": "TODO-JIRA",
    "RSE_TEST_DCSU_0032": "TODO-JIRA",
    "RSE_TEST_DCSU_0033": "TODO-JIRA",
    "RSE_TEST_DCSU_0034": "TODO-JIRA",
    "RSE_TEST_DCSU_0035": "TODO-JIRA",
    "RSE_TEST_DCSU_0036": "TODO-JIRA",
    "RSE_TEST_DCSU_0037": "TODO-JIRA",
    "RSE_TEST_DCSU_0038": "TODO-JIRA",
    "RSE_TEST_DCSU_0039": "TODO-JIRA",
    "RSE_TEST_DCSU_0040": "TODO-JIRA",
    "RSE_TEST_DCSU_0041": "TODO-JIRA",
    "RSE_TEST_DCSU_0042": "TODO-JIRA",
    "RSE_TEST_DCSU_0043": "TODO-JIRA",
    "RSE_TEST_DCSU_0044": "TODO-JIRA",
    "RSE_TEST_DCSU_0045": "TODO-JIRA",
    "RSE_TEST_DCSU_0046": "TODO-JIRA",
    "RSE_TEST_DCSU_0047": "TODO-JIRA",
    "RSE_TEST_DCSU_0048": "TODO-JIRA",
    "RSE_TEST_DCSU_0049": "TODO-JIRA",
    "RSE_TEST_DCSU_0050": "TODO-JIRA",
    "RSE_TEST_DCSU_0051": "TODO-JIRA",
    "RSE_TEST_DCSU_0052": "TODO-JIRA",
    "RSE_TEST_DCSU_0053": "TODO-JIRA",
    "RSE_TEST_DCSU_0054": "TODO-JIRA",
    "RSE_TEST_DCSU_0055": "TODO-JIRA",
    "RSE_TEST_DCSU_0056": "TODO-JIRA",
    "RSE_TEST_DCSU_0057": "TODO-JIRA",
    "RSE_TEST_DCSU_0058": "TODO-JIRA",
    "RSE_TEST_DCSU_0059": "TODO-JIRA",
    "RSE_TEST_DCSU_0060": "TODO-JIRA",
    "RSE_TEST_DCSU_0061": "TODO-JIRA",
    "RSE_TEST_DCSU_0062": "TODO-JIRA",
    "RSE_TEST_DCSU_0063": "TODO-JIRA",
    "RSE_TEST_DCSU_0064": "TODO-JIRA",
    "RSE_TEST_DEBUG_0002": "TODO-JIRA",
    "RSE_TEST_DEBUG_0003": "TODO-JIRA",
    "RSE_TEST_DEBUG_0004": "TODO-JIRA",
    "RSE_TEST_DEBUG_0005": "TODO-JIRA",
    "RSE_TEST_DEBUG_0006": "TODO-JIRA",
    "RSE_TEST_DEBUG_0007": "TODO-JIRA",
    "RSE_TEST_DEBUG_0008": "TODO-JIRA",
    "RSE_TEST_DEBUG_0009": "TODO-JIRA",
    "RSE_TEST_ECC_0001": "TODO-JIRA",
    "RSE_TEST_ECC_0002": "TODO-JIRA",
    "RSE_TEST_ECC_0003": "TODO-JIRA",
    "RSE_TEST_ERROR_HANDLER_0004": "TODO-JIRA",
    "RSE_TEST_FLASH_0001": "TODO-JIRA",
    "RSE_TEST_FLASH_0002": "TODO-JIRA",
    "RSE_TEST_INSECURE_STATE_0001": "TODO-JIRA",
    "RSE_TEST_INSECURE_STATE_0002": "TODO-JIRA",
    "RSE_TEST_INSECURE_STATE_0003": "TODO-JIRA",
    "RSE_TEST_INSECURE_STATE_0004": "TODO-JIRA",
    "RSE_TEST_INSECURE_STATE_0005": "TODO-JIRA",
    "RSE_TEST_INSECURE_STATE_0006": "TODO-JIRA",
    "RSE_TEST_INSECURE_STATE_0007": "TODO-JIRA",
    "RSE_TEST_INSECURE_STATE_0008": "TODO-JIRA",
    "RSE_TEST_INSECURE_STATE_0009": "TODO-JIRA",
    "RSE_TEST_INSECURE_STATE_0010": "TODO-JIRA",
    "RSE_TEST_INTERRUPTS_0001": "TODO-JIRA",
    "RSE_TEST_INTERRUPTS_0002": "TODO-JIRA",
    "RSE_TEST_INTERRUPTS_0003": "TODO-JIRA",
    "RSE_TEST_INTERRUPTS_0004": "TODO-JIRA",
    "RSE_TEST_OTP_0001": "TODO-JIRA",
    "RSE_TEST_OTP_0002": "TODO-JIRA",
    "RSE_TEST_OTP_0003": "TODO-JIRA",
    "RSE_TEST_OTP_0004": "TODO-JIRA",
    "RSE_TEST_OTP_0005": "TODO-JIRA",
    "RSE_TEST_OTP_0006": "TODO-JIRA",
    "RSE_TEST_OTP_0007": "TODO-JIRA",
    "RSE_TEST_OTP_0008": "TODO-JIRA",
    "RSE_TEST_OTP_0009": "TODO-JIRA",
    "RSE_TEST_OTP_0010": "TODO-JIRA",
    "RSE_TEST_OTP_0012": "TODO-JIRA",
    "RSE_TEST_OTP_0013": "TODO-JIRA",
    "RSE_TEST_OTP_0014": "TODO-JIRA",
    "RSE_TEST_OTP_0015": "TODO-JIRA",
    "RSE_TEST_OTP_0016": "TODO-JIRA",
    "RSE_TEST_OTP_0017": "TODO-JIRA",
    "RSE_TEST_OTP_0018": "TODO-JIRA",
    "RSE_TEST_OTP_0019": "TODO-JIRA",
    "RSE_TEST_OTP_0020": "TODO-JIRA",
    "RSE_TEST_OTP_0021": "TODO-JIRA",
    "RSE_TEST_OTP_0022": "TODO-JIRA",
    "RSE_TEST_OTP_0023": "TODO-JIRA",
    "RSE_TEST_OTP_0024": "TODO-JIRA",
    "RSE_TEST_OTP_0025": "TODO-JIRA",
    "RSE_TEST_OTP_0026": "TODO-JIRA",
    "RSE_TEST_PLL_0001": "TODO-JIRA",
    "RSE_TEST_PLL_0002": "TODO-JIRA",
    "RSE_TEST_PLL_0003": "TODO-JIRA",
    "RSE_TEST_PLL_0004": "TODO-JIRA",
    "RSE_TEST_PLL_0005": "TODO-JIRA",
    "RSE_TEST_PLL_0006": "TODO-JIRA",
    "RSE_TEST_PLL_0007": "TODO-JIRA",
    "RSE_TEST_POST_CODE_0001": "TODO-JIRA",
    "RSE_TEST_POST_CODE_0002": "TODO-JIRA",
    "RSE_TEST_POST_CODE_0003": "TODO-JIRA",
    "RSE_TEST_POST_CODE_0004": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0007": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0008": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0009": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0010": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0011": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0012": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0013": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0014": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0015": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0016": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0017": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0018": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0019": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0020": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0021": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0022": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0023": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0024": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0025": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0026": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0027": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_0028": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0009": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0012": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0013": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0016": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0017": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0018": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0019": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0020": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0021": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0022": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0023": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0024": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0025": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0026": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0027": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0044": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0045": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0046": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0047": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0048": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0049": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0050": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0051": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0052": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0053": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0054": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0055": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0056": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0057": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0058": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0059": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0060": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0061": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0062": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0063": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0064": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0065": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0066": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0067": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0068": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0069": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0070": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0071": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0072": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0073": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0074": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0075": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0076": "TODO-JIRA",
    "RSE_TEST_PROVISIONING_COMMS_0077": "TODO-JIRA",
    "RSE_TEST_SAM_0001": "TODO-JIRA",
    "RSE_TEST_SAM_0002": "TODO-JIRA",
    "RSE_TEST_SAM_0003": "TODO-JIRA",
    "RSE_TEST_SAM_0004": "TODO-JIRA",
    "RSE_TEST_SAM_0005": "TODO-JIRA",
    "RSE_TEST_SAM_0006": "TODO-JIRA",
    "RSE_TEST_SAM_0007": "TODO-JIRA",
    "RSE_TEST_SAM_0008": "TODO-JIRA",
    "RSE_TEST_SAM_0009": "TODO-JIRA",
    "RSE_TEST_SAM_0010": "TODO-JIRA",
    "RSE_TEST_SAM_0011": "TODO-JIRA",
    "RSE_TEST_TRAM_0001": "TODO-JIRA",
    "RSE_TEST_TRAM_0002": "TODO-JIRA",
    "RSE_TEST_TRAM_0003": "TODO-JIRA",
}


def _get_test_modules():
    import tests.all as all_tests

    return all_tests._get_test_modules()


def _implemented_tests():
    import test_framework.framework as framework

    for test_module in _get_test_modules():
        for test_suite in test_module.get_suites():
            framework.add_test_suite(test_suite)

    framework._assign_test_ids()
    framework._validate_test_ids()

    implemented = {}
    generated_prefixes = set()

    for test_suite in framework.testsuites:
        for test in test_suite.tests:
            if test.id is None:
                continue

            implemented[test.id] = {
                "suite": test_suite.name,
                "test": test,
            }
            generated_prefixes.update(test.generated_test_id_prefixes)

    return implemented, generated_prefixes


def _implemented_test_metadata(implemented: dict) -> dict[str, dict[str, object]]:
    import test_framework.framework as framework

    return {
        test_id: {
            "test_name": implemented_test["test"].name,
            "suite_name": implemented_test["suite"],
            "is_fuzz_test": isinstance(implemented_test["test"], framework.FuzzTest),
        }
        for test_id, implemented_test in implemented.items()
    }


def _load_json(json_file):
    try:
        return json.load(json_file)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{json_file.name}:{exc.lineno}:{exc.colno}: {exc.msg}") from exc


def _schema_error_path(error) -> str:
    if not error.absolute_path:
        return "$"

    return "$." + ".".join(str(path_part) for path_part in error.absolute_path)


def _validate_test_plan_schema(test_plan, test_plan_schema, test_plan_name: str, schema_name: str):
    try:
        Draft202012Validator.check_schema(test_plan_schema)
    except SchemaError as exc:
        raise ValueError(f"{schema_name}: invalid test plan schema: {exc.message}") from exc

    validator = Draft202012Validator(test_plan_schema)
    errors = sorted(
        validator.iter_errors(test_plan),
        key=lambda error: list(error.absolute_path),
    )
    if errors:
        error_lines = [
            f"{test_plan_name}:{_schema_error_path(error)}: {error.message}"
            for error in errors
        ]
        raise ValueError(
            "test plan does not match schema:\n" + "\n".join(error_lines)
        )


def _load_python_framework_plan_entries(test_plan, test_plan_name: str):

    if not isinstance(test_plan, list):
        raise ValueError(f"{test_plan_name} must contain a JSON array")

    plan_ids = []
    plan_entries = {}
    for index, entry in enumerate(test_plan, start=1):
        if not isinstance(entry, dict):
            raise ValueError(f"{test_plan_name}:{index}: plan entry must be an object")

        test_id = entry.get("ID")
        if not isinstance(test_id, str) or not test_id:
            raise ValueError(f"{test_plan_name}:{index}: plan entry is missing a string ID")

        if entry.get("Type") == PYTHON_FRAMEWORK_TYPE:
            plan_ids.append(test_id)
            plan_entries[test_id] = entry

    return plan_ids, plan_entries


def _is_generated_test_id(test_id: str, generated_prefixes: set[str]) -> bool:
    return any(test_id.startswith(prefix) for prefix in generated_prefixes)


def _print_message_group(
    level: str,
    title: str,
    test_ids: list[str],
    metadata: dict[str, str] | None = None,
):
    if not test_ids:
        return

    print(f"{level}: {title} ({len(test_ids)}):", file=sys.stderr)
    for test_id in test_ids:
        suffix = ""
        if metadata and test_id in metadata:
            suffix = f" [{metadata[test_id]}]"
        print(f"{test_id}{suffix}", file=sys.stderr)


def _print_lines(level: str, title: str, lines: list[str]):
    if not lines:
        return

    print(f"{level}: {title} ({len(lines)}):", file=sys.stderr)
    for line in lines:
        print(line, file=sys.stderr)


def _all_valid_lcs_states():
    import test_framework.framework as framework

    return [
        framework.LCSState(lcs, tp_mode)
        for lcs in framework.LCS
        for tp_mode in framework.TP_MODE
        if framework.LCSState(lcs, tp_mode) not in framework.invalid_lcs_states
    ]


def _state_key(lcs_state):
    return (lcs_state.lcs.name, lcs_state.tp_mode.name)


def _plan_state_set(plan_entry: dict) -> set[tuple[str, str]]:
    priority = plan_entry.get("priority", {})
    return {
        (state[0], state[1])
        for priority_key in ("0", "1", "2")
        for state in priority.get(priority_key, [])
    }


def _implemented_state_set(test) -> set[tuple[str, str]]:
    return {
        _state_key(lcs_state)
        for lcs_state in _all_valid_lcs_states()
        if test.is_lcs_state_valid(lcs_state)
    }


def _format_state_set(states: set[tuple[str, str]]) -> str:
    return "[" + ", ".join(f"{lcs}/{tp_mode}" for lcs, tp_mode in sorted(states)) + "]"


def _find_condition_mismatches(implemented: dict, plan_entries: dict) -> list[str]:
    mismatches = []
    for test_id in sorted(set(implemented) & set(plan_entries)):
        test = implemented[test_id]["test"]
        plan_conditions = sorted(plan_entries[test_id].get("Condition", []))
        implemented_conditions = sorted(test.enablement_flags)
        if plan_conditions != implemented_conditions:
            mismatches.append(
                f"{test_id}: plan={plan_conditions} implemented={implemented_conditions}"
            )

    return mismatches


def _find_state_mismatches(implemented: dict, plan_entries: dict) -> list[str]:
    mismatches = []
    for test_id in sorted(set(implemented) & set(plan_entries)):
        test = implemented[test_id]["test"]
        plan_states = _plan_state_set(plan_entries[test_id])
        implemented_states = _implemented_state_set(test)
        if plan_states != implemented_states:
            mismatches.append(
                f"{test_id}: plan={_format_state_set(plan_states)} "
                f"implemented={_format_state_set(implemented_states)}"
            )

    return mismatches


def validate_plan(test_plan_file, test_plan_schema_file) -> int:
    test_plan = _load_json(test_plan_file)
    test_plan_schema = _load_json(test_plan_schema_file)
    _validate_test_plan_schema(
        test_plan,
        test_plan_schema,
        test_plan_file.name,
        test_plan_schema_file.name,
    )

    implemented, generated_prefixes = _implemented_tests()
    plan_ids, plan_entries = _load_python_framework_plan_entries(
        test_plan,
        test_plan_file.name,
    )
    plan_id_set = set(plan_ids)
    duplicate_plan_ids = sorted(
        test_id for test_id, count in Counter(plan_ids).items() if count > 1
    )
    suite_names = {
        test_id: implemented_test["suite"]
        for test_id, implemented_test in implemented.items()
    }

    missing_from_plan = sorted(set(implemented) - plan_id_set)
    missing_implementation = {
        test_id
        for test_id in plan_id_set - set(implemented)
        if not _is_generated_test_id(test_id, generated_prefixes)
    }
    work_in_progress_ids = set(WORK_IN_PROGRESS_TESTS)
    missing_implementation_errors = sorted(
        missing_implementation - work_in_progress_ids
    )
    implemented_work_in_progress = sorted(
        work_in_progress_ids & set(implemented)
    )
    work_in_progress_missing_from_plan = sorted(
        work_in_progress_ids - plan_id_set
    )
    implemented_work_in_progress_metadata = {
        test_id: f"{suite_names[test_id]}, {WORK_IN_PROGRESS_TESTS[test_id]}"
        for test_id in implemented_work_in_progress
    }
    implemented_metadata = _implemented_test_metadata(implemented)
    condition_mismatches = _find_condition_mismatches(implemented, plan_entries)
    state_mismatches = _find_state_mismatches(implemented, plan_entries)
    description_mismatches = report._find_description_mismatches(
        plan_entries,
        implemented_metadata,
    )
    fuzz_mismatches = report._find_fuzz_mismatches(
        plan_entries,
        implemented_metadata,
    )

    _print_message_group("ERROR", "duplicate test IDs in the plan", duplicate_plan_ids)
    _print_message_group(
        "ERROR",
        "implemented tests missing from the plan",
        missing_from_plan,
        suite_names,
    )
    _print_message_group(
        "ERROR",
        "plan entries without implemented tests",
        missing_implementation_errors,
    )
    _print_message_group(
        "ERROR",
        "implemented tests still marked work in progress",
        implemented_work_in_progress,
        implemented_work_in_progress_metadata,
    )
    _print_message_group(
        "ERROR",
        "work-in-progress tests missing from the plan",
        work_in_progress_missing_from_plan,
        WORK_IN_PROGRESS_TESTS,
    )
    _print_lines("ERROR", "condition mismatches", condition_mismatches)
    _print_lines("ERROR", "enabled-state mismatches", state_mismatches)
    _print_lines("ERROR", "description mismatches", description_mismatches)
    _print_lines("ERROR", "fuzz mismatches", fuzz_mismatches)

    if (
        duplicate_plan_ids
        or missing_from_plan
        or missing_implementation_errors
        or implemented_work_in_progress
        or work_in_progress_missing_from_plan
        or condition_mismatches
        or state_mismatches
        or description_mismatches
        or fuzz_mismatches
    ):
        return 1

    print(f"Validated {len(plan_ids)} Python Framework test plan entries.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate that implemented Python Framework test IDs and "
            "the test plan match."
        ),
    )
    parser.add_argument(
        "test_plan",
        type=argparse.FileType("r", encoding="utf-8"),
        help="test plan JSON file",
    )
    parser.add_argument(
        "test_plan_schema",
        type=argparse.FileType("r", encoding="utf-8"),
        help="test plan JSON schema file",
    )
    args = parser.parse_args()

    try:
        return validate_plan(args.test_plan, args.test_plan_schema)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
