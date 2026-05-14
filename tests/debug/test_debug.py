#!/usr/bin/env python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

import os
import struct
import sys
import types

from dataclasses import dataclass, replace
from datetime import timedelta

import test_framework.framework as framework
import test_framework.helpers.execution as execution_helpers
from test_framework.helpers.output_helpers import test_assert, test_passed, test_skipped

RSE_DEBUG_REQUEST_COOKIE = 0xD3B09C00

LCM_BASE_S = 0x500A0000
LCM_DCU_EN_OFFSET = 0x100
LCM_DCU_LOCK_OFFSET = 0x110
LCM_DCU_WORD_COUNT = 4

DEBUG_REQUEST_VECTOR = (0x00000000, 0x00000001, 0x00000000, 0x00000000)
EXPECTED_DCU_LOCK = (
    0x01000055,
    0x01405400,
    0x00000100,
    0x00000000,
)


@dataclass
class TestState(framework.TestState):
    request_vector: tuple[int, int, int, int]

def _is_debug_test_enabled(state: framework.BeforeState) -> tuple[bool, str]:
    if not hasattr(state.config, "PLATFORM_PSA_ADAC_SECURE_DEBUG"):
        return False, "PLATFORM_PSA_ADAC_SECURE_DEBUG is not enabled in this build"

    return True, ""

def _read_words(probe, address: int) -> tuple[int, int, int, int]:
    return struct.unpack("<4I", probe.read_memory(address, 4 * LCM_DCU_WORD_COUNT))


def _decode_dcu_enabled(raw_words: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    return (
        raw_words[0] & 0x55555555,
        raw_words[1] & 0x55555555,
        raw_words[2] & 0x55555555,
        raw_words[3],
    )


def _encode_dcu_word(word: int, word_index: int) -> int:
    if word_index == 3:
        return word

    disabled_mask = 0xAAAAAAAA
    parity_disable_mask = ((disabled_mask >> 1) & ~word) << 1
    return word | parity_disable_mask


def _format_words(words: tuple[int, int, int, int]) -> str:
    return "_".join(f"{word:08X}" for word in reversed(words))


def _setup_persistent_debug_request(state: framework.BeforeState) -> framework.BeforeState:
    test_assert(state.persistent_data_state is not None, "Persistent data state was not configured")

    debug_request = state.persistent_data_state.data.bl1_data.debug_request
    debug_request.certified_debug_vector.set_value_from_bytes(
        DEBUG_REQUEST_VECTOR[0].to_bytes(4, "little")
        + DEBUG_REQUEST_VECTOR[1].to_bytes(4, "little")
        + DEBUG_REQUEST_VECTOR[2].to_bytes(4, "little")
        + DEBUG_REQUEST_VECTOR[3].to_bytes(4, "little")
    )
    debug_request.cookie.set_value(RSE_DEBUG_REQUEST_COOKIE)
    return state


def setup_debug_suite(_execution_context):
    if not _has_psa_adac_secure_debug():
        return test_skipped("PLATFORM_PSA_ADAC_SECURE_DEBUG is not enabled in this build")

    try:
        execution_helpers.run_until_function(
            execution_helpers.FunctionDefinition("bl1_main", "main"),
        )
    except ValueError:
        return test_skipped("bl1_main main is not present in this build")

    return test_passed()


def setup_debug_test(state: framework.BeforeState):
    state = _setup_persistent_debug_request(state)
    return state, TestState.from_before_state(
        state,
        request_vector=DEBUG_REQUEST_VECTOR,
    )


def test_certified_debug_request_programs_dcu_registers(test_state: TestState):
    initial_enabled_raw = _read_words(probe, LCM_BASE_S + LCM_DCU_EN_OFFSET)

    execution_helpers.run_until_idle()

    final_enabled_raw = _read_words(probe, LCM_BASE_S + LCM_DCU_EN_OFFSET)
    final_lock = _read_words(probe, LCM_BASE_S + LCM_DCU_LOCK_OFFSET)

    initial_enabled = _decode_dcu_enabled(initial_enabled_raw)
    expected_enabled_raw = tuple(
        _encode_dcu_word(initial_enabled[idx] | test_state.request_vector[idx], idx)
        for idx in range(LCM_DCU_WORD_COUNT)
    )

    test_assert(
        final_enabled_raw == expected_enabled_raw,
        "LCM DCU enable registers mismatch:"
        f" expected {_format_words(expected_enabled_raw)},"
        f" got {_format_words(final_enabled_raw)}",
    )
    test_assert(
        final_lock == EXPECTED_DCU_LOCK,
        "LCM DCU lock registers mismatch:"
        f" expected {_format_words(EXPECTED_DCU_LOCK)},"
        f" got {_format_words(final_lock)}",
    )

    return test_passed()


DEBUG_TESTS = [
    framework.Test(
        id="RSE_TEST_DEBUG_0001",
        name="Certified debug request populates DCU registers",
        is_enabled=_is_debug_test_enabled,
        is_lcs_state_valid=lambda lcs_state: lcs_state.lcs == framework.LCS.LCM_LCS_SE,
        state_setup=setup_debug_test,
        companion_function=test_certified_debug_request_programs_dcu_registers,
        timeout=timedelta(seconds=30),
    ),
]

DEBUG_SUITES = [
    framework.TestSuite(
        name="Debug",
        suite_execution_setup=setup_debug_suite,
        suite_execution_setup_timeout=timedelta(seconds=30),
        tests=DEBUG_TESTS,
    ),
]


def get_suites(test_names: list[str] | None = None):
    available_tests = {test.id for test in DEBUG_TESTS}

    if not test_names:
        return [replace(test_suite, tests=list(test_suite.tests)) for test_suite in DEBUG_SUITES]

    unknown_tests = set(test_names) - available_tests
    if unknown_tests:
        raise ValueError(f"Unknown debug tests: {', '.join(sorted(unknown_tests))}")

    return [
        replace(
            test_suite,
            tests=[test for test in test_suite.tests if test.id in test_names],
        )
        for test_suite in DEBUG_SUITES
        if any(test.id in test_names for test in test_suite.tests)
    ]


def add_tests_to_suite():
    for test_suite in get_suites():
        framework.add_test_suite(test_suite)


if __name__ == "__main__":
    add_tests_to_suite()
    sys.exit(framework.main(True))
