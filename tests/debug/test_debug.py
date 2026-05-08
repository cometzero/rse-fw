#!/usr/bin/env python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

import os
import struct
import sys
import time
import types

from dataclasses import dataclass
from datetime import timedelta

TESTS_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
PYTHON_FRAMEWORK_DIR = os.path.join(TESTS_DIR, "python_framework")
for path in [TESTS_DIR]:
    if path not in sys.path:
        sys.path.append(path)

if "test_framework" not in sys.modules:
    test_framework_package = types.ModuleType("test_framework")
    test_framework_package.__path__ = [PYTHON_FRAMEWORK_DIR]
    sys.modules["test_framework"] = test_framework_package

import test_framework.axf as axf_helpers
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
class TestState:
    request_vector: tuple[int, int, int, int]


def _is_enabled_define(define: str, name: str) -> bool:
    if define == name:
        return True

    prefix = f"{name}="
    if not define.startswith(prefix):
        return False

    value = define[len(prefix):].strip().strip('"').upper()
    return value not in {"0", "FALSE", "OFF", "NO", "N"}


def _has_psa_adac_secure_debug() -> bool:
    defines = getattr(framework.get_args(), "compile_defines", [])
    return any(_is_enabled_define(define, "PLATFORM_PSA_ADAC_SECURE_DEBUG") for define in defines)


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


def _assert_halted_at_symbol(axf_name: str, symbol_name: str, symbol_addr: int, current_pc: int | None):
    if current_pc is None:
        return

    current_function = axf_helpers.resolve_function_name_for_address(axf_name, current_pc)
    current_location = f"0x{current_pc:08X}"
    if current_function is not None:
        current_location = f"{current_location} ({current_function})"

    test_assert(
        current_pc in (symbol_addr, symbol_addr | 1),
        f"Execution halted at unexpected PC {current_location}, "
        f"expected 0x{symbol_addr:08X} ({symbol_name})",
    )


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
        main_addr, current_pc, breakpoint_hit = execution_helpers.resume_to_symbol("bl1_main", "main")
    except ValueError:
        return test_skipped("bl1_main main is not present in this build")

    test_assert(breakpoint_hit, "Execution did not halt at bl1_main:main")
    _assert_halted_at_symbol("bl1_main", "main", main_addr, current_pc)
    return test_passed()


def setup_debug_test(state: framework.BeforeState):
    state = _setup_persistent_debug_request(state)
    return state, TestState(request_vector=DEBUG_REQUEST_VECTOR)


def test_certified_debug_request_programs_dcu_registers(test_state: TestState):
    probe = framework.get_probe()
    test_assert(probe is not None, "Probe backend was not configured")

    initial_enabled_raw = _read_words(probe, LCM_BASE_S + LCM_DCU_EN_OFFSET)

    try:
        function_addr, current_pc, breakpoint_hit = execution_helpers.resume_to_symbol(
            "bl1_main",
            "handle_debug_request_from_runtime",
        )
    except ValueError:
        return test_skipped("handle_debug_request_from_runtime is not present in this build")

    test_assert(breakpoint_hit, "Execution did not halt at bl1_main:handle_debug_request_from_runtime")
    _assert_halted_at_symbol(
        "bl1_main",
        "handle_debug_request_from_runtime",
        function_addr,
        current_pc,
    )
    execution_helpers.finish_current_function()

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


def add_tests_to_suite():
    framework.add_test_suite(
        framework.TestSuite(
            name="Debug",
            suite_execution_setup=setup_debug_suite,
            suite_execution_setup_timeout=timedelta(seconds=30),
            tests=[
                framework.Test(
                    id="RSE_TEST_DEBUG_0001",
                    name="Certified debug request populates DCU registers",
                    is_lcs_state_valid=lambda lcs_state: lcs_state.lcs == framework.LCS.LCM_LCS_SE,
                    state_setup=setup_debug_test,
                    companion_function=test_certified_debug_request_programs_dcu_registers,
                    timeout=timedelta(seconds=30),
                ),
            ],
        )
    )


if __name__ == "__main__":
    add_tests_to_suite()
    sys.exit(framework.main(True))
