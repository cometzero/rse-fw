#!/usr/bin/env python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

import struct
import sys

from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import timedelta
from pathlib import Path

import test_framework.axf as axf_helpers
import test_framework.framework as framework
import test_framework.helpers.execution as execution_helpers
import test_framework.registers as registers
from test_framework.helpers.output_helpers import test_assert, test_passed
from tfm_tools.c_macro import C_macro

RSE_DEBUG_REQUEST_COOKIE = 0xD3B09C00
RSE_DEBUG_HAS_BEEN_OPENED_AT_LEAST_ONCE = 0x00020000

DEBUG_REQUEST_VECTOR = (0x00000001, 0x00000000, 0x00000000, 0x00000000)
DCU_PAIRS_PER_WORD = 16
DCU_PARITY_ENABLED_MASK = 0x55555555
DCU_PARITY_DISABLED_MASK = 0xAAAAAAAA


@dataclass
class TestState(framework.TestState):
    request_vector: tuple[int, int, int, int]
    dcu_config: "DcuConfig"


@dataclass(frozen=True)
class DcuConfig:
    parity_enabled: bool
    parity_pair_count: int
    high_value_dcu_mask: tuple[int, int, int, int]


def _read_register_array(probe, register_array: registers.RegisterArrayInfo) -> tuple[int, ...]:
    return struct.unpack("<4I", probe.read_memory(register_array.address, register_array.size))


def _resolve_rse_debug_config_h_file(args) -> str:
    for include_dir in args.compile_includes:
        candidate = Path(include_dir) / "rse_debug_config.h"
        if candidate.is_file():
            return str(candidate)

    raise FileNotFoundError("RSE debug config was not found in compile includes")


def _cmake_bool_enabled(value: str | None) -> bool:
    return value in ("1", "ON", "TRUE", "YES")


def _load_dcu_config() -> DcuConfig:
    args = framework.get_args()
    config = C_macro.from_h_file(
        _resolve_rse_debug_config_h_file(args),
        args.compile_includes,
        args.compile_defines,
    )
    cmake_cache = args.provisioning_cmake_cache
    high_value_auth_enabled = _cmake_bool_enabled(
        cmake_cache.get("RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION")
    )

    if high_value_auth_enabled:
        high_value_dcu_mask = tuple(
            int(word, 0)
            for word in cmake_cache["RSE_HIGH_VALUE_DCU_MASK"].split(";")
        )
    else:
        high_value_dcu_mask = (0, 0, 0, 0)

    test_assert(
        len(high_value_dcu_mask) == registers.LCM_DCU_EN.word_count,
        "High-value DCU mask width does not match LCM DCU width",
    )

    return DcuConfig(
        parity_enabled=hasattr(config, "LCM_DCU_PARITY"),
        parity_pair_count=int(getattr(config, "LCM_DCU_PAIR_COUNT", "0"), 0),
        high_value_dcu_mask=high_value_dcu_mask,
    )


def _dcu_pairs_per_word(word_index: int, dcu_config: DcuConfig) -> int:
    if not dcu_config.parity_enabled:
        return 0

    pairs_before_word = word_index * DCU_PAIRS_PER_WORD

    if dcu_config.parity_pair_count <= pairs_before_word:
        return 0

    return min(dcu_config.parity_pair_count - pairs_before_word,
               DCU_PAIRS_PER_WORD)


def _dcu_enabled_mask(word_index: int, dcu_config: DcuConfig) -> int:
    if not dcu_config.parity_enabled:
        return 0xFFFFFFFF

    dcu_pairs = _dcu_pairs_per_word(word_index, dcu_config)
    enabled_non_paired_bit_mask = (0xFFFFFFFF << (dcu_pairs * 2)) & 0xFFFFFFFF

    return (
        enabled_non_paired_bit_mask
        | (~enabled_non_paired_bit_mask & DCU_PARITY_ENABLED_MASK)
    )


def _dcu_disabled_mask(word_index: int, dcu_config: DcuConfig) -> int:
    if not dcu_config.parity_enabled:
        return 0

    dcu_pairs = _dcu_pairs_per_word(word_index, dcu_config)
    disabled_non_paired_bit_mask = (0xFFFFFFFF << (dcu_pairs * 2)) & 0xFFFFFFFF

    return ~disabled_non_paired_bit_mask & DCU_PARITY_DISABLED_MASK


def _decode_dcu_enabled(
    raw_words: tuple[int, int, int, int],
    dcu_config: DcuConfig,
) -> tuple[int, int, int, int]:
    return tuple(
        raw_words[idx] & _dcu_enabled_mask(idx, dcu_config)
        for idx in range(registers.LCM_DCU_EN.word_count)
    )


def _encode_dcu_word(
    word: int,
    word_index: int,
    dcu_config: DcuConfig,
) -> int:
    disabled_mask = _dcu_disabled_mask(word_index, dcu_config)
    parity_disable_mask = ((disabled_mask >> 1) & ~word) << 1
    return word | parity_disable_mask


def _format_words(words: tuple[int, int, int, int]) -> str:
    return "_".join(f"{word:08X}" for word in reversed(words))


def _setup_persistent_debug_request(state: framework.BeforeState) -> framework.BeforeState:
    test_assert(state.persistent_data_state is not None,
                "Persistent data state was not configured")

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
    execution_helpers.run_until_function(
        execution_helpers.FunctionDefinition("bl1_loader", "main"),
    )

    return test_passed()


def setup_debug_test(state: framework.BeforeState):
    state = _setup_persistent_debug_request(state)
    return state, TestState.from_before_state(
        state,
        request_vector=DEBUG_REQUEST_VECTOR,
        dcu_config=_load_dcu_config(),
    )


def test_certified_debug_request_programs_dcu_registers(test_state: TestState):
    probe = framework.get_probe()

    initial_enabled_raw = _read_register_array(probe, registers.LCM_DCU_EN)

    execution_helpers.run_until_idle_state()

    final_enabled_raw = _read_register_array(probe, registers.LCM_DCU_EN)
    final_lock = _read_register_array(probe, registers.LCM_DCU_LOCK)

    initial_enabled = _decode_dcu_enabled(initial_enabled_raw,
                                          test_state.dcu_config)
    expected_enabled_raw = tuple(
        _encode_dcu_word(initial_enabled[idx] | test_state.request_vector[idx],
                         idx, test_state.dcu_config)
        for idx in range(registers.LCM_DCU_EN.word_count)
    )

    test_assert(
        final_enabled_raw == expected_enabled_raw,
        "LCM DCU enable registers mismatch:"
        f" expected {_format_words(expected_enabled_raw)},"
        f" got {_format_words(final_enabled_raw)}",
    )
    test_assert(
        final_lock == test_state.dcu_config.high_value_dcu_mask,
        "LCM DCU lock registers mismatch:"
        f" expected {_format_words(test_state.dcu_config.high_value_dcu_mask)},"
        f" got {_format_words(final_lock)}",
    )

    return test_passed()


def validate_debug_request_final_state(
    test_state: TestState,
    after_state: framework.AfterState,
):
    device_status = after_state.otp_state.header.device_status.get_value()
    if device_status == RSE_DEBUG_HAS_BEEN_OPENED_AT_LEAST_ONCE:
        expected_after_state = deepcopy(after_state)
        expected_after_state.otp_state.header.device_status.set_value(0)
        return framework.default_validate_final_state(test_state, expected_after_state)

    return framework.default_validate_final_state(test_state, after_state)


DEBUG_TESTS = [
    framework.Test(
        id="RSE_TEST_DEBUG_0001",
        name="DCU registers have correct value after standard debug vector apply",
        enablement_flags=["PLATFORM_PSA_ADAC_SECURE_DEBUG"],
        is_lcs_state_valid=lambda lcs_state: lcs_state.lcs in [
            framework.LCS.LCM_LCS_SE,
            framework.LCS.LCM_LCS_DM,
        ],
        state_setup=setup_debug_test,
        companion_function=test_certified_debug_request_programs_dcu_registers,
        validate_final_state=validate_debug_request_final_state,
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
        raise ValueError(f"Unknown debug tests: {
                         ', '.join(sorted(unknown_tests))}")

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
