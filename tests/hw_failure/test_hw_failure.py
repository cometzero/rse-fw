#!/usr/bin/env python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

from __future__ import annotations

import sys
from dataclasses import dataclass, replace
from datetime import timedelta
from enum import Enum

import test_framework.framework as framework
import test_framework.helpers.execution as execution_helpers
import test_framework.registers as registers
from test_framework.helpers.output_helpers import test_passed

LCM_LCS_INVALID = 0xDEADBEEF
LCM_TP_MODE_INVALID = 0xDEADBEEF
LCM_OTP_SIZE_INVALID = 0
LCM_FATAL_ERROR_MAGIC = 0xFA7A1EEE
KMU_BUILD_CONFIG_INVALID = 0
KMU_INTERRUPT_STATUS_ERROR = 0xFFFFFFFF
ATU_BUILD_CONFIG_INVALID_REGION_COUNT = 0
ATU_CONFIG_ALL_REGIONS_ENABLED = 0xFFFFFFFF
INTCHECKER_BUILD_CONFIG_UNSUPPORTED = 0
INTCHECKER_INTERRUPT_STATUS_ERROR = 0x4

GENERATED_TEST_ID_PREFIX = "RSE_TEST_HW_FAILURE_GENERATED_"
ROM_EXIT_FUNCTION = execution_helpers.FunctionDefinition(
    "bl1_main",
    "boot_jump_to_next_image",
)
ROM_AXF_NAMES = (
    "bl1_loader",
    "bl1_main",
)

# IRIS memory read watchpoints report the PC after the watched Thumb load has
# executed. The current ROM LCM accesses are 16-bit loads, so replay from the
# previous halfword to inject before the access that was discovered.
READ_WATCHPOINT_PC_ADVANCE_BYTES = 2


@dataclass(frozen=True)
class HardwareFailureTarget:
    name: str
    register_info: registers.RegisterInfo
    on_read: bool
    on_write: bool
    inject_value: int
    rationale: str
    injections_per_run: int = 1


@dataclass
class HardwareFailureAccess:
    hit_index: int
    access_pc: int | None = None
    access_occurrence: int | None = None
    backtrace: tuple[str, ...] = ()


@dataclass
class HardwareFailureHit:
    target: HardwareFailureTarget
    accesses: tuple[HardwareFailureAccess, ...]

    @property
    def hit_index(self) -> int:
        return self.accesses[0].hit_index


@dataclass(frozen=True)
class HardwareFailureHitRecord:
    access_pc: int | None
    access_occurrence: int | None
    is_rom_hit: bool
    backtrace: tuple[str, ...]


class HardwareFailureAdvanceResult(Enum):
    ACCESS_HIT = 1
    TERMINAL_HIT = 2


LCM_HW_FAILURE_TARGETS = [
    HardwareFailureTarget(
        name="LCM_FATAL_ERR",
        register_info=registers.LCM_FATAL_ERR,
        on_read=True,
        on_write=False,
        inject_value=LCM_FATAL_ERROR_MAGIC,
        rationale=(
            "lcm_get_lcs() treats the LCM fatal error state as fatal; "
            "0xFA7A1EEE is the documented write magic used by lcm_set_fatal_error()."
        ),
    ),
    HardwareFailureTarget(
        name="LCM_KEY_ERR",
        register_info=registers.LCM_KEY_ERR,
        on_read=True,
        on_write=False,
        inject_value=1,
        rationale="lcm_init() fails in SE lifecycle if the LCM key_err register is non-zero.",
    ),
    HardwareFailureTarget(
        name="LCM_LCS_VALUE_INVALID",
        register_info=registers.LCM_LCS_VALUE,
        on_read=True,
        on_write=False,
        inject_value=LCM_LCS_INVALID,
        rationale="lcm_get_lcs() treats LCM_LCS_INVALID, 0xDEADBEEF, as a fatal invalid lifecycle.",
    ),
    HardwareFailureTarget(
        name="LCM_TP_MODE_INVALID",
        register_info=registers.LCM_TP_MODE,
        on_read=True,
        on_write=False,
        inject_value=LCM_TP_MODE_INVALID,
        rationale=(
            "BL1 treats LCM_TP_MODE_INVALID, 0xDEADBEEF, as a fatal invalid "
            "TP mode."
        ),
    ),
    HardwareFailureTarget(
        name="LCM_OTP_SIZE_IN_BYTES_INVALID",
        register_info=registers.LCM_OTP_SIZE_IN_BYTES,
        on_read=True,
        on_write=False,
        inject_value=LCM_OTP_SIZE_INVALID,
        rationale="LCM OTP access fails if OTP_SIZE_IN_BYTES is too small.",
    ),
    *[
        HardwareFailureTarget(
            name=f"LCM_DCU_DISABLE_MASK{idx}",
            register_info=registers.LCM_DCU_DISABLE_MASK.element(idx),
            on_read=True,
            on_write=False,
            inject_value=0,
            rationale=(
                "lcm_dcu_set_enabled() treats DCU enable bits outside "
                "DCU_DISABLE_MASK as a fatal mask mismatch."
            ),
        )
        for idx in range(registers.LCM_DCU_DISABLE_MASK.word_count)
    ],
]

KMU_HW_FAILURE_TARGETS = [
    HardwareFailureTarget(
        name="KMU_KMUIS_ERROR",
        register_info=registers.KMU_KMUIS,
        on_read=True,
        on_write=False,
        inject_value=KMU_INTERRUPT_STATUS_ERROR,
        rationale=(
            "KMU operations treat interrupt status error bits in kmuis as "
            "operation failures."
        ),
    ),
    HardwareFailureTarget(
        name="KMU_KMUBC_INVALID",
        register_info=registers.KMU_KMUBC,
        on_read=True,
        on_write=False,
        inject_value=KMU_BUILD_CONFIG_INVALID,
        rationale=(
            "KMU slot validation derives the supported key slot count from "
            "kmubc; forcing it to zero makes normal RSE KMU slots invalid."
        ),
    ),
]

ATU_HW_FAILURE_TARGETS = [
    HardwareFailureTarget(
        name="ATU_ATUBC_INVALID_REGION_COUNT",
        register_info=registers.ATU_ATUBC,
        on_read=True,
        on_write=False,
        inject_value=ATU_BUILD_CONFIG_INVALID_REGION_COUNT,
        rationale=(
            "ATU driver init derives the supported region count from atubc; "
            "forcing it to one region makes the configured static and dynamic "
            "slot ranges invalid."
        ),
    ),
    HardwareFailureTarget(
        name="ATU_ATUC_ALL_REGIONS_ENABLED",
        register_info=registers.ATU_ATUC,
        on_read=True,
        on_write=False,
        inject_value=ATU_CONFIG_ALL_REGIONS_ENABLED,
        rationale=(
            "Dynamic ATU mapping allocates a free slot from the atuc enable "
            "bitmap; forcing all bits set makes the driver report that no "
            "dynamic slot is available."
        ),
    ),
]

INTCHECKER_HW_FAILURE_TARGETS = [
    HardwareFailureTarget(
        name="INTCHECKER_ICBC_UNSUPPORTED_ZERO_COUNT",
        register_info=registers.INTCHECKER_ICBC,
        on_read=True,
        on_write=False,
        inject_value=INTCHECKER_BUILD_CONFIG_UNSUPPORTED,
        rationale=(
            "Integrity checker zero-count checks validate mode support by "
            "reading icbc; forcing the build configuration to zero makes the "
            "ROM treat zero-count mode as unsupported."
        ),
    ),
    HardwareFailureTarget(
        name="INTCHECKER_ICIS_OPERATION_ERROR",
        register_info=registers.INTCHECKER_ICIS,
        on_read=True,
        on_write=False,
        inject_value=INTCHECKER_INTERRUPT_STATUS_ERROR,
        rationale=(
            "Integrity checker operations poll icis and treat status bits "
            "outside the expected done or comparison-failure bits as operation "
            "failures."
        ),
        injections_per_run=2,
    ),
]

HW_FAILURE_TARGETS = [
    *LCM_HW_FAILURE_TARGETS,
    *KMU_HW_FAILURE_TARGETS,
    *ATU_HW_FAILURE_TARGETS,
    *INTCHECKER_HW_FAILURE_TARGETS,
]

_generated_tests_added: set[str] = set()


def _is_hw_failure_lcs(lcs_state: framework.LCSState) -> bool:
    return (
        lcs_state.lcs == framework.LCS.LCM_LCS_SE
        and lcs_state.tp_mode == framework.TP_MODE.LCM_TP_MODE_TCI
    )


def _suite_execution_setup(_execution_context):
    return test_passed()


def _breakpoint_matches(hit_breakpoint, expected_breakpoint) -> bool:
    if hit_breakpoint is expected_breakpoint:
        return True

    for attr in ("number", "id", "bpt_id"):
        if not hasattr(hit_breakpoint, attr) or not hasattr(expected_breakpoint, attr):
            continue
        if getattr(hit_breakpoint, attr) == getattr(expected_breakpoint, attr):
            return True

    if hasattr(hit_breakpoint, "address") and hasattr(expected_breakpoint, "address"):
        return hit_breakpoint.address == expected_breakpoint.address

    return hit_breakpoint == expected_breakpoint


def _any_breakpoint_matches(hit_breakpoints, expected_breakpoint) -> bool:
    return any(_breakpoint_matches(hit, expected_breakpoint) for hit in hit_breakpoints)


def _remove_breakpoints(probe, breakpoints):
    for breakpoint in breakpoints:
        if breakpoint is None:
            continue
        try:
            probe.remove_breakpoint(breakpoint)
        except Exception:
            pass


def _add_terminal_breakpoints():
    terminal_functions = (
        execution_helpers.idle_functions
        + execution_helpers.error_functions
        + [
            execution_helpers.FunctionDefinition(
                "bl1_main",
                "rse_bl1_main_initiate_recovery_mode",
            ),
        ]
    )

    return [
        execution_helpers.add_breakpoint_from_func_name(function)
        for function in terminal_functions
    ]


def _add_rom_exit_breakpoint():
    return execution_helpers.add_breakpoint_from_func_name(ROM_EXIT_FUNCTION)


def _register_watchpoint(probe, target: HardwareFailureTarget):
    return probe.memory_watchpoint(
        target.register_info.address,
        target.register_info.size,
        on_read=target.on_read,
        on_write=target.on_write,
    )


def _is_pre_access_replay_supported(target: HardwareFailureTarget):
    return target.on_read and not target.on_write


def _record_access_pc(target: HardwareFailureTarget, hit_pc: int | None):
    if hit_pc is None or not _is_pre_access_replay_supported(target):
        return None

    return hit_pc - READ_WATCHPOINT_PC_ADVANCE_BYTES


def _format_short_backtrace(backtrace: tuple[str, ...]) -> str:
    if not backtrace:
        return "Hit path: unavailable"

    return "Hit path: " + " <- ".join(
        _select_backtrace_frame(frame) for frame in backtrace
    )


def _select_backtrace_frame(frame: str) -> str:
    candidates = frame.split(" or ")
    for preferred_axf in ROM_AXF_NAMES:
        for candidate in candidates:
            if candidate.startswith(f"{preferred_axf}:"):
                return candidate

    return candidates[0]


def _make_access(hit_index: int, record: HardwareFailureHitRecord):
    return HardwareFailureAccess(
        hit_index=hit_index,
        access_pc=record.access_pc,
        access_occurrence=record.access_occurrence,
        backtrace=record.backtrace,
    )


def _iter_target_accesses(
    target_records: list[HardwareFailureHitRecord],
):
    for hit_index, record in enumerate(target_records, start=1):
        if not record.is_rom_hit:
            continue

        yield _make_access(hit_index, record)


def _select_injection_accesses(
    target: HardwareFailureTarget,
    accesses: tuple[HardwareFailureAccess, ...],
    start_index: int,
) -> tuple[HardwareFailureAccess, ...]:
    selected_accesses = [accesses[start_index]]
    selected_access_indices = [start_index]
    selected_access_pcs = {accesses[start_index].access_pc}

    for access_index, access in enumerate(accesses[start_index + 1:],
                                          start=start_index + 1):
        if len(selected_accesses) >= target.injections_per_run:
            break

        if access.access_pc in selected_access_pcs:
            continue

        if access.access_occurrence is None:
            replay_access = access
        else:
            previous_access_index = selected_access_indices[-1]
            previous_occurrences = sum(
                1 for previous_access in accesses[:previous_access_index + 1]
                if previous_access.access_pc == access.access_pc
            )
            replay_access = replace(
                access,
                access_occurrence=(
                    access.access_occurrence - previous_occurrences
                ),
            )

        selected_accesses.append(replay_access)
        selected_access_indices.append(access_index)
        selected_access_pcs.add(access.access_pc)

    if len(selected_accesses) != target.injections_per_run:
        return ()

    return tuple(selected_accesses)


def _discover_hw_failure_hits(
    _test_state: framework.TestState,
    enabled_targets: list[HardwareFailureTarget],
    discovery_test_id: str,
):
    global _generated_tests_added

    if discovery_test_id in _generated_tests_added:
        return test_passed("Hardware failure tests were already generated")

    probe = framework.get_probe()
    watchpoints = {}
    skipped_targets = []
    terminal_breakpoints = []
    rom_exit_breakpoint = None

    for target in enabled_targets:
        try:
            watchpoints[target] = _register_watchpoint(probe, target)
        except Exception as exc:
            skipped_targets.append(
                f"{target.name}: watchpoint unsupported ({exc})")

    if not watchpoints:
        return framework.TestResult(
            framework.Result.TEST_SKIPPED,
            "No hardware failure watchpoints could be installed: "
            + "; ".join(skipped_targets),
        )

    hit_records = {target: [] for target in watchpoints}
    terminal_breakpoints = _add_terminal_breakpoints()
    rom_exit_breakpoint = _add_rom_exit_breakpoint()
    rom_exited = rom_exit_breakpoint is None

    try:
        while True:
            hit_breakpoints = execution_helpers.resume_execution(
                block_until_breakpoint=True)

            for target, watchpoint in watchpoints.items():
                if _any_breakpoint_matches(hit_breakpoints, watchpoint):
                    access_pc = None
                    access_occurrence = None
                    hit_pc = execution_helpers.read_program_counter()
                    backtrace = tuple(
                        frame for frame in execution_helpers.backtrace()
                        if frame is not None
                    )
                    access_pc = _record_access_pc(target, hit_pc)
                    if access_pc is not None:
                        access_occurrence = (
                            sum(
                                1 for record in hit_records[target]
                                if record.access_pc == access_pc
                            )
                            + 1
                        )
                    hit_records[target].append(
                        HardwareFailureHitRecord(
                            access_pc=access_pc,
                            access_occurrence=access_occurrence,
                            is_rom_hit=not rom_exited,
                            backtrace=backtrace,
                        )
                    )

            if (
                rom_exit_breakpoint is not None
                and _any_breakpoint_matches(hit_breakpoints, rom_exit_breakpoint)
            ):
                rom_exited = True

            if any(
                breakpoint is not None
                and _any_breakpoint_matches(hit_breakpoints, breakpoint)
                for breakpoint in terminal_breakpoints
            ):
                break
    finally:
        _remove_breakpoints(
            probe,
            list(watchpoints.values())
            + terminal_breakpoints
            + [rom_exit_breakpoint],
        )

    generated_tests = []
    for target in enabled_targets:
        target_records = hit_records.get(target, [])
        target_accesses = tuple(_iter_target_accesses(target_records))

        for access_index, _access in enumerate(target_accesses):
            injection_accesses = _select_injection_accesses(
                target,
                target_accesses,
                access_index,
            )
            if not injection_accesses:
                continue

            generated_tests.append(
                _make_generated_test(
                    target,
                    injection_accesses,
                    discovery_test_id,
                )
            )

    if generated_tests:
        framework.add_tests_to_current_suite(*generated_tests)
        _generated_tests_added.add(discovery_test_id)

    hit_counts = {target: len(records)
                  for target, records in hit_records.items()}
    message = (
        f"Generated {len(generated_tests)} hardware failure tests from "
        f"{sum(hit_counts.values())} watched register hits"
    )
    if hit_counts:
        message += "; observed hits: " + ", ".join(
            f"{target.name}={hit_counts[target]}" for target in enabled_targets
            if target in hit_counts
        )
        message += "; ROM hits: " + ", ".join(
            f"{target.name}={
                sum(1 for record in hit_records[target] if record.is_rom_hit)}"
            for target in enabled_targets
            if target in hit_records
        )
    if skipped_targets:
        message += "; skipped targets: " + "; ".join(skipped_targets)

    return test_passed(message)


def _advance_to_pre_access_hit(
    probe,
    target: HardwareFailureTarget,
    access: HardwareFailureAccess,
    terminal_breakpoints=(),
):
    if access.access_pc is None or access.access_occurrence is None:
        return framework.TestResult(
            framework.Result.TEST_SKIPPED,
            f"{target.name}: no access PC recorded for hit {access.hit_index}",
        )

    breakpoint = None
    observed_hits = 0
    try:
        breakpoint = probe.breakpoint(access.access_pc)
        while observed_hits < access.access_occurrence:
            hit_breakpoints = execution_helpers.resume_execution(
                block_until_breakpoint=True)
            if any(
                terminal_breakpoint is not None
                and _any_breakpoint_matches(hit_breakpoints, terminal_breakpoint)
                for terminal_breakpoint in terminal_breakpoints
            ):
                return HardwareFailureAdvanceResult.TERMINAL_HIT

            if _any_breakpoint_matches(hit_breakpoints, breakpoint):
                observed_hits += 1
    finally:
        _remove_breakpoints(probe, [breakpoint])

    return HardwareFailureAdvanceResult.ACCESS_HIT


def _advance_to_post_access_hit(probe, hit: HardwareFailureHit):
    watchpoint = None

    try:
        watchpoint = _register_watchpoint(probe, hit.target)
    except Exception as exc:
        return framework.TestResult(
            framework.Result.TEST_SKIPPED,
            f"{hit.target.name}: watchpoint unsupported ({exc})",
        )

    observed_hits = 0
    try:
        while observed_hits < hit.hit_index:
            hit_breakpoints = execution_helpers.resume_execution(
                block_until_breakpoint=True)
            if _any_breakpoint_matches(hit_breakpoints, watchpoint):
                observed_hits += 1
    finally:
        _remove_breakpoints(probe, [watchpoint])

    return None


def _write_hw_failure_register(probe, target: HardwareFailureTarget):
    try:
        probe.write_register_no_verify(
            target.register_info.component,
            target.register_info.name,
            target.inject_value,
        )
    except Exception as exc:
        return framework.TestResult(
            framework.Result.TEST_SKIPPED,
            f"{target.name}: injection unsupported ({exc})",
        )

    return None


def _inject_hw_failure(hit: HardwareFailureHit):
    probe = framework.get_probe()

    if _is_pre_access_replay_supported(hit.target):
        terminal_breakpoints = _add_terminal_breakpoints()
        try:
            for access_index, access in enumerate(hit.accesses):
                result = _advance_to_pre_access_hit(
                    probe,
                    hit.target,
                    access,
                    terminal_breakpoints if access_index > 0 else (),
                )
                if isinstance(result, framework.TestResult):
                    return result
                if result == HardwareFailureAdvanceResult.TERMINAL_HIT:
                    break

                result = _write_hw_failure_register(probe, hit.target)
                if result is not None:
                    return result
        finally:
            _remove_breakpoints(probe, terminal_breakpoints)
    else:
        result = _advance_to_post_access_hit(probe, hit)
        if result is not None:
            return result

        result = _write_hw_failure_register(probe, hit.target)
        if result is not None:
            return result

    execution_helpers.run_until_error_state()
    injected_hits = ", ".join(str(access.hit_index)
                              for access in hit.accesses)
    return test_passed(
        f"Injected {hit.target.name} hit(s) {
            injected_hits}: {hit.target.rationale}"
    )


def _make_generated_test(
    target: HardwareFailureTarget,
    accesses: tuple[HardwareFailureAccess, ...],
    discovery_test_id: str,
) -> framework.Test:
    hit = HardwareFailureHit(target, accesses)
    backtrace = accesses[0].backtrace

    return framework.Test(
        id=f"{GENERATED_TEST_ID_PREFIX}{target.name}_{hit.hit_index:04d}",
        name=f"Inject {target.name} hardware failure at hit {hit.hit_index}",
        desc=f"{target.rationale} {_format_short_backtrace(backtrace)}",
        is_lcs_state_valid=_is_hw_failure_lcs,
        companion_function=lambda _test_state, hit=hit: _inject_hw_failure(
            hit),
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=4),
        generated_test_id_prefixes=(discovery_test_id,),
    )


def _is_requested_test_id(test_id: str, _state: framework.BeforeState):
    args = framework.get_args()
    if args is None or args.test_id is None:
        return False, "Disabled unless requested by test ID"

    return test_id in args.test_id, "Disabled unless requested by test ID"


HW_FAILURE_TESTS = [
    framework.Test(
        id="RSE_TEST_HW_FAILURE_ALL_0001",
        name="Discover hardware failure injection points",
        is_lcs_state_valid=_is_hw_failure_lcs,
        companion_function=lambda test_state: _discover_hw_failure_hits(
            test_state, HW_FAILURE_TARGETS, "RSE_TEST_HW_FAILURE_ALL_0001"
        ),
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=4),
        generated_test_id_prefixes=(GENERATED_TEST_ID_PREFIX,),
    ),
    framework.Test(
        id="RSE_TEST_HW_FAILURE_LCM_0001",
        name="Discover LCM hardware failure injection points",
        is_lcs_state_valid=_is_hw_failure_lcs,
        is_enabled=lambda state: _is_requested_test_id(
            "RSE_TEST_HW_FAILURE_LCM_0001", state),
        companion_function=lambda test_state: _discover_hw_failure_hits(
            test_state, LCM_HW_FAILURE_TARGETS, "RSE_TEST_HW_FAILURE_LCM_0001"
        ),
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=4),
        generated_test_id_prefixes=(GENERATED_TEST_ID_PREFIX,),
    ),
    framework.Test(
        id="RSE_TEST_HW_FAILURE_KMU_0001",
        name="Discover KMU hardware failure injection points",
        is_lcs_state_valid=_is_hw_failure_lcs,
        is_enabled=lambda state: _is_requested_test_id(
            "RSE_TEST_HW_FAILURE_KMU_0001", state),
        companion_function=lambda test_state: _discover_hw_failure_hits(
            test_state, KMU_HW_FAILURE_TARGETS, "RSE_TEST_HW_FAILURE_KMU_0001"
        ),
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=4),
        generated_test_id_prefixes=(GENERATED_TEST_ID_PREFIX,),
    ),
    framework.Test(
        id="RSE_TEST_HW_FAILURE_ATU_0001",
        name="Discover ATU hardware failure injection points",
        is_lcs_state_valid=_is_hw_failure_lcs,
        is_enabled=lambda state: _is_requested_test_id(
            "RSE_TEST_HW_FAILURE_ATU_0001", state),
        companion_function=lambda test_state: _discover_hw_failure_hits(
            test_state, ATU_HW_FAILURE_TARGETS, "RSE_TEST_HW_FAILURE_ATU_0001"
        ),
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=4),
        generated_test_id_prefixes=(GENERATED_TEST_ID_PREFIX,),
    ),
    framework.Test(
        id="RSE_TEST_HW_FAILURE_INTCHECKER_0001",
        name="Discover integrity checker hardware failure injection points",
        is_lcs_state_valid=_is_hw_failure_lcs,
        is_enabled=lambda state: _is_requested_test_id(
            "RSE_TEST_HW_FAILURE_INTCHECKER_0001", state),
        companion_function=lambda test_state: _discover_hw_failure_hits(
            test_state, INTCHECKER_HW_FAILURE_TARGETS,
            "RSE_TEST_HW_FAILURE_INTCHECKER_0001"
        ),
        reset_on_success=True,
        reset_on_failure=True,
        timeout=timedelta(minutes=4),
        generated_test_id_prefixes=(GENERATED_TEST_ID_PREFIX,),
    ),
]


HW_FAILURE_SUITES = [
    framework.TestSuite(
        name="Hardware Failure",
        tests=HW_FAILURE_TESTS,
        suite_execution_setup=_suite_execution_setup,
    ),
]


def get_suites(test_names: list[str] | None = None):
    available_tests = {test.id for test in HW_FAILURE_TESTS}

    if not test_names:
        return [
            replace(test_suite, tests=list(test_suite.tests))
            for test_suite in HW_FAILURE_SUITES
        ]

    unknown_tests = set(test_names) - available_tests
    if unknown_tests:
        raise ValueError(f"Unknown hardware failure tests: {
                         ', '.join(sorted(unknown_tests))}")

    return [
        replace(
            test_suite,
            tests=[test for test in test_suite.tests if test.id in test_names],
        )
        for test_suite in HW_FAILURE_SUITES
        if any(test.id in test_names for test in test_suite.tests)
    ]


def add_tests_to_suite():
    for test_suite in get_suites():
        framework.add_test_suite(test_suite)


if __name__ == "__main__":
    add_tests_to_suite()
    sys.exit(framework.main(True))
