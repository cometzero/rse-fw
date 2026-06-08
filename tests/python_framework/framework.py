#!/usr/bin/python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

import logging
import os
import signal
import re
import copy
import json
import secrets
import hashlib
import sys
from random import Random

from dataclasses import dataclass, field
from typing import Callable, TypeVar
from rse.otp_config import OTP_config
from rse.provisioning_config import Provisioning_config
from rse.provisioning_message_config import Provisioning_message_config
import test_framework.flash_image as flash_image_helpers
import test_framework.axf as axf_helpers
import test_framework.probe as probe_module
import test_framework.execution as execution
import test_framework.registers as registers
from . import synthetic_states
from enum import Enum, IntEnum
from tfm_tools import c_include
from tfm_tools.c_macro import C_macro
from tfm_tools.arg_utils import (
    arg_type_bool,
    arg_type_bytes,
    arg_type_elf_section,
    arg_type_input_filepath,
)
from datetime import timedelta, datetime
import time
import test_framework.helpers.execution as execution_helpers
from test_framework.helpers import (
    ansi_colors,
    error_codes as error_code_helpers,
    known_issues as known_issue_helpers,
    otp as otp_helpers,
    persistent_data as persistent_data_helpers,
    provisioning as provisioning_helpers,
)
from test_framework.lcs import LCSState, LCS, TP_MODE, invalid_lcs_states


# Hardcoded FVP default for the LCM OTP_MASK_VAL parameter.
DEFAULT_OTP_KEY_MASK = (
    "0x3aaf46ac792c53b0ffd80fe92129f0e8d80a9048799c5498"
    "c19f1a1ce7ddf5b20e2cc8f9456cf4ade2fe1d486d0d9f393"
    "0bdc549e6031a4f2a9b0ea6b9ff2403282402980ffa37fd7966"
    "2d24a1049cf8d6c290b751c7994ee9404f7fc8816a4f66f1091"
    "489e30ea27cf3b7ab165223a829ea39e4428056163908489bf6"
    "27c267a8e68c700575e823c8154513a9266d7522fd796ba2dd6"
    "f3fa0b0b533240bcd19aea8677ac86ccac5707b0c9b3439b729"
    "4fca708cff9b7b07257fe796e8185726"
)


def _first_existing_path(*candidates: str) -> str:
    for candidate in candidates:
        if os.path.exists(candidate):
            return candidate
    return candidates[0]


def _default_provisioning_blob_path(build_dir: str, blob_kind: str) -> str:
    provisioning_dir = os.path.join(build_dir, "bin", "provisioning")
    return _first_existing_path(
        os.path.join(provisioning_dir, f"{
                     blob_kind}_provisioning_message.bin"),
        os.path.join(provisioning_dir, f"{
                     blob_kind}_provisioning_0_message.bin"),
    )


def _default_axf_path(build_dir: str, axf_name: str) -> str:
    filename = axf_name if axf_name.endswith(".axf") else f"{axf_name}.axf"
    return _first_existing_path(
        os.path.join(build_dir, "bin", filename),
        os.path.join(build_dir, "build-spe", "bin", filename),
        os.path.join(build_dir, "build_test", "bin", filename),
        os.path.join(build_dir, "api_ns", "bin", filename),
    )


def _default_provisioning_axf_path(build_dir: str, axf_name: str) -> str:
    filename = axf_name if axf_name.endswith(".axf") else f"{axf_name}.axf"
    return _first_existing_path(
        os.path.join(
            build_dir,
            "build-spe",
            "platform",
            "target",
            "common",
            "common",
            "provisioning",
            "bundle",
            "bin",
            filename,
        ),
    )


class Result(Enum):
    TEST_PASSED = "Passed"
    TEST_FAILED = "Failed"
    TEST_SKIPPED = "Skipped"
    TEST_KNOWN_ISSUE = "Known Issue"
    TEST_KNOWN_ISSUE_NOT_OBSERVED = "Known Issue Not Observed"


BeforeState = execution.BeforeState
AfterState = execution.AfterState


@dataclass
class TestResult:
    result: Result
    message: str


TestStateT = TypeVar("TestStateT", bound="TestState")


@dataclass(kw_only=True)
class TestState:
    after_state_lcs: LCS | None = None
    after_state_tp_mode: TP_MODE | None = None
    config: object | None = None

    @classmethod
    def from_before_state(
        cls: type[TestStateT],
        state: BeforeState,
        **kwargs,
    ) -> TestStateT:
        kwargs.setdefault("after_state_lcs", state.lcs)
        kwargs.setdefault("after_state_tp_mode", state.tp_mode)
        kwargs.setdefault("config", state.config)
        return cls(
            **kwargs,
        )


class TestAssertionError(AssertionError):
    def __init__(self, result: TestResult):
        super().__init__(result.message)
        self.result = result


class TestTimeoutError(TimeoutError):
    pass


LCSStatePredicate = Callable[[LCSState], bool]
TestEnabledPredicate = Callable[[BeforeState], tuple[bool, str]]
KnownIssuePredicate = Callable[[BeforeState], tuple[bool, str]]
StateSetupFunction = Callable[[BeforeState],
                              BeforeState | tuple[BeforeState, TestState]]
FuzzStateSetupFunction = Callable[[BeforeState, Random],
                                  BeforeState | tuple[BeforeState, TestState]]
CompanionFunction = Callable[[TestState], TestResult]
ValidateFinalStateFunction = Callable[[TestState, AfterState], TestResult]
SuiteExecutionSetupFunction = Callable[[
    execution.ExecutionContext], TestResult | None]


def _default_is_lcs_state_valid(_: LCSState) -> bool:
    return True


def _default_state_setup(state: BeforeState) -> BeforeState:
    return state


def _is_enablement_condition_met(condition: str, state: BeforeState) -> bool:
    config = getattr(state, "config", None)
    otp_state = getattr(state, "otp_state", None)
    otp_defines = getattr(otp_state, "defines", None)

    define_sources = [source for source in (config, otp_defines) if source is not None]
    return any(
        any(hasattr(source, flag.strip()) for source in define_sources)
        for flag in condition.split(" or ")
    )


def _check_enablement_flags(
    enablement_flags: list[str],
    state: BeforeState,
) -> tuple[bool, str]:
    missing_flags = [
        flag
        for flag in enablement_flags
        if not _is_enablement_condition_met(flag, state)
    ]
    if missing_flags:
        return False, "Required config flag(s) not enabled: " + ", ".join(missing_flags)

    return True, ""


def _default_has_known_issue(state: BeforeState) -> tuple[bool, str]:
    return known_issue_helpers.has_known_issue(state)


def _clone_before_state(state: BeforeState) -> BeforeState:
    return copy.deepcopy(state)


def _soc_id_area(otp_state):
    if hasattr(otp_state.defines, "RSE_OTP_HAS_SOC_AREA"):
        return otp_state.soc.soc_id_area
    if hasattr(otp_state.header, "soc_id_area"):
        return otp_state.header.soc_id_area
    return otp_state.soc.soc_id_area


def _simulate_dma_ics_dcsu_reg_copies(state: BeforeState):
    probe = get_probe()
    if probe is None:
        return

    if not hasattr(state.config, "RSE_ENABLE_CHIP_OUTPUT_DATA"):
        return

    family_id = _soc_id_area(state.otp_state).family_id.to_bytes()
    if not any(family_id):
        return

    family_id_value = int.from_bytes(family_id, "little")
    address = registers.DCSU_SOC_FAMILY_ID.address

    try:
        probe.write_memory(address, family_id_value.to_bytes(4, "little"))
    except Exception as err:
        raise RuntimeError(
            "Unable to simulate DMA-ICS DCSU register copies for "
            f"SoC family ID at 0x{address:08x}: {err}"
        ) from err

    logging.info(
        "Simulated DMA-ICS DCSU register copy for SoC family ID at 0x%08x "
        "with value 0x%08x",
        address,
        family_id_value,
    )


def arg_type_timedelta(arg: str) -> timedelta:
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([smhdSMHD]?)\s*", arg)
    if match is None:
        raise ValueError(f"Invalid duration '{
                         arg}', expected formats like 30s or 1m")

    value = float(match.group(1))
    unit = match.group(2).lower() or "s"
    scale = {
        "s": 1,
        "m": 60,
        "h": 60 * 60,
        "d": 24 * 60 * 60,
    }[unit]
    return timedelta(seconds=value * scale)


def arg_type_otp_key_mask(arg: str) -> bytes:
    hex_digits = arg.strip()
    if hex_digits.startswith("0x"):
        hex_digits = hex_digits[2:]

    if len(hex_digits) != 384:
        raise ValueError("OTP key mask must be a 1536-bit hex value")

    try:
        return int(hex_digits, 16).to_bytes(192, "little")
    except ValueError as exc:
        raise ValueError("OTP key mask must be valid hex") from exc


def _resolve_timeout(timeout: timedelta | Callable[[], timedelta]) -> timedelta:
    resolved_timeout = timeout() if callable(timeout) else timeout
    if not isinstance(resolved_timeout, timedelta):
        raise TypeError(
            f"Expected timeout to resolve to timedelta, got {type(resolved_timeout).__name__}")
    return resolved_timeout


_UART_FAILURE_PATTERN = re.compile(r"\bFAIL(?:ED|URE|S)?\b", re.IGNORECASE)
_MAX_UART_FAILURE_LINES = 5


def default_companion_function(_test_state: TestState) -> TestResult:
    execution_helpers.run_until_idle_state()
    return TestResult(Result.TEST_PASSED, "Reached idle state")


def _find_uart_failure_lines(after_state: AfterState) -> list[str]:
    matches = []
    for uart_name, output in sorted(after_state.uart_output.items()):
        for line_number, line in enumerate(output.splitlines(), start=1):
            if _UART_FAILURE_PATTERN.search(line):
                matches.append(f"{uart_name}:{line_number}: {line.strip()}")
                if len(matches) >= _MAX_UART_FAILURE_LINES:
                    return matches

    return matches


def default_validate_final_state(test_state: TestState, after_state: AfterState) -> TestResult:
    if test_state.after_state_lcs is None or test_state.after_state_tp_mode is None:
        return TestResult(
            Result.TEST_FAILED,
            "Test state did not define the expected after-state LCS/TP mode",
        )

    if not otp_helpers.is_otp_valid_for_state(
        after_state.otp_state,
        test_state.after_state_lcs,
        test_state.after_state_tp_mode,
        test_state.config,
    ):
        otp_errors = otp_helpers.describe_otp_state_validation_errors(
            after_state.otp_state,
            test_state.after_state_lcs,
            test_state.after_state_tp_mode,
            test_state.config,
        )
        return TestResult(
            Result.TEST_FAILED,
            "OTP state did not match the expected after state "
            f"{test_state.after_state_lcs.name}/{test_state.after_state_tp_mode.name}:{otp_errors}",
        )

    uart_failures = _find_uart_failure_lines(after_state)
    if uart_failures:
        return TestResult(
            Result.TEST_FAILED,
            "UART output contained failure markers:\n" +
            "\n".join(uart_failures),
        )

    return TestResult(Result.TEST_PASSED, "")


@dataclass
class Test:
    id: str | None = None
    name: str = ""
    desc: str | None = None
    is_lcs_state_valid: LCSStatePredicate = _default_is_lcs_state_valid
    enablement_flags: list[str] = field(default_factory=list)
    is_enabled: TestEnabledPredicate | None = None
    has_known_issue: KnownIssuePredicate = _default_has_known_issue
    state_setup: StateSetupFunction = _default_state_setup
    companion_function: CompanionFunction | None = default_companion_function
    validate_final_state: ValidateFinalStateFunction | None = default_validate_final_state
    reset_on_success: bool = False
    reset_on_failure: bool = True
    timeout: timedelta | Callable[[], timedelta] = field(
        default_factory=lambda: timedelta(seconds=5))
    generated_test_id_prefixes: tuple[str, ...] = ()

    def check_is_enabled(self, state: BeforeState) -> tuple[bool, str]:
        enabled, disabled_reason = _check_enablement_flags(self.enablement_flags, state)
        if not enabled:
            return enabled, disabled_reason

        if self.is_enabled is None:
            return True, ""

        return self.is_enabled(state)


def _default_fuzz_state_setup(state: BeforeState, _rng: Random) -> BeforeState:
    return state


def _default_suite_execution_setup(execution_state: execution.ExecutionContext) -> TestResult:
    execution_helpers.resume_execution()
    return TestResult(Result.TEST_PASSED, "")


@dataclass
class FuzzTest(Test):
    state_setup: FuzzStateSetupFunction = _default_fuzz_state_setup


@dataclass
class TestSuite:
    name: str
    tests: list[Test] = field(default_factory=list)
    suite_execution_setup: SuiteExecutionSetupFunction | None = _default_suite_execution_setup
    teardown_function: Callable[[], TestResult | None] | None = None
    suite_execution_setup_timeout: timedelta = field(
        default_factory=lambda: timedelta(seconds=5))
    teardown_timeout: timedelta = field(
        default_factory=lambda: timedelta(seconds=5))


default_test_suite = TestSuite(name="Default")
testsuites: list[TestSuite] = [default_test_suite]
current_test_suite: TestSuite | None = None


def add_tests_to_suite(*tests: Test):
    default_test_suite.tests.extend(tests)


def add_test_suite(test_suite: TestSuite):
    testsuites.append(test_suite)


def add_tests_to_current_suite(*tests: Test):
    if current_test_suite is None:
        raise RuntimeError("No test suite is currently executing")

    current_test_suite.tests.extend(tests)


def _suite_id_component(name: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "_", name.upper()).strip("_")


def _assign_test_ids():
    for test_suite in testsuites:
        suite_component = _suite_id_component(test_suite.name)
        for index, test in enumerate(test_suite.tests, start=1):
            if test.id is None:
                test.id = f"RSE_TEST_{suite_component}_{index:04d}"


def _validate_test_ids():
    seen_ids = {}
    for test_suite in testsuites:
        for test in test_suite.tests:
            if test.id is None:
                raise ValueError(
                    f"Test '{_get_test_name(test)}' in suite '{test_suite.name}' has no test ID")

            previous_suite = seen_ids.get(test.id)
            if previous_suite is not None:
                raise ValueError(
                    "Duplicate test ID '{}' in suites '{}' and '{}'".format(
                        test.id,
                        previous_suite,
                        test_suite.name,
                    )
                )
            seen_ids[test.id] = test_suite.name


def get_probe():
    return probe_module.get_probe()


def get_args():
    return parsed_args


start_states: dict[LCSState, BeforeState] = {
}
parsed_args = None

script_description = """
"""

_test_timeout_tick_interval = timedelta(seconds=2)


def has_companion_function(test: Test) -> bool:
    return test.companion_function is not None


def _transform_known_issue_result(
    result: TestResult,
    has_known_issue: bool,
    known_issue_message: str,
) -> TestResult:
    if not has_known_issue:
        return result

    if result.result == Result.TEST_PASSED:
        message = known_issue_message
        if result.message:
            message += f"; test unexpectedly passed: {result.message}"
        return TestResult(Result.TEST_KNOWN_ISSUE_NOT_OBSERVED, message)

    if result.result == Result.TEST_FAILED:
        message = known_issue_message
        if result.message:
            message += f"; observed result: {result.message}"
        return TestResult(Result.TEST_KNOWN_ISSUE, message)

    return result


def _arm_test_timeout(timeout: timedelta, track_probe_execution: bool = True):
    previous_handler = signal.getsignal(signal.SIGALRM)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, 0)
    timeout_remaining = timeout
    last_timeout_tick = datetime.now()
    if track_probe_execution:
        probe = get_probe()
        was_executing_on_last_timeout_tick = None if probe is None else probe.is_executing()
    else:
        was_executing_on_last_timeout_tick = True

    def _handle_timeout(signum, frame):
        nonlocal timeout_remaining
        nonlocal last_timeout_tick
        nonlocal was_executing_on_last_timeout_tick

        now = datetime.now()
        elapsed = now - last_timeout_tick
        if track_probe_execution:
            probe = get_probe()
            is_executing = True if probe is None else probe.is_executing()
        else:
            is_executing = True

        if was_executing_on_last_timeout_tick and is_executing:
            timeout_remaining -= elapsed

        last_timeout_tick = now
        was_executing_on_last_timeout_tick = is_executing

        if timeout_remaining <= timedelta():
            raise TestTimeoutError()

    signal.signal(signal.SIGALRM, _handle_timeout)
    signal.setitimer(
        signal.ITIMER_REAL,
        _test_timeout_tick_interval.total_seconds(),
        _test_timeout_tick_interval.total_seconds(),
    )
    return previous_handler, previous_timer


def _disarm_test_timeout(previous_handler, previous_timer):
    signal.setitimer(signal.ITIMER_REAL, 0)
    signal.signal(signal.SIGALRM, previous_handler)
    if previous_timer != (0.0, 0.0):
        signal.setitimer(signal.ITIMER_REAL,
                         previous_timer[0], previous_timer[1])


def _timeout_test_result(test: Test) -> TestResult:
    return TestResult(Result.TEST_FAILED, f"Timed out after {_resolve_timeout(test.timeout)}")


def _combine_test_results(companion_result: TestResult, validate_result: TestResult) -> TestResult:
    if (
        companion_result.result in (
            Result.TEST_FAILED, Result.TEST_KNOWN_ISSUE_NOT_OBSERVED)
        or validate_result.result in (Result.TEST_FAILED, Result.TEST_KNOWN_ISSUE_NOT_OBSERVED)
    ):
        messages = []
        if companion_result.message:
            messages.append(f"Companion phase: {companion_result.message}")
        if validate_result.message:
            messages.append(
                f"Final-state validation: {validate_result.message}")
        return TestResult(Result.TEST_FAILED, "; ".join(messages))

    if (
        companion_result.result == Result.TEST_SKIPPED
        or validate_result.result == Result.TEST_SKIPPED
    ):
        messages = []
        if companion_result.message:
            messages.append(f"Companion phase: {companion_result.message}")
        if validate_result.message:
            messages.append(
                f"Final-state validation: {validate_result.message}")
        return TestResult(Result.TEST_SKIPPED, "; ".join(messages))

    if (
        companion_result.result == Result.TEST_KNOWN_ISSUE
        or validate_result.result == Result.TEST_KNOWN_ISSUE
    ):
        messages = []
        if companion_result.message:
            messages.append(f"Companion phase: {companion_result.message}")
        if validate_result.message:
            messages.append(
                f"Final-state validation: {validate_result.message}")
        return TestResult(Result.TEST_KNOWN_ISSUE, "; ".join(messages))

    return validate_result if validate_result.message else companion_result


def _run_test_with_timeout(
    test: Test,
    func,
    timeout: timedelta,
    track_probe_execution: bool = True,
):
    previous_handler, previous_timer = _arm_test_timeout(
        timeout, track_probe_execution=track_probe_execution)
    try:
        return func()
    finally:
        _disarm_test_timeout(previous_handler, previous_timer)


def _run_state_setup(
    test: Test,
    base_state: BeforeState,
    rng: Random | None = None,
):
    cloned_state = _clone_before_state(base_state)
    if isinstance(test, FuzzTest):
        if rng is None:
            raise ValueError(
                f"Fuzz test '{_get_test_name(test)}' requires a seeded Random")
        return test.state_setup(cloned_state, rng)

    return test.state_setup(cloned_state)


def _split_state_setup_result(
    test: Test,
    state_setup_result: BeforeState | tuple[BeforeState, TestState],
) -> tuple[BeforeState, TestState | None]:
    expects_test_state = has_companion_function(
        test) or test.validate_final_state is not None

    if isinstance(state_setup_result, tuple):
        if len(state_setup_result) != 2:
            raise ValueError(
                "state_setup() must return BeforeState or (BeforeState, TestState)")

        if state_setup_result[1] is not None and not isinstance(state_setup_result[1], TestState):
            raise TypeError(
                "state_setup() must return a TestState as its second tuple element")

        if not expects_test_state:
            raise ValueError(
                "state_setup() must not return TestState when companion_function is not set")

        return state_setup_result

    if expects_test_state:
        return state_setup_result, TestState.from_before_state(state_setup_result)

    return state_setup_result, None


def _run_validate_final_state(
    validate_final_state: ValidateFinalStateFunction,
    test_state: TestState | None,
    after_state: AfterState,
) -> TestResult:
    if test_state is None:
        raise ValueError("validate_final_state() requires a TestState")

    return validate_final_state(test_state, after_state)


def _run_suite_execution_setup(
    test_suite: TestSuite,
    execution_context: execution.ExecutionContext,
) -> TestResult:
    hook = test_suite.suite_execution_setup
    if hook is None:
        return TestResult(Result.TEST_PASSED, "")

    timeout = test_suite.suite_execution_setup_timeout
    print(ansi_colors.normal(
        f"> Suite execution setup for '{test_suite.name}'"))

    try:
        result = _run_test_with_timeout(
            test_suite, lambda: hook(execution_context), timeout)
    except TestAssertionError as e:
        result = e.result
    except TestTimeoutError:
        result = TestResult(Result.TEST_FAILED,
                            f"Suite execution setup timed out after {timeout}")

    if result is None:
        return TestResult(Result.TEST_PASSED, "")

    if result.result in (Result.TEST_PASSED, Result.TEST_SKIPPED, Result.TEST_KNOWN_ISSUE):
        return result

    message = "Suite execution setup failed"
    if result.message:
        message += f": {result.message}"

    return TestResult(Result.TEST_FAILED, message)


def _run_suite_teardown(test_suite: TestSuite) -> TestResult:
    hook = test_suite.teardown_function
    if hook is None:
        return TestResult(Result.TEST_PASSED, "")

    timeout = test_suite.teardown_timeout
    print(ansi_colors.normal(f"> Teardown test suite '{test_suite.name}'"))

    try:
        result = _run_test_with_timeout(test_suite, hook, timeout)
    except TestAssertionError as e:
        result = e.result
    except TestTimeoutError:
        result = TestResult(Result.TEST_FAILED,
                            f"Test suite teardown timed out after {timeout}")

    if result is None:
        return TestResult(Result.TEST_PASSED, "")

    if result.result in (Result.TEST_PASSED, Result.TEST_SKIPPED, Result.TEST_KNOWN_ISSUE):
        return result

    message = "Test suite teardown failed"
    if result.message:
        message += f": {result.message}"

    return TestResult(Result.TEST_FAILED, message)


def _get_test_name(test: Test) -> str:
    return getattr(test, "name", test.__class__.__name__)


def _get_test_description(test: Test) -> str | None:
    return getattr(test, "desc", None)


def _get_test_id(test: Test) -> str:
    return test.id or _get_test_name(test)


def _get_restart_timeout(timeout: timedelta, current_probe) -> timedelta:
    if current_probe is None:
        return timeout

    return timeout + getattr(current_probe, "setup_time", timedelta())


def _derive_fuzz_test_seed(base_seed: bytes, test: FuzzTest) -> bytes:
    test_identity = _get_test_id(test)
    return hashlib.sha256(base_seed + test_identity.encode("utf-8")).digest()


def _halt_on_assert(args, current_probe, phase: str):
    if not getattr(args, "halt_on_assert", False):
        return

    if current_probe is None:
        logging.warning(
            "Cannot halt on assert during %s without a probe backend", phase)
        return

    try:
        current_probe.halt_execution()
    except Exception:
        logging.exception(
            "Failed to halt target after test assertion during %s", phase)
        return

    print(ansi_colors.red(f"  Target halted due to test failure ({phase})."))

    if getattr(args, "gdb", False):
        gdb_port = os.environ.get("GDB_PORT")
        if gdb_port:
            print(ansi_colors.yellow(f"  GDB server: 127.0.0.1:{gdb_port}"))
            print(ansi_colors.yellow(
                f"  Inside gdb: target extended-remote 127.0.0.1:{gdb_port}"))
        else:
            print(ansi_colors.yellow(
                "  GDB mode is enabled. Use the GDB port printed by scripts/gdb.sh."))

    if hasattr(args, "iris_host") and hasattr(args, "iris_port"):
        iris_port = args.iris_port
        if iris_port == 0 and hasattr(current_probe, "iris_port"):
            iris_port = current_probe.iris_port
        print(ansi_colors.yellow(f"  IRIS server: {
              args.iris_host}:{iris_port}"))
        print(ansi_colors.yellow("  Attach with Arm DS or another IRIS client."))

    print(ansi_colors.yellow(
        "  Press Ctrl-C in this shell to clean up the halted run."))
    while True:
        try:
            signal.pause()
        except KeyboardInterrupt:
            print(ansi_colors.normal("  Cleaning up halted framework run."))
            return


def _log_test_start(test: Test):
    message = f"> Executing '{_get_test_name(test)}' ({_get_test_id(test)})"
    description = _get_test_description(test)
    if description:
        message += f"\n  Description: '{description}'"
    print(ansi_colors.normal(message))


def _log_fuzz_iteration(test: FuzzTest, iteration: int, elapsed_seconds: float, budget: timedelta):
    used = min(elapsed_seconds, budget.total_seconds())
    print(
        ansi_colors.normal(
            f"> Fuzz iteration {iteration} for '{_get_test_name(test)}' "
            f"[{_format_elapsed_time(
                used)}/{_format_elapsed_time(budget.total_seconds())}]"
        )
    )


def _disabled_test_result(base_state: BeforeState, reason: str) -> TestResult:
    if reason:
        return TestResult(Result.TEST_SKIPPED, reason)

    if base_state.lcs is None or base_state.tp_mode is None:
        return TestResult(Result.TEST_SKIPPED, "Disabled for this before state")

    return TestResult(
        Result.TEST_SKIPPED,
        f"Disabled for before state {
            base_state.lcs.name}/{base_state.tp_mode.name}",
    )


def _test_matches_requested_id(test: Test, requested_test_ids: list[str] | None) -> bool:
    if requested_test_ids is None:
        return True

    if test.id in requested_test_ids:
        return True

    return any(
        requested_test_id.startswith(prefix)
        for requested_test_id in requested_test_ids
        for prefix in test.generated_test_id_prefixes
    )


def _collect_available_tests(args) -> dict[str, dict[str, object]]:
    test_entries: dict[str, dict[str, object]] = {}

    for test_suite in testsuites:
        for test in test_suite.tests:
            if not _test_matches_requested_id(test, args.test_id):
                continue

            test_entries[_get_test_id(test)] = {
                "suite_name": test_suite.name,
                "test_name": _get_test_name(test),
                "generated_prefixes": test.generated_test_id_prefixes,
            }

    return test_entries


def _write_json_summary(output_path: str, summary: dict[str, object]) -> None:
    with open(output_path, "w", encoding="utf-8") as summary_file:
        json.dump(summary, summary_file, indent=2)
        summary_file.write("\n")


def _list_available_tests(args) -> int:
    test_entries = _collect_available_tests(args)

    print(ansi_colors.yellow("Available tests defined by the current test script:"))

    if not test_entries:
        print(ansi_colors.red("  No matching tests found."))
        return 1

    for test_id, info in test_entries.items():
        print(ansi_colors.normal(f"  {test_id}: {info['test_name']}"))
        print(ansi_colors.normal(f"    suite: {info['suite_name']}"))

        generated_prefixes = info["generated_prefixes"]
        if generated_prefixes:
            prefixes = ", ".join(generated_prefixes)
            print(ansi_colors.normal(f"    generated prefixes: {prefixes}"))

    print(ansi_colors.green(f"Total unique test IDs: {len(test_entries)}"))
    return 0


def _format_elapsed_time(elapsed_seconds: float) -> str:
    return f"{elapsed_seconds:.2f}s"


def _format_duration(duration: timedelta) -> str:
    total_seconds = duration.total_seconds()
    if total_seconds < 60:
        return _format_elapsed_time(total_seconds)

    whole_seconds = int(total_seconds)
    fractional_seconds = total_seconds - whole_seconds
    days, remainder = divmod(whole_seconds, 24 * 60 * 60)
    hours, remainder = divmod(remainder, 60 * 60)
    minutes, seconds = divmod(remainder, 60)

    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    if seconds or fractional_seconds:
        if fractional_seconds:
            parts.append(f"{seconds + fractional_seconds:.2f}s")
        else:
            parts.append(f"{seconds}s")

    return " ".join(parts)


def _estimated_test_runtime(test: Test, args) -> timedelta:
    if isinstance(test, FuzzTest):
        return args.fuzz_budget

    return _resolve_timeout(test.timeout)


def _iter_initial_scheduled_tests(
    selected_start_states: dict[LCSState, BeforeState],
    args,
):
    for lcs_state in selected_start_states.keys():
        for test_suite in testsuites:
            suite_tests = [
                test for test in test_suite.tests
                if test.is_lcs_state_valid(lcs_state)
                and (args.test_id is None or test.id in args.test_id)
            ]
            if not suite_tests:
                continue

            for test in test_suite.tests:
                if (
                    test.is_lcs_state_valid(lcs_state)
                    and _test_matches_requested_id(test, args.test_id)
                ):
                    yield lcs_state, test_suite, test


def _log_initial_test_plan(selected_start_states: dict[LCSState, BeforeState], args):
    scheduled_tests = list(_iter_initial_scheduled_tests(selected_start_states, args))
    estimated_runtime = sum(
        (_estimated_test_runtime(test, args)
         for _lcs_state, _test_suite, test in scheduled_tests),
        timedelta(),
    )
    lcs_state_count = len(selected_start_states)
    print(ansi_colors.yellow("Test Run Plan:"))
    print(
        ansi_colors.normal(
            f"  {len(scheduled_tests)} test executions scheduled "
            f"across {lcs_state_count} States."
        )
    )
    print(
        ansi_colors.normal(
            "  Estimated runtime from timeouts: "
            f"{_format_duration(estimated_runtime)}"
        )
    )


def _log_test_result(test: Test, result: TestResult, elapsed_seconds: float | None = None):
    test_name = f"{_get_test_name(test)} ({_get_test_id(test)})"
    if result.message:
        match result.result:
            case Result.TEST_PASSED:
                print(ansi_colors.green(f"  {result.message}"))
            case Result.TEST_SKIPPED:
                print(ansi_colors.yellow(f"  {result.message}"))
            case Result.TEST_KNOWN_ISSUE:
                print(ansi_colors.cyan(f"  {result.message}"))
            case Result.TEST_KNOWN_ISSUE_NOT_OBSERVED:
                print(ansi_colors.red(f"  {result.message}"))
            case _:
                print(ansi_colors.red(f"  {result.message}"))

    status_text = {
        Result.TEST_PASSED: "PASSED!",
        Result.TEST_FAILED: "FAILED!",
        Result.TEST_SKIPPED: "SKIPPED!",
        Result.TEST_KNOWN_ISSUE: "KNOWN ISSUE!",
        Result.TEST_KNOWN_ISSUE_NOT_OBSERVED: "KNOWN ISSUE NOT OBSERVED!",
    }[result.result]
    colorize = {
        Result.TEST_PASSED: ansi_colors.green,
        Result.TEST_FAILED: ansi_colors.red,
        Result.TEST_SKIPPED: ansi_colors.yellow,
        Result.TEST_KNOWN_ISSUE: ansi_colors.cyan,
        Result.TEST_KNOWN_ISSUE_NOT_OBSERVED: ansi_colors.red,
    }[result.result]
    elapsed_suffix = ""
    if elapsed_seconds is not None:
        elapsed_suffix = f" [{_format_elapsed_time(elapsed_seconds)}]"
    print(colorize(f"  TEST: {test_name} - {status_text}{elapsed_suffix}"))


def _color_summary_field(text: str, colorize, enabled: bool = True) -> str:
    return colorize(text) if enabled else text


def _log_summary(context: str, total_tests: int, executed_tests: int, passed_tests: int,
                 skipped_tests: int, known_issue_tests: int, failed_tests: int):
    print(ansi_colors.yellow(f"{context}:"))
    print(
        "Test Summary: "
        f"{total_tests} Tests, "
        f"{executed_tests} Executed, "
        f"{ansi_colors.green(f'{passed_tests} Passed')}, "
        f"{_color_summary_field(f'{skipped_tests} Skipped',
                                ansi_colors.yellow, skipped_tests != 0)}, "
        f"{_color_summary_field(f'{known_issue_tests} Known Issue',
                                ansi_colors.cyan, known_issue_tests != 0)}, "
        f"{_color_summary_field(f'{failed_tests} Failed',
                                ansi_colors.red, failed_tests != 0)}."
    )

    if failed_tests != 0:
        result = ansi_colors.red("FAILED")
    elif known_issue_tests != 0:
        result = ansi_colors.cyan("KNOWN ISSUE")
    elif passed_tests == 0 and skipped_tests != 0:
        result = ansi_colors.yellow("SKIPPED")
    else:
        result = ansi_colors.green("PASSED")

    print(f"Test Result: {result}")


def _format_exception_chain(err: Exception) -> list[str]:
    messages: list[str] = []
    current: BaseException | None = err
    seen: set[int] = set()

    while current is not None and id(current) not in seen:
        seen.add(id(current))
        messages.append(f"{type(current).__name__}: {current}")
        if current.__cause__ is not None:
            current = current.__cause__
        elif not current.__suppress_context__ and current.__context__ is not None:
            current = current.__context__
        else:
            current = None

    messages.reverse()
    return messages


def _print_framework_exception(err: Exception):
    print(ansi_colors.red("ERROR: test framework aborted:"))
    for index, line in enumerate(_format_exception_chain(err)):
        prefix = "  " if index == 0 else "    caused by: "
        print(ansi_colors.red(f"{prefix}{line}"))


def _load_otp_config(args) -> OTP_config:
    if args.otp_config_file and os.path.isfile(args.otp_config_file):
        return OTP_config.from_config_file(args.otp_config_file)

    return OTP_config.from_h_file(
        args.rse_otp_layout_h_file,
        args.compile_compiler,
        args.compile_includes,
        args.compile_defines,
    )


def _load_region_defines_config(args) -> C_macro:
    return C_macro.from_h_file(
        args.region_defs_config_h_file,
        args.compile_includes,
        args.compile_defines,
    )


def _load_provisioning_configs(args) -> tuple[Provisioning_message_config, Provisioning_config]:
    provisioning_message_config = Provisioning_message_config.from_h_file(
        args.rse_provisioning_message_h_file,
        args.compile_compiler,
        args.compile_includes,
        args.compile_defines,
    )
    provisioning_config = Provisioning_config.from_h_file(
        args.rse_provisioning_layout_h_file,
        args.rse_rotpk_policy_h_file,
        args.compile_compiler,
        args.compile_includes,
        args.compile_defines,
    )

    return provisioning_message_config, provisioning_config


def _load_persistent_data_state(args, region_defines_config):
    return persistent_data_helpers.create_persistent_data_state(
        args.rse_persistent_data_layout_h_file,
        args.config_tfm_target_h_file,
        args.compile_compiler,
        args.compile_includes,
        args.compile_defines,
        region_defines_config,
    )


def _load_compile_metadata(args) -> tuple[str, list[str], list[str]]:
    compiler = c_include.get_compiler(args.compile_commands_file, "otp_lcm.c")
    includes = c_include.get_includes(args.compile_commands_file, "otp_lcm.c")
    try:
        measurement_includes = c_include.get_includes(
            args.compile_commands_file,
            "tfm_plat_boot_measurement.c",
        )
        includes.extend(
            include
            for include in measurement_includes
            if include not in includes
        )
    except IndexError:
        pass
    defines = [
        define.replace('\\"', '"')
        for define in c_include.get_defines(args.compile_commands_file, "otp_lcm.c")
    ]
    return compiler, includes, defines


def _resolve_header_from_compile_includes(
    compile_commands_file: str,
    header_name: str,
    fallback_path: str,
) -> str:
    if compile_commands_file and os.path.isfile(compile_commands_file):
        try:
            for include_dir in c_include.get_includes(compile_commands_file, "otp_lcm.c"):
                candidate = os.path.join(include_dir, header_name)
                if os.path.isfile(candidate):
                    return candidate
        except (IndexError, FileNotFoundError):
            pass

    return fallback_path


def _build_start_states(
    args,
    default_otp_state: OTP_config,
    persistent_data_state,
    provisioning_message_config: Provisioning_message_config,
    provisioning_config: Provisioning_config,
    region_defines_config: C_macro,
    skip_provisioning: bool = False,
) -> dict[LCSState, BeforeState]:
    return synthetic_states.build_start_states(
        args,
        default_otp_state,
        persistent_data_state,
        provisioning_message_config,
        provisioning_config,
        region_defines_config,
        skip_provisioning,
    )


def _filter_start_states(
    available_start_states: dict[LCSState, BeforeState],
    args,
) -> dict[LCSState, BeforeState]:
    return {
        lcs_state: before_state
        for lcs_state, before_state in available_start_states.items()
        if (args.lcs is None or lcs_state.lcs.name == args.lcs)
        and (args.tp_mode is None or lcs_state.tp_mode.name == args.tp_mode)
    }


def run_test(
    test: Test,
    test_suite: TestSuite,
    base_state: BeforeState,
    execution_context: execution.ExecutionContext | None,
    running_state: BeforeState,
    pending_reset: bool,
    suite_execution_setup_pending: bool,
    args,
    requires_probe: bool,
    current_probe,
    rng: Random | None = None,
) -> tuple[TestResult, execution.ExecutionContext | None, BeforeState, bool, bool]:
    timeout = _resolve_timeout(test.timeout)
    try:
        requested_state, test_state = _split_state_setup_result(
            test,
            _run_test_with_timeout(
                test,
                lambda: _run_state_setup(test, base_state, rng),
                timeout,
                track_probe_execution=False,
            ),
        )
    except TestAssertionError as e:
        _halt_on_assert(args, current_probe, "state setup")
        if execution_context is not None:
            pending_reset = test.reset_on_failure
        return e.result, execution_context, running_state, pending_reset, False
    except TestTimeoutError:
        result = _timeout_test_result(test)
        if execution_context is not None:
            pending_reset = test.reset_on_failure
        return result, execution_context, running_state, pending_reset, False
    crashed_after_state = None
    current_execution_state = None
    timed_out = False
    execution_restarted = False

    if execution_context is not None:
        execution.set_execution_timeout(execution_context, timeout)
        crashed_after_state = execution.poll_execution_ctx(
            execution_context, AfterState)
        if crashed_after_state is None:
            if current_probe is not None:
                current_execution_state = execution.get_current_state(
                    execution_context, AfterState)
            else:
                current_execution_state = running_state

    can_reuse_execution = (
        execution_context is not None
        and crashed_after_state is None
        and requested_state == current_execution_state
    )

    if not can_reuse_execution:
        if execution_context is not None and crashed_after_state is None:
            execution.terminate_execution(execution_context, AfterState)

        execution_context = execution.start_execution(
            test.name,
            requested_state,
            start_paused=test_suite.suite_execution_setup is not None,
            args=args,
            timeout=_get_restart_timeout(timeout, current_probe),
        )
        _simulate_dma_ics_dcsu_reg_copies(requested_state)
        running_state = requested_state
        pending_reset = False
        execution_restarted = True
    elif pending_reset:
        if current_probe and requested_state == current_execution_state:
            try:
                current_probe.trigger_reset(probe_module.ResetType.POR)
                _simulate_dma_ics_dcsu_reg_copies(requested_state)
                execution.set_execution_timeout(
                    execution_context,
                    _get_restart_timeout(timeout, current_probe),
                )
            except NotImplementedError:
                execution.terminate_execution(execution_context, AfterState)
                execution_context = execution.start_execution(
                    test.name,
                    requested_state,
                    start_paused=test_suite.suite_execution_setup is not None,
                    args=args,
                    timeout=_get_restart_timeout(timeout, current_probe),
                )
                _simulate_dma_ics_dcsu_reg_copies(requested_state)
                running_state = requested_state
            execution_restarted = True
        else:
            execution.terminate_execution(execution_context, AfterState)
            execution_context = execution.start_execution(
                test.name,
                requested_state,
                start_paused=test_suite.suite_execution_setup is not None,
                args=args,
                timeout=_get_restart_timeout(timeout, current_probe),
            )
            _simulate_dma_ics_dcsu_reg_copies(requested_state)
            running_state = requested_state
            execution_restarted = True
        pending_reset = False

    if (
        (suite_execution_setup_pending or execution_restarted)
        and test_suite.suite_execution_setup is not None
    ):
        setup_result = _run_suite_execution_setup(
            test_suite, execution_context)
        if setup_result.result != Result.TEST_PASSED:
            if execution_context is not None and current_probe is None:
                execution.terminate_execution(execution_context, AfterState)
                execution_context = None
            return setup_result, execution_context, running_state, pending_reset, False

    if has_companion_function(test):
        try:
            companion_result = _run_test_with_timeout(
                test,
                lambda: test.companion_function(test_state),
                timeout,
            )
        except TestAssertionError as e:
            companion_result = e.result
            _halt_on_assert(args, current_probe, "companion phase")
        except TestTimeoutError:
            companion_result = _timeout_test_result(test)
            timed_out = True

        if timed_out or companion_result.result != Result.TEST_PASSED:
            result = companion_result
        elif test.validate_final_state is not None:
            after_state = execution.get_current_state(
                execution_context, AfterState)
            try:
                validate_result = _run_test_with_timeout(
                    test,
                    lambda: _run_validate_final_state(
                        test.validate_final_state, test_state, after_state),
                    timeout,
                )
            except TestAssertionError as e:
                validate_result = e.result
                _halt_on_assert(args, current_probe, "final-state validation")
            except TestTimeoutError:
                validate_result = _timeout_test_result(test)
                timed_out = True

            result = _combine_test_results(companion_result, validate_result)
        else:
            result = companion_result
    else:
        after_state = execution.wait_for_finish_execution(
            execution_context, AfterState)
        execution_context = None
        if after_state.timed_out:
            result = _timeout_test_result(test)
            timed_out = True
        else:
            try:
                result = _run_validate_final_state(
                    test.validate_final_state, test_state, after_state)
            except TestAssertionError as e:
                result = e.result
                _halt_on_assert(args, current_probe, "final-state validation")

    if timed_out and execution_context is not None and current_probe is None:
        execution.terminate_execution(execution_context, AfterState)
        execution_context = None

    if execution_context is not None:
        if timed_out:
            pending_reset = current_probe is not None
        elif result.result in [Result.TEST_PASSED, Result.TEST_SKIPPED]:
            pending_reset = test.reset_on_success
        elif result.result in [
            Result.TEST_FAILED,
            Result.TEST_KNOWN_ISSUE,
            Result.TEST_KNOWN_ISSUE_NOT_OBSERVED,
        ]:
            pending_reset = test.reset_on_failure
        else:
            pending_reset = False
    else:
        pending_reset = False

    return result, execution_context, running_state, pending_reset, False


def run_fuzz_test(
    test: FuzzTest,
    test_suite: TestSuite,
    base_state: BeforeState,
    execution_context: execution.ExecutionContext | None,
    running_state: BeforeState,
    pending_reset: bool,
    suite_execution_setup_pending: bool,
    args,
    requires_probe: bool,
    current_probe,
) -> tuple[TestResult, execution.ExecutionContext | None, BeforeState, bool, bool]:
    budget = args.fuzz_budget
    budget_seconds = budget.total_seconds()
    fuzz_started_at = time.monotonic()
    random_seed = _derive_fuzz_test_seed(args.fuzz_seed, test)
    fuzz_random = Random(random_seed)
    completed_iterations = 0
    last_result = TestResult(Result.TEST_PASSED, "")

    while True:
        elapsed_before_iteration = time.monotonic() - fuzz_started_at
        if elapsed_before_iteration >= budget_seconds:
            break
        _log_fuzz_iteration(test, completed_iterations + 1,
                            elapsed_before_iteration, budget)

        last_result, execution_context, running_state, pending_reset, _ = run_test(
            test,
            test_suite,
            base_state,
            execution_context,
            running_state,
            pending_reset,
            suite_execution_setup_pending,
            args,
            requires_probe,
            current_probe,
            rng=fuzz_random,
        )
        completed_iterations += 1
        suite_execution_setup_pending = (
            test_suite.suite_execution_setup is not None
            and (pending_reset or execution_context is None)
        )

        if last_result.result != Result.TEST_PASSED:
            message = f"Fuzz iteration {
                completed_iterations} failed with seed {random_seed.hex()}"
            if last_result.message:
                message += f": {last_result.message}"
            return (
                TestResult(last_result.result, message),
                execution_context,
                running_state,
                pending_reset,
                suite_execution_setup_pending,
            )

    return (
        TestResult(
            Result.TEST_PASSED,
            "Completed {} fuzz iterations (time budget exhausted, seed {})".format(
                completed_iterations,
                random_seed.hex(),
            ),
        ),
        execution_context,
        running_state,
        pending_reset,
        suite_execution_setup_pending,
    )


def main(
    requires_probe: bool = False,
    skip_provisioning: bool = False,
):
    import argparse
    global current_test_suite, parsed_args

    _assign_test_ids()
    _validate_test_ids()
    available_test_ids = [
        test.id
        for test_suite in testsuites
        for test in test_suite.tests
        if test.id is not None
    ]
    list_all_tests_requested = "--list-all-tests" in sys.argv[1:]
    default_source_dir = os.path.realpath(
        os.environ.get("SOURCE_DIR", "/workspace"))
    default_build_dir = os.path.realpath(os.environ.get("BUILD_DIR",
                                                        os.path.join(default_source_dir,
                                                                     "build")))

    default_run_dir = os.path.realpath(os.environ.get("RUN_DIR", os.path.join(default_build_dir,
                                                                              "run")))
    default_compile_commands = _first_existing_path(
        os.path.join(default_build_dir, "build-spe", "compile_commands.json"),
    )
    default_cmake_cache = _first_existing_path(
        os.path.join(default_build_dir, "build-spe", "CMakeCache.txt"),
    )
    default_otp_config_file = _first_existing_path(
        os.path.join(default_build_dir, "build-spe",
                     "platform", "config", "otp_config.pickle"),
    )
    default_error_code_csv_file = _first_existing_path(
        os.path.join(
            default_build_dir,
            "build-spe",
            "platform",
            "target",
            "common",
            "config",
            "error_codes_mapping.csv",
        ),
        os.path.join(
            default_build_dir,
            "build-spe",
            "platform",
            "target",
            "common",
            "common",
            "config",
            "error_codes_mapping.csv",
        ),
    )
    default_provisioning_bundle_bin = _first_existing_path(
        os.path.join(
            default_build_dir,
            "build-spe",
            "platform",
            "target",
            "common",
            "common",
            "provisioning",
            "bundle",
            "bin",
        ),
        os.path.join(default_build_dir, "build-spe", "platform", "target", "common",
                     "provisioning", "bundle", "bin"),
        os.path.join(default_source_dir, "build", "build-spe", "platform", "target", "common",
                     "common", "provisioning", "bundle", "bin"),
        os.path.join(default_source_dir, "build", "build-spe", "platform", "target", "common",
                     "provisioning", "bundle", "bin"),
    )
    default_cm_provisioning_code_elf = os.path.join(default_provisioning_bundle_bin,
                                                    "cm_provisioning_code.axf")
    default_dm_provisioning_code_elf = os.path.join(default_provisioning_bundle_bin,
                                                    "dm_provisioning_code.axf")
    default_tp_mode_provisioning_code_elf = os.path.join(default_provisioning_bundle_bin,
                                                         "tp_mode_provisioning_code.axf")

    default_fuzz_budget = arg_type_timedelta(
        os.environ.get("FUZZ_BUDGET") or "5m")

    def _default_if_not_provisioning(value):
        if list_all_tests_requested or skip_provisioning:
            return None
        return value

    parser = argparse.ArgumentParser(allow_abbrev=False,
                                     formatter_class=argparse.ArgumentDefaultsHelpFormatter,
                                     description=script_description)
    parser.add_argument("--log_level", help="log level", required=False,
                        default="WARNING", choices=logging._levelToName.values())
    parser.add_argument("--lcs", required=False, choices=[lcs.name for lcs in LCS],
                        help="Only run tests for the selected LCS")
    parser.add_argument("--tp_mode", required=False, choices=[tp_mode.name for tp_mode in TP_MODE],
                        help="Only run tests for the selected TP mode")
    parser.add_argument("--test_id", required=False, action="append", nargs="+",
                        choices=available_test_ids,
                        help="Only run the selected test case ID(s). May be supplied "
                             "more than once")
    parser.add_argument("--list-all-tests", action="store_true",
                        help="List test IDs available for the current configuration and exit")
    parser.add_argument("--json-summary", required=False,
                        help="Write a JSON summary of executed tests and suites to this file")
    parser.add_argument("--gdb", action="store_true",
                        help="Use scripts/gdb.sh and always show FVP output")
    parser.add_argument("--halt_on_assert", action="store_true",
                        help="Halt the target on test_assert() failure and keep the run alive "
                             "until Ctrl-C")
    parser.add_argument("--stop_at_fmc", action="store_true",
                        default="STOP_AT_FMC" in os.environ,
                        help="Treat BL2 Reset_Handler as an idle-state breakpoint")
    parser.add_argument("--skip_known_issues", type=arg_type_bool, required=False, default=True,
                        help="Apply known-issue result handling while still running matching tests")
    parser.add_argument("--fuzz_seed", type=arg_type_bytes, required=False, default=None,
                        help="Seed for deterministic fuzz tests, supplied as raw bytes or hex")
    parser.add_argument("--fuzz_budget", type=arg_type_timedelta, required=False,
                        default=default_fuzz_budget,
                        help="Time budget for each fuzz test, e.g. 30s or 1m")
    parser.add_argument("--otp_key_mask", type=arg_type_otp_key_mask, required=False,
                        default=DEFAULT_OTP_KEY_MASK,
                        help="1536-bit LCM OTP key mask, using the same hex "
                             "format as the FVP lcm.OTP_MASK_VAL parameter")
    flash_image_helpers.configure_flash_image_arguments(
        parser, default_build_dir)
    parser.add_argument("--otp_image", type=arg_type_bytes,
                        required=False, default=bytes(16384))
    parser.add_argument("--otp_config_file",
                        required=False,
                        default=default_otp_config_file)
    parser.add_argument("--error_code_csv_file",
                        required=False,
                        default=default_error_code_csv_file)
    parser.add_argument("--compile_commands_file",
                        required=False,
                        default=default_compile_commands)
    parser.add_argument("--cmake_cache_file",
                        required=False,
                        default=default_cmake_cache)
    parser.add_argument("--rse_otp_layout_h_file",
                        required=False,
                        default=os.path.join(default_source_dir,
                                             "platform", "ext", "target", "arm", "rse", "common",
                                             "rse_otp_layout.h"))
    parser.add_argument("--rse_provisioning_message_h_file",
                        required=False,
                        default=os.path.join(default_source_dir,
                                             "platform", "ext", "target", "arm", "rse", "common",
                                             "rse_provisioning_message.h"))
    parser.add_argument("--rse_provisioning_layout_h_file",
                        required=False,
                        default=os.path.join(default_source_dir,
                                             "platform", "ext", "target", "arm", "rse", "common",
                                             "provisioning", "rse_provisioning_values.h"))
    parser.add_argument("--rse_rotpk_policy_h_file",
                        required=False,
                        default=os.path.join(default_source_dir,
                                             "platform", "ext", "target", "arm", "rse", "common",
                                             "rse_rotpk_policy.h"))
    parser.add_argument("--rse_persistent_data_layout_h_file",
                        required=False,
                        default=os.path.join(default_source_dir,
                                             "platform", "ext", "target", "arm", "rse", "common",
                                             "rse_persistent_data_layout.h"))
    parser.add_argument("--config_tfm_target_h_file",
                        required=False,
                        default=_resolve_header_from_compile_includes(
                            default_compile_commands,
                            "config_tfm_target.h",
                            os.path.join(default_source_dir,
                                         "platform", "ext", "target", "arm", "rse", "common",
                                         "config_tfm_target.h"),
                        ))
    parser.add_argument("--region_defs_config_h_file",
                        required=False,
                        default=os.path.join(default_source_dir,
                                             "platform", "include", "tfm_boot_measurement.h"))
    parser.add_argument("--cm_provisioning_blob",
                        required=False,
                        default=_default_if_not_provisioning(
                            _default_provisioning_blob_path(default_build_dir, "cm")))
    parser.add_argument("--dm_provisioning_blob",
                        required=False,
                        default=_default_if_not_provisioning(
                            _default_provisioning_blob_path(default_build_dir, "dm")))
    parser.add_argument("--tp_mode_provisioning_blob",
                        required=False,
                        default=_default_if_not_provisioning(
                            _default_provisioning_blob_path(default_build_dir, "tp_mode")))
    parser.add_argument("--cm_provisioning_key",
                        type=arg_type_bytes,
                        required=False,
                        default=_default_if_not_provisioning(
                            os.path.join(default_build_dir, "bin", "keys", "kprov_cm.bin")))
    parser.add_argument("--dm_provisioning_key",
                        type=arg_type_bytes,
                        required=False,
                        default=_default_if_not_provisioning(
                            os.path.join(default_build_dir, "bin", "keys", "kprov_dm.bin")))
    parser.add_argument("--tfm_s_axf_file",
                        required=False,
                        default=_default_axf_path(default_build_dir, "tfm_s"))
    parser.add_argument("--tfm_ns_axf_file",
                        required=False,
                        default=_default_axf_path(default_build_dir, "tfm_ns"))
    parser.add_argument("--bl2_axf_file",
                        required=False,
                        default=_default_axf_path(default_build_dir, "bl2"))
    parser.add_argument("--bl1_main_axf_file",
                        required=False,
                        default=_default_axf_path(default_build_dir, "bl1_main"))
    parser.add_argument("--bl1_loader_axf_file",
                        required=False,
                        default=_default_axf_path(default_build_dir, "bl1_loader"))
    parser.add_argument("--cm_provisioning_axf_file",
                        required=False,
                        default=_default_provisioning_axf_path(
                            default_build_dir, "cm_provisioning_code"))
    parser.add_argument("--dm_provisioning_axf_file",
                        required=False,
                        default=_default_provisioning_axf_path(
                            default_build_dir, "dm_provisioning_code"))
    parser.add_argument(
        "--coverage-xml-dir",
        default=os.path.dirname(os.environ.get("CODE_COVERAGE_XML_FILE")
                                or os.path.join(default_run_dir, "coverage", "coverage.xml")),
        help="Cobertura XML output file written directly by the capture process.",
    )
    if requires_probe and not list_all_tests_requested:
        current_probe = probe_module.probe_from_argument_parser(parser)
        probe_module.set_probe(current_probe)
    else:
        current_probe = None

    args = parser.parse_args()
    if isinstance(args.otp_key_mask, str):
        args.otp_key_mask = arg_type_otp_key_mask(args.otp_key_mask)
    if args.test_id is not None:
        args.test_id = [test_id for test_ids in args.test_id for test_id in test_ids]
    if args.fuzz_budget <= timedelta():
        parser.error("--fuzz_budget must be greater than zero")
    if args.list_all_tests:
        return _list_available_tests(args)
    generated_fuzz_seed = args.fuzz_seed is None
    if args.fuzz_seed is None:
        args.fuzz_seed = secrets.token_bytes(32)
    parsed_args = args
    axf_helpers.configure_axf_paths(args)
    logging.basicConfig(level=args.log_level, force=True)
    if generated_fuzz_seed:
        logging.info("Using fuzz seed %s", args.fuzz_seed.hex())
    error_code_helpers.set_error_code_csv_path(args.error_code_csv_file)
    try:
        error_code_helpers.validate_error_code_csv()
    except (FileNotFoundError, RuntimeError) as exc:
        parser.error(str(exc))
    execution.set_use_gdb_script(args.gdb)
    show_subprocess_output = args.gdb or logging.getLogger().isEnabledFor(logging.INFO)
    execution.set_show_fvp_output(show_subprocess_output)
    flash_image_helpers.set_show_package_output(show_subprocess_output)
    args.compile_compiler, args.compile_includes, args.compile_defines = _load_compile_metadata(
        args)
    args.flash_state = flash_image_helpers.load_flash_state(args)
    otp_config = _load_otp_config(args)
    execution.set_otp_config_template(otp_config)
    region_defines_config = _load_region_defines_config(args)
    flash_image_helpers.configure_flash_images(args, region_defines_config)
    args.bl2_image = flash_image_helpers.extract_bl2_image(args.flash_state)
    args.rse_runtime_image = flash_image_helpers.extract_rse_runtime_image(
        args.flash_state)
    persistent_data_state = _load_persistent_data_state(
        args, region_defines_config)
    provisioning_message_config, provisioning_config = _load_provisioning_configs(
        args)
    args.provisioning_cmake_cache = provisioning_helpers.load_cmake_cache(
        args.cmake_cache_file)
    args.provisioning_message_config = provisioning_message_config
    args.provisioning_config = provisioning_config
    if not skip_provisioning:
        args.cm_provisioning_blob = arg_type_input_filepath(
            args.cm_provisioning_blob)
        args.dm_provisioning_blob = arg_type_input_filepath(
            args.dm_provisioning_blob)
        args.tp_mode_provisioning_blob = arg_type_input_filepath(
            args.tp_mode_provisioning_blob)

        with open(args.cm_provisioning_blob, "rb") as cm_blob_file:
            args.cm_provisioning_blob = provisioning_helpers.load_provisioning_blob(
                cm_blob_file.read(),
                provisioning_message_config,
            )
            args.cm_provisioning_blob.provisioning_code_elf = default_cm_provisioning_code_elf
        with open(args.dm_provisioning_blob, "rb") as dm_blob_file:
            args.dm_provisioning_blob = provisioning_helpers.load_provisioning_blob(
                dm_blob_file.read(),
                provisioning_message_config,
            )
            args.dm_provisioning_blob.provisioning_code_elf = default_dm_provisioning_code_elf
        with open(args.tp_mode_provisioning_blob, "rb") as tp_mode_blob_file:
            args.tp_mode_provisioning_blob = provisioning_helpers.load_provisioning_blob(
                tp_mode_blob_file.read(),
                provisioning_message_config,
            )
            args.tp_mode_provisioning_blob.provisioning_code_elf = (
                default_tp_mode_provisioning_code_elf
            )

    default_otp_state = execution.otp_config_from_bytes(args.otp_image)

    start_states.clear()
    start_states.update(
        _filter_start_states(
            _build_start_states(
                args,
                default_otp_state,
                persistent_data_state,
                provisioning_message_config,
                provisioning_config,
                region_defines_config,
                skip_provisioning,
            ),
            args,
        )
    )
    _log_initial_test_plan(start_states, args)

    failed_tests = 0
    executed_tests = 0
    passed_tests = 0
    skipped_tests = 0
    known_issue_tests = 0
    json_summary: dict[str, object] = {
        "tests": [],
        "suites": [],
    }

    for lcs_state in start_states.keys():
        for test_suite in testsuites:
            suite_tests = [
                test for test in test_suite.tests
                if test.is_lcs_state_valid(lcs_state)
                and (args.test_id is None or test.id in args.test_id)
            ]
            if not suite_tests:
                continue

            suite_executed_tests = 0
            suite_failed_tests = 0
            suite_passed_tests = 0
            suite_skipped_tests = 0
            suite_known_issue_tests = 0

            print(
                ansi_colors.yellow(
                    "Running Test Suite {} ({}/{})...".format(
                        test_suite.name,
                        lcs_state.lcs.name,
                        lcs_state.tp_mode.name,
                    )
                )
            )

            base_state = start_states[lcs_state]
            running_state = base_state
            execution_context = None
            pending_reset = False
            suite_execution_setup_pending = test_suite.suite_execution_setup is not None
            ran_enabled_test = False

            try:
                current_test_suite = test_suite
                test_index = 0
                while test_index < len(test_suite.tests):
                    t = test_suite.tests[test_index]
                    test_index += 1

                    if (
                        not t.is_lcs_state_valid(lcs_state)
                        or not _test_matches_requested_id(t, args.test_id)
                    ):
                        continue

                    executed_tests += 1
                    suite_executed_tests += 1
                    _log_test_start(t)

                    enabled, disabled_reason = t.check_is_enabled(base_state)
                    test_has_known_issue = False
                    known_issue_message = ""
                    if not enabled:
                        result = _disabled_test_result(
                            base_state, disabled_reason)
                        elapsed_seconds = None
                    else:
                        test_has_known_issue, known_issue_message = t.has_known_issue(
                            base_state)
                        if not args.skip_known_issues:
                            test_has_known_issue = False
                            known_issue_message = ""
                        ran_enabled_test = True
                        started_at = time.monotonic()
                        if isinstance(t, FuzzTest):
                            (
                                result,
                                execution_context,
                                running_state,
                                pending_reset,
                                suite_execution_setup_pending,
                            ) = run_fuzz_test(
                                t,
                                test_suite,
                                base_state,
                                execution_context,
                                running_state,
                                pending_reset,
                                suite_execution_setup_pending,
                                args,
                                requires_probe,
                                current_probe,
                            )
                        else:
                            result, execution_context, running_state, pending_reset, _ = run_test(
                                t,
                                test_suite,
                                base_state,
                                execution_context,
                                running_state,
                                pending_reset,
                                suite_execution_setup_pending,
                                args,
                                requires_probe,
                                current_probe,
                            )
                            suite_execution_setup_pending = (
                                test_suite.suite_execution_setup is not None
                                and (pending_reset or execution_context is None)
                            )
                        elapsed_seconds = time.monotonic() - started_at
                        result = _transform_known_issue_result(
                            result,
                            test_has_known_issue,
                            known_issue_message,
                        )

                    _log_test_result(t, result, elapsed_seconds)
                    json_summary["tests"].append({
                        "id": _get_test_id(t),
                        "name": _get_test_name(t),
                        "suite": test_suite.name,
                        "lcs": lcs_state.lcs.name,
                        "tp_mode": lcs_state.tp_mode.name,
                        "result": result.result.value,
                        "message": result.message,
                        "elapsed_seconds": elapsed_seconds,
                    })
                    if result.result == Result.TEST_FAILED:
                        failed_tests += 1
                        suite_failed_tests += 1
                    elif result.result == Result.TEST_KNOWN_ISSUE_NOT_OBSERVED:
                        failed_tests += 1
                        suite_failed_tests += 1
                    elif result.result == Result.TEST_PASSED:
                        passed_tests += 1
                        suite_passed_tests += 1
                    elif result.result == Result.TEST_SKIPPED:
                        skipped_tests += 1
                        suite_skipped_tests += 1
                    elif result.result == Result.TEST_KNOWN_ISSUE:
                        known_issue_tests += 1
                        suite_known_issue_tests += 1

                if ran_enabled_test:
                    teardown_result = _run_suite_teardown(test_suite)
                    if teardown_result.result == Result.TEST_FAILED:
                        failed_tests += 1
                        suite_failed_tests += 1
                        print(ansi_colors.red(f"  {teardown_result.message}"))
                    elif teardown_result.result == Result.TEST_KNOWN_ISSUE:
                        known_issue_tests += 1
                        suite_known_issue_tests += 1
                        print(ansi_colors.cyan(f"  {teardown_result.message}"))
            except Exception as e:
                if execution_context is not None:
                    try:
                        execution.terminate_execution(
                            execution_context, AfterState)
                        execution_context = None
                    except Exception as terminate_error:
                        terminate_error.__context__ = e
                        _print_framework_exception(terminate_error)
                        return 1
                _print_framework_exception(e)
                return 1
            finally:
                current_test_suite = None
                if execution_context is not None:
                    execution.terminate_execution(
                        execution_context, AfterState)

            _log_summary(
                context=f"Test suite '{test_suite.name}' complete",
                total_tests=len(test_suite.tests),
                executed_tests=suite_executed_tests,
                passed_tests=suite_passed_tests,
                skipped_tests=suite_skipped_tests,
                known_issue_tests=suite_known_issue_tests,
                failed_tests=suite_failed_tests,
            )
            json_summary["suites"].append({
                "name": test_suite.name,
                "lcs": lcs_state.lcs.name,
                "tp_mode": lcs_state.tp_mode.name,
                "total_tests": len(test_suite.tests),
                "executed_tests": suite_executed_tests,
                "passed_tests": suite_passed_tests,
                "skipped_tests": suite_skipped_tests,
                "known_issue_tests": suite_known_issue_tests,
                "failed_tests": suite_failed_tests,
            })

    if executed_tests == 0:
        logging.warning("No tests were executed")
        if args.json_summary:
            json_summary["totals"] = {
                "total_tests": 0,
                "executed_tests": 0,
                "passed_tests": 0,
                "skipped_tests": 0,
                "known_issue_tests": 0,
                "failed_tests": 0,
            }
            json_summary["result"] = "FAILED"
            _write_json_summary(args.json_summary, json_summary)
        return 1

    _log_summary(
        context="All tests complete",
        total_tests=executed_tests,
        executed_tests=executed_tests,
        passed_tests=passed_tests,
        skipped_tests=skipped_tests,
        known_issue_tests=known_issue_tests,
        failed_tests=failed_tests,
    )
    json_summary["totals"] = {
        "total_tests": executed_tests,
        "executed_tests": executed_tests,
        "passed_tests": passed_tests,
        "skipped_tests": skipped_tests,
        "known_issue_tests": known_issue_tests,
        "failed_tests": failed_tests,
    }
    json_summary["result"] = "FAILED" if failed_tests else "PASSED"
    if args.json_summary:
        _write_json_summary(args.json_summary, json_summary)

    return 1 if failed_tests else 0


if __name__ == "__main__":
    exit(main(True))
