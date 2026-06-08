#!/usr/bin/python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

from __future__ import annotations

import copy
import gzip
import logging
import os
import signal
import subprocess
import sys
import tempfile
import time

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from rse.otp_config import OTP_config
import test_framework.flash_image as flash_image_helpers
import test_framework.helpers.provisioning as provisioning_helpers
import test_framework.probe as probe_module
from test_framework.lcs import LCS, TP_MODE

if TYPE_CHECKING:
    from test_framework.helpers.persistent_data import PersistentDataState

logger = logging.getLogger(__name__)


@dataclass(eq=False)
class ExecutionState:
    otp_state: OTP_config
    flash_state: bytes | None
    bl2_image: object | None = None
    rse_runtime_image: object | None = None
    persistent_data_state: PersistentDataState | None = None
    provisioning_message: object | None = None

    def __eq__(self, other):
        if not isinstance(other, ExecutionState):
            return NotImplemented

        return (
            flash_image_helpers.materialize_flash_state(
                self.flash_state,
                self.bl2_image,
                self.rse_runtime_image,
            ) == flash_image_helpers.materialize_flash_state(
                other.flash_state,
                other.bl2_image,
                other.rse_runtime_image,
            )
            and self.otp_state.to_bytes() == other.otp_state.to_bytes()
            and self.persistent_data_state == other.persistent_data_state
            and _provisioning_message_to_bytes(self.provisioning_message)
            == _provisioning_message_to_bytes(other.provisioning_message)
        )


@dataclass(eq=False)
class BeforeState(ExecutionState):
    config: object | None = None
    lcs: LCS | None = None
    tp_mode: TP_MODE | None = None


@dataclass(eq=False)
class AfterState(ExecutionState):
    uart_output: dict[str, str] = field(default_factory=dict)
    timed_out: bool = False


@dataclass
class ExecutionContext:
    pid: int
    child_process_group: int | None
    terminal_fd: int | None
    terminal_process_group: int | None
    log_dir: str
    otp_out_file_path: str
    flash_in_file_path: str
    flash_out_file_path: str
    flash_input_size: int
    persistent_data_file_path: str | None
    persistent_data_state: PersistentDataState | None
    provisioning_message: object | None
    config: object | None
    timeout_remaining: timedelta
    last_timeout_update: datetime
    was_executing_on_last_timeout_tick: bool | None


execution_started: bool = False
execution_ctx: ExecutionContext
otp_config_template: OTP_config | None = None
show_fvp_output: bool = False
use_gdb_script: bool = False
timeout_tick_interval = timedelta(seconds=2)


def _provisioning_message_to_bytes(provisioning_message: object | None) -> bytes | None:
    if provisioning_message is None:
        return None

    return provisioning_helpers.provisioning_blob_to_bytes(provisioning_message)


def get_probe():
    return probe_module.get_probe()


def set_otp_config_template(config: OTP_config):
    global otp_config_template
    otp_config_template = copy.deepcopy(config)


def otp_config_from_bytes(otp_bytes: bytes) -> OTP_config:
    if otp_config_template is None:
        raise RuntimeError("OTP config template has not been configured")

    otp_config = copy.deepcopy(otp_config_template)
    try:
        otp_config.set_value_from_bytes(otp_bytes)
    except ValueError as e:
        logger.warning(e)
        logger.debug(otp_config.header)
    return otp_config


def set_show_fvp_output(enabled: bool):
    global show_fvp_output
    show_fvp_output = enabled


def set_use_gdb_script(enabled: bool):
    global use_gdb_script
    use_gdb_script = enabled


def is_using_gdb_script() -> bool:
    return use_gdb_script


def resume_execution(block_until_breakpoint: bool = False):
    if use_gdb_script:
        return None

    probe = get_probe()
    if probe is None or probe.is_executing():
        return None

    continue_execution = getattr(probe, "continue_execution")
    return continue_execution(block_until_breakpoint)


def _give_terminal_to_child_process_group(
    process: subprocess.Popen,
) -> tuple[int | None, int | None]:
    if not use_gdb_script:
        return None, None

    try:
        terminal_fd = sys.stdin.fileno()
    except (AttributeError, OSError):
        return None, None

    if not os.isatty(terminal_fd):
        return None, None

    try:
        terminal_process_group = os.tcgetpgrp(terminal_fd)
        os.tcsetpgrp(terminal_fd, os.getpgid(process.pid))
    except OSError:
        logger.debug(
            "Failed to pass terminal foreground to gdb process", exc_info=True)
        return None, None

    return terminal_fd, terminal_process_group


def _restore_terminal_process_group_fd(terminal_fd: int | None,
                                       terminal_process_group: int | None):
    if terminal_fd is None or terminal_process_group is None:
        return

    previous_sigttou_handler = signal.getsignal(signal.SIGTTOU)
    try:
        signal.signal(signal.SIGTTOU, signal.SIG_IGN)
        os.tcsetpgrp(terminal_fd, terminal_process_group)
    except OSError:
        logger.debug(
            "Failed to restore terminal foreground process group", exc_info=True)
    finally:
        signal.signal(signal.SIGTTOU, previous_sigttou_handler)


def _restore_terminal_process_group(execution_context: ExecutionContext):
    _restore_terminal_process_group_fd(
        execution_context.terminal_fd,
        execution_context.terminal_process_group,
    )
    if execution_context.terminal_fd is not None:
        execution_context.terminal_fd = None
        execution_context.terminal_process_group = None


def _wait_for_process_exit(pid: int, timeout: float) -> bool:
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        try:
            waited_pid, _ = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return True

        if waited_pid != 0:
            return True

        time.sleep(0.1)

    return False


def _terminate_started_process(pid: int,
                               child_process_group: int | None,
                               terminal_fd: int | None,
                               terminal_process_group: int | None):
    _restore_terminal_process_group_fd(terminal_fd, terminal_process_group)

    try:
        process_group = child_process_group or os.getpgid(pid)
        os.killpg(process_group, signal.SIGTERM)
    except ProcessLookupError:
        _wait_for_process_exit(pid, 0.1)
        return

    if _wait_for_process_exit(pid, 15):
        return

    try:
        os.killpg(process_group, signal.SIGKILL)
    except ProcessLookupError:
        return

    if not _wait_for_process_exit(pid, 5):
        logger.warning("Process group %s did not exit after SIGKILL",
                       process_group)


def set_execution_timeout(execution_context: ExecutionContext, timeout: timedelta):
    execution_context.timeout_remaining = timeout
    execution_context.last_timeout_update = datetime.now()
    probe = get_probe()
    execution_context.was_executing_on_last_timeout_tick = (
        None if probe is None else probe.is_executing()
    )


def _update_timeout_budget(execution_context: ExecutionContext) -> bool:
    now = datetime.now()
    elapsed = now - execution_context.last_timeout_update

    if elapsed < timeout_tick_interval:
        return execution_context.timeout_remaining <= timedelta()

    probe = get_probe()
    is_executing = True if probe is None else probe.is_executing()
    if execution_context.was_executing_on_last_timeout_tick and is_executing:
        execution_context.timeout_remaining -= elapsed

    execution_context.last_timeout_update = now
    execution_context.was_executing_on_last_timeout_tick = is_executing

    return execution_context.timeout_remaining <= timedelta()


def start_execution(test_name: str,
                    state: BeforeState,
                    start_paused: bool = True,
                    args=None,
                    timeout: timedelta = timedelta(minutes=10)) -> ExecutionContext:
    global execution_started
    global execution_ctx

    if execution_started:
        return execution_ctx

    source_dir = os.path.realpath(os.environ.get(
        "SOURCE_DIR",
        os.path.join(os.path.dirname(
            os.path.realpath(__file__)), "..", "..", ".."),
    ))
    run_script_name = "gdb.sh" if use_gdb_script else "run.sh"
    run_script = os.path.join(source_dir, "scripts", run_script_name)
    log_dir = tempfile.mkdtemp()
    _, otp_file_path = tempfile.mkstemp()
    _, flash_file_path = tempfile.mkstemp()
    _, flash_out_file_path = tempfile.mkstemp()
    persistent_data_file_path = None
    provisioning_message_file_path = None

    flash_bytes = flash_image_helpers.materialize_flash_state(
        state.flash_state,
        state.bl2_image,
        state.rse_runtime_image,
    )
    with open(otp_file_path, "wb") as otp_file:
        otp_file.write(state.otp_state.to_bytes())
    with open(flash_file_path, "wb") as flash_file:
        flash_file.write(flash_bytes)
    with open(flash_out_file_path, "wb") as flash_file:
        flash_file.write(flash_bytes)
    if state.persistent_data_state is not None:
        _, persistent_data_file_path = tempfile.mkstemp()
        with open(persistent_data_file_path, "wb") as persistent_data_file:
            persistent_data_file.write(state.persistent_data_state.to_bytes())
    if state.provisioning_message is not None:
        _, provisioning_message_file_path = tempfile.mkstemp()
        with open(provisioning_message_file_path, "wb") as provisioning_message_file:
            provisioning_message_file.write(
                _provisioning_message_to_bytes(state.provisioning_message))

    env = os.environ.copy()
    env["LOG_DIR"] = log_dir
    env["FLASH_IMAGE"] = flash_file_path
    env["FLASH_IMAGE_WRITEBACK"] = flash_out_file_path
    env["FLASH_WRITE_AFTER_RESET"] = "1"
    env["OTP_FILE"] = otp_file_path
    env["CODE_COVERAGE_XML_FILE"] = os.path.join(args.coverage_xml_dir,
                                                 "coverage_{}.xml".format(test_name))
    if provisioning_message_file_path is not None:
        env["PROVISIONING_MESSAGE"] = provisioning_message_file_path
    else:
        env["NO_PROVISIONING_PRELOAD"] = "1"
    if state.persistent_data_state is not None and persistent_data_file_path is not None:
        env["PERSISTENT_DATA_FILE"] = persistent_data_file_path

        flag_register_init_value = state.persistent_data_state.get_flag_register_init_value()
        if flag_register_init_value is not None:
            env["PERSISTENT_DATA_FLAG_INIT_VAL"] = hex(
                flag_register_init_value)

        reset_syndrome_init_value = state.persistent_data_state.get_reset_syndrome_init_value()
        if reset_syndrome_init_value is not None:
            env["PERSISTENT_DATA_RESET_SYNDROME_INIT_VAL"] = hex(
                reset_syndrome_init_value)
    else:
        env["NO_PERSISTENT_DATA_PRELOAD"] = "1"

    popen_kwargs = {
        "start_new_session": True,
    }
    if use_gdb_script:
        popen_kwargs = {
            "process_group": 0,
        }

    probe = get_probe()

    def _start_process():
        process_env = env.copy()
        if probe:
            # Probe-driven tests control target execution themselves, so the run
            # wrapper must keep the model alive until the framework tears it down.
            process_env["PROBE_RUN"] = "1"
            process_env |= probe.get_env(start_paused, args)

        process = subprocess.Popen(
            [run_script],
            cwd=source_dir,
            env=process_env,
            stdin=None,
            stdout=None if show_fvp_output else subprocess.DEVNULL,
            stderr=None,
            shell=False,
            **popen_kwargs,
        )
        terminal_fd, terminal_process_group = _give_terminal_to_child_process_group(
            process)
        try:
            child_process_group = os.getpgid(process.pid)
        except ProcessLookupError:
            child_process_group = None

        return process, child_process_group, terminal_fd, terminal_process_group

    for attempt in range(2):
        process, child_process_group, terminal_fd, terminal_process_group = (
            _start_process()
        )

        if probe is None or args is None:
            break

        try:
            probe.setup_from_args(args)
            break
        except TimeoutError:
            _terminate_started_process(
                process.pid,
                child_process_group,
                terminal_fd,
                terminal_process_group,
            )
            if attempt == 1:
                raise
            logger.warning("Timed out connecting to IRIS; restarting FVP once")

    otp_out_file_path = _get_otp_output_file_path(
        source_dir, probe, otp_file_path)

    execution_started = True
    execution_ctx = ExecutionContext(pid=process.pid,
                                     child_process_group=child_process_group,
                                     terminal_fd=terminal_fd,
                                     terminal_process_group=terminal_process_group,
                                     log_dir=log_dir, otp_out_file_path=otp_out_file_path,
                                     flash_in_file_path=flash_file_path,
                                     flash_out_file_path=flash_out_file_path,
                                     flash_input_size=len(flash_bytes),
                                     persistent_data_file_path=persistent_data_file_path,
                                     persistent_data_state=copy.deepcopy(
                                         state.persistent_data_state),
                                     provisioning_message=copy.deepcopy(
                                         state.provisioning_message),
                                     config=copy.deepcopy(state.config),
                                     timeout_remaining=timeout,
                                     last_timeout_update=datetime.now(),
                                     was_executing_on_last_timeout_tick=(
                                         None if probe is None else probe.is_executing()
                                     ))
    return execution_ctx


def _read_uart_outputs(log_dir: str) -> dict[str, str]:
    uart_output = {}

    if not os.path.isdir(log_dir):
        return uart_output

    for entry in sorted(os.listdir(log_dir)):
        if not entry.endswith("_output.txt"):
            continue

        uart_name = entry.removesuffix("_output.txt")
        output_path = os.path.join(log_dir, entry)
        with open(output_path, encoding="utf-8", errors="replace") as output_file:
            uart_output[uart_name] = output_file.read()

    return uart_output


def _get_otp_output_file_path(source_dir: str, probe, fallback_path: str) -> str:
    build_dir = os.path.realpath(os.environ.get(
        "BUILD_DIR", os.path.join(source_dir, "build")))
    run_dir = os.path.realpath(os.environ.get(
        "RUN_DIR", os.path.join(build_dir, "run")))
    otp_output_dir = os.path.realpath(os.environ.get(
        "OTP_OUTPUT_DIR", os.path.join(run_dir, "otp_state")))

    if probe is not None:
        rse_target_name = getattr(probe, "rse_target_name", "")
        if rse_target_name:
            target_suffix = rse_target_name.split(".", 2)[-1]
            return os.path.join(otp_output_dir, target_suffix)

    if os.path.isdir(otp_output_dir):
        preferred_names = [
            "socket0.css0.sysctrl.rse",
            "socket0.css1.sysctrl.rse",
        ]
        for name in preferred_names:
            candidate = os.path.join(otp_output_dir, name)
            if os.path.exists(candidate):
                return candidate

        candidates = sorted(
            os.path.join(otp_output_dir, entry)
            for entry in os.listdir(otp_output_dir)
            if os.path.isfile(os.path.join(otp_output_dir, entry))
        )
        if candidates:
            return candidates[0]

    return fallback_path


def _read_otp_state_from_file(otp_file_path: str) -> OTP_config:
    with open(otp_file_path, "rb") as otp_file:
        return otp_config_from_bytes(otp_file.read())


def _read_flash_state_from_file(flash_file_path: str, input_flash_size: int | None = None) -> bytes:
    with open(flash_file_path, "rb") as flash_file:
        flash_state = flash_file.read()

    try:
        flash_state = gzip.decompress(flash_state)
    except (OSError, EOFError):
        pass

    if input_flash_size is not None:
        flash_state = flash_state[:input_flash_size]

    return flash_state


def _extract_afterstate_image(extractor, flash_state: bytes):
    try:
        return extractor(flash_state)
    except Exception:
        return None


def _read_persistent_data_state_from_probe(
    persistent_data_state: PersistentDataState | None,
    config: object | None,
) -> PersistentDataState | None:
    probe = get_probe()
    if probe is None or persistent_data_state is None or config is None:
        return None

    updated_persistent_data_state = copy.deepcopy(persistent_data_state)
    persistent_data_size = len(updated_persistent_data_state.to_bytes())
    persistent_data_base = int(config.PERSISTENT_DATA_BASE, 0)

    try:
        persistent_data = probe.read_memory(
            persistent_data_base,
            persistent_data_size,
        )
    except Exception:
        logger.debug(
            "Failed to read persistent data state from probe", exc_info=True)
        return None

    updated_persistent_data_state.base_address = persistent_data_base
    updated_persistent_data_state.data.set_value_from_bytes(persistent_data)
    return updated_persistent_data_state


def _get_execution_state(execution_context: ExecutionContext) -> ExecutionState:
    otp_state = _read_otp_state_from_file(execution_context.otp_out_file_path)
    flash_state = _read_flash_state_from_file(
        execution_context.flash_out_file_path,
        input_flash_size=execution_context.flash_input_size,
    )

    return ExecutionState(
        otp_state=otp_state,
        flash_state=flash_state,
        bl2_image=_extract_afterstate_image(
            flash_image_helpers.extract_bl2_image, flash_state),
        rse_runtime_image=_extract_afterstate_image(
            flash_image_helpers.extract_rse_runtime_image, flash_state),
        persistent_data_state=_read_persistent_data_state_from_probe(
            execution_context.persistent_data_state,
            execution_context.config,
        ),
        provisioning_message=copy.deepcopy(
            execution_context.provisioning_message),
    )


def get_current_state(execution_context: ExecutionContext,
                      after_state_type: type[AfterState] = AfterState):
    state = _get_execution_state(execution_context)
    uart_output = _read_uart_outputs(execution_context.log_dir)
    return after_state_type(otp_state=state.otp_state,
                            flash_state=state.flash_state,
                            bl2_image=state.bl2_image,
                            rse_runtime_image=state.rse_runtime_image,
                            persistent_data_state=state.persistent_data_state,
                            provisioning_message=state.provisioning_message,
                            uart_output=uart_output)


def _get_final_state(execution_context: ExecutionContext,
                     after_state_type: type[AfterState] = AfterState,
                     timed_out: bool = False):
    global execution_started

    execution_started = False
    _restore_terminal_process_group(execution_context)
    state = get_current_state(execution_context, after_state_type)
    if (timed_out):
        state.timed_out = timed_out
    return state


def wait_for_execution_ctx(execution_context: ExecutionContext,
                           after_state_type: type[AfterState] = AfterState):
    while True:
        try:
            waited_pid, _ = os.waitpid(execution_context.pid, os.WNOHANG)
        except ChildProcessError:
            return _get_final_state(execution_context, after_state_type)

        if waited_pid != 0:
            return _get_final_state(execution_context, after_state_type)

        if _update_timeout_budget(execution_context):
            return terminate_execution(execution_context, after_state_type, timed_out=True)

        time.sleep(timeout_tick_interval.total_seconds())


def wait_for_finish_execution(execution_context: ExecutionContext,
                              after_state_type: type[AfterState] = AfterState):
    return wait_for_execution_ctx(execution_context, after_state_type)


def poll_execution_ctx(execution_context: ExecutionContext,
                       after_state_type: type[AfterState] = AfterState):
    try:
        waited_pid, _ = os.waitpid(execution_context.pid, os.WNOHANG)
    except ChildProcessError:
        return _get_final_state(execution_context, after_state_type)

    if waited_pid != 0:
        return _get_final_state(execution_context, after_state_type)

    if _update_timeout_budget(execution_context):
        return terminate_execution(execution_context, after_state_type, timed_out=True)

    return None


def terminate_execution(execution_context: ExecutionContext,
                        after_state_type: type[AfterState] = AfterState,
                        timed_out: bool = False):
    state = _get_final_state(
        execution_context, after_state_type, timed_out=timed_out)

    probe = get_probe()
    if probe:
        probe.disconnect()

    _terminate_started_process(
        execution_context.pid,
        execution_context.child_process_group,
        execution_context.terminal_fd,
        execution_context.terminal_process_group,
    )

    return state
