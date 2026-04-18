#!/usr/bin/python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

from __future__ import annotations

import copy
import os
import signal
import subprocess
import tempfile
import time

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from rse.otp_config import OTP_config
import test_framework.probe as probe_module
from test_framework.lcs import LCS, TP_MODE

if TYPE_CHECKING:
    from test_framework.helpers.persistent_data import PersistentDataState

@dataclass(eq=False)
class ExecutionState:
    otp_state : OTP_config
    flash_state : bytes

    def __eq__(self, other):
        if not isinstance(other, ExecutionState):
            return NotImplemented

        return self.flash_state == other.flash_state and self.otp_state.to_bytes() == other.otp_state.to_bytes()

@dataclass(eq=False)
class BeforeState(ExecutionState):
    config: object | None = None
    lcs: LCS | None = None
    tp_mode: TP_MODE | None = None
    otp_config: OTP_config | None = None
    persistent_data_state: PersistentDataState | None = None


@dataclass(eq=False)
class AfterState(ExecutionState):
    uart_output : dict[str, str]
    timed_out : bool = False

@dataclass
class ExecutionContext:
    pid : int
    log_dir : str
    otp_out_file_path : str
    flash_out_file_path : str
    persistent_data_file_path : str | None
    timeout_remaining: timedelta
    last_timeout_update: datetime
    was_executing_on_last_timeout_tick: bool | None


execution_started : bool = False
execution_ctx : ExecutionContext
otp_config_template: OTP_config | None = None
show_fvp_output: bool = False
use_gdb_script: bool = False
timeout_tick_interval = timedelta(seconds=2)

def get_probe():
    return probe_module.get_probe()


def set_otp_config_template(config: OTP_config):
    global otp_config_template
    otp_config_template = copy.deepcopy(config)


def otp_config_from_bytes(otp_bytes: bytes) -> OTP_config:
    if otp_config_template is None:
        raise RuntimeError("OTP config template has not been configured")

    otp_config = copy.deepcopy(otp_config_template)
    otp_config.set_value_from_bytes(otp_bytes)
    return otp_config


def set_show_fvp_output(enabled: bool):
    global show_fvp_output
    show_fvp_output = enabled


def set_use_gdb_script(enabled: bool):
    global use_gdb_script
    use_gdb_script = enabled


def is_using_gdb_script() -> bool:
    return use_gdb_script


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


def start_execution(state: BeforeState,
                    start_paused : bool = True,
                    probe_args = None,
                    timeout: timedelta = timedelta(minutes=10)) -> ExecutionContext:
    global execution_started
    global execution_ctx

    if execution_started:
        return execution_ctx

    source_dir = os.path.realpath(os.environ.get(
        "SOURCE_DIR",
        os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", ".."),
    ))
    run_script_name = "gdb.sh" if use_gdb_script else "run.sh"
    run_script = os.path.join(source_dir, "scripts", run_script_name)
    log_dir = tempfile.mkdtemp()
    _, otp_file_path = tempfile.mkstemp()
    _, flash_file_path = tempfile.mkstemp()
    persistent_data_file_path = None

    with open(otp_file_path, "wb") as otp_file:
        otp_file.write(state.otp_state.to_bytes())
    with open(flash_file_path, "wb") as flash_file:
        flash_file.write(state.flash_state)
    if state.persistent_data_state is not None:
        _, persistent_data_file_path = tempfile.mkstemp()
        with open(persistent_data_file_path, "wb") as persistent_data_file:
            persistent_data_file.write(state.persistent_data_state.to_bytes())

    env = os.environ.copy()
    env["LOG_DIR"] = log_dir
    env["FLASH_IMAGE"] = flash_file_path
    env["OTP_FILE"] = otp_file_path
    env["NO_PROVISIONING_PRELOAD"] = "1"
    if state.persistent_data_state is not None and persistent_data_file_path is not None:
        env["PERSISTENT_DATA_FILE"] = persistent_data_file_path
        env["PERSISTENT_DATA_SRAM_TARGET"] = state.persistent_data_state.sram_target
        env["PERSISTENT_DATA_SRAM_OFFSET"] = hex(state.persistent_data_state.sram_offset)

        flag_register_init_value = state.persistent_data_state.get_flag_register_init_value()
        if flag_register_init_value is not None:
            env["PERSISTENT_DATA_FLAG_INIT_VAL"] = hex(flag_register_init_value)

        reset_syndrome_init_value = state.persistent_data_state.get_reset_syndrome_init_value()
        if reset_syndrome_init_value is not None:
            env["PERSISTENT_DATA_RESET_SYNDROME_INIT_VAL"] = hex(reset_syndrome_init_value)

    probe = get_probe()
    if probe:
        # Probe-driven tests control target execution themselves, so the run
        # wrapper must keep the model alive until the framework tears it down.
        env["PROBE_RUN"] = "1"
        env |= probe.get_env(start_paused, probe_args)

    process = subprocess.Popen(
        [run_script],
        cwd=source_dir,
        env=env,
        stdin=None,
        stdout=None if show_fvp_output else subprocess.DEVNULL,
        stderr=None if show_fvp_output else subprocess.DEVNULL,
        shell=False,
        start_new_session=True,
    )

    if probe and probe_args is not None:
        probe.setup_from_args(probe_args)

    otp_out_file_path = _get_otp_output_file_path(source_dir, probe, otp_file_path)

    execution_started = True
    execution_ctx = ExecutionContext(pid=process.pid, log_dir=log_dir, otp_out_file_path=otp_out_file_path,
                                     flash_out_file_path=flash_file_path,
                                     persistent_data_file_path=persistent_data_file_path,
                                     timeout_remaining=timeout,
                                     last_timeout_update=datetime.now(),
                                     was_executing_on_last_timeout_tick=None if probe is None else probe.is_executing())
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
    build_dir = os.path.realpath(os.environ.get("BUILD_DIR", os.path.join(source_dir, "build")))
    run_dir = os.path.realpath(os.environ.get("RUN_DIR", os.path.join(build_dir, "run")))
    otp_output_dir = os.path.realpath(os.environ.get("OTP_OUTPUT_DIR", os.path.join(run_dir, "otp_state")))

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


def _get_execution_state(execution_context: ExecutionContext) -> ExecutionState:
    otp_state = _read_otp_state_from_file(execution_context.otp_out_file_path)

    with open(execution_context.flash_out_file_path, "rb") as flash_file:
        flash_state = flash_file.read()

    return ExecutionState(otp_state=otp_state, flash_state=flash_state)

def get_current_state(execution_context: ExecutionContext,
                      after_state_type: type[AfterState] = AfterState):
    state = _get_execution_state(execution_context)
    uart_output = _read_uart_outputs(execution_context.log_dir)
    return after_state_type(otp_state=state.otp_state,
                            flash_state=state.flash_state,
                            uart_output=uart_output)

def _get_final_state(execution_context: ExecutionContext,
                     after_state_type: type[AfterState] = AfterState,
                     timed_out: bool = False):
    global execution_started

    execution_started = False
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
    state = _get_final_state(execution_context, after_state_type, timed_out=timed_out)

    probe = get_probe()
    if probe:
        probe.disconnect()

    try:
        os.killpg(os.getpgid(execution_context.pid), signal.SIGTERM)
    except ProcessLookupError:
        pass

    try:
        os.waitpid(execution_context.pid, 0)
    except ChildProcessError:
        pass

    return state
