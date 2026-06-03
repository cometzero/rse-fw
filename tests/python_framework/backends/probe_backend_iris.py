#!/usr/bin/env python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

import logging
import socket
import sys
import threading
import time
from datetime import timedelta
from enum import IntEnum, Enum

import iris.debug
import test_framework.registers as registers
logger = logging.getLogger(__name__)

IGNORED_REGISTER_WRITEBACK_WARNINGS = {
    ("dcsu", "DIAG_TX_COMMAND"),
}


def _is_missing_breakpoint_error(error: ValueError) -> bool:
    message = str(error)
    return "bptId" in message and "does not exist" in message


def _get_unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Backend:
    name = "iris"
    setup_time = timedelta(minutes=1)
    IRIS_CONNECT_TIMEOUT_SECONDS = 180.0
    IRIS_CONNECT_POLL_INTERVAL_SECONDS = 0.1

    def __init__(self):
        self._iris_lock = threading.Lock()
        self._cached_is_running = False
        self.iris_port = 0

    def get_env(self, start_paused: bool, args=None) -> dict[str, str]:
        env = {"IRIS": "1"}
        if start_paused:
            env["IRIS_START_PAUSED"] = "1"
        if args is not None:
            iris_port = args.iris_port
            if iris_port == 0:
                iris_port = _get_unused_port()

            self.iris_port = iris_port
            env["IRIS_PORT"] = str(iris_port)
        return env

    def add_args_to_parser(self, parser):
        parser.add_argument(
            "--iris_port",
            dest="iris_port",
            help="port to connect to IRIS on (default: auto-select per FVP launch)",
            type=int,
            default=0,
        )
        parser.add_argument("--iris_host", dest="iris_host",
                            help="host to connect to IRIS on", default="localhost")
        parser.add_argument(
            "--iris_rse_component_string",
            dest="iris_rse_component_string",
            help="component string of RSE to target if multiple exist in the system",
        )

    def setup_from_args(self, args, initialize_cpus: bool = True):
        deadline = time.monotonic() + self.IRIS_CONNECT_TIMEOUT_SECONDS
        iris_port = args.iris_port
        if iris_port == 0:
            iris_port = self.iris_port

        while True:
            try:
                self.model: iris.debug.Model = iris.debug.NetworkModel(
                    args.iris_host, iris_port)
                logger.info("Connected to IRIS at %s:%s",
                            args.iris_host, iris_port)
                break
            except iris.error.IrisError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"Timed out after {self.IRIS_CONNECT_TIMEOUT_SECONDS:g}s "
                        "waiting for "
                        f"IRIS at {args.iris_host}:{iris_port}"
                    )
                time.sleep(self.IRIS_CONNECT_POLL_INTERVAL_SECONDS)

        rse_targets = [m.instance_name[:-4]
                       for m in self.model.get_target_info() if m.instance_name[-7:] == "rse.cpu"]

        assert (len(rse_targets) > 0), "Model does not contain an RSE"

        if (len(rse_targets)) > 1 and args.iris_rse_component_string:
            rse_targets = [
                d for d in rse_targets if args.iris_rse_component_string in d]

        if len(rse_targets) > 1:
            rse_target = sorted(rse_targets)
            logger.warn(
                "Multiple RSE targets detected, using {} "
                "(override using --iris_rse_component_string=<{}>".format(
                    rse_targets[0], rse_targets)
            )

        self.rse_target_name = rse_targets[0]
        if not initialize_cpus:
            return

        # AsyncModel.run(False) waits for _run_event, which is set from the
        # simulation-time callback after iterating self.get_cpus(). Populate the
        # CPU cache now to avoid re-entering IRIS from the receive thread.
        # self.model.get_cpus()

        self.rse_target = self.model.get_target(self.rse_target_name + ".cpu")
        self._program_memory_space = self._get_program_memory_space(
            self.rse_target)
        self._secure_memory_space = self._get_secure_memory_space(
            self.rse_target)
        self._cached_is_running = False

    @staticmethod
    def _get_program_memory_space(target: iris.debug.Target) -> str | None:
        for candidate in ("Memory", "Current", "N", "SP", "NP"):
            if candidate in target.memory_spaces_by_name:
                return candidate
        return None

    @staticmethod
    def _get_secure_memory_space(target: iris.debug.Target) -> str | None:
        for candidate in ("S", "Secure", "SP", "Physical Memory (Secure)"):
            if candidate in target.memory_spaces_by_name:
                return candidate
        return None

    def disconnect(self, release_model: bool = True):
        if not hasattr(self, "model"):
            return

        with self._iris_lock:
            self.model.release(release_model)

    def _get_component_target(self, component: str) -> iris.debug.Target:
        component_target_override = {
            "dcsu": self.rse_target_name.replace(".rse", ".dcsu"),
            "": self.rse_target_name,
        }
        if component in component_target_override:
            target_name = component_target_override[component]
        else:
            target_name = "{}.{}".format(self.rse_target_name, component)

        return self.model.get_target(target_name)

    def _prefix_register(self, component: str, register: str) -> str:
        component_reg_prefix = {
            "atu": "RegisterOffset::",
            "kmu": "RegisterOffset::",
        }
        return (
            component_reg_prefix[component]
            if component in component_reg_prefix
            else ""
        ) + register

    def _read_register_unlocked(self, component: str, register: str) -> int:
        component_target = self._get_component_target(component)
        value = component_target.read_register(
            self._prefix_register(component, register))
        logger.debug("Read {} from register {}".format(hex(value), register))
        return value

    def _halt_execution_unlocked(self):
        self.model.stop()
        self._cached_is_running = False

    def _is_executing_unlocked(self) -> bool:
        self._cached_is_running = self.model.is_running
        return self._cached_is_running

    def read_register(self, component: str, register: str) -> int:
        with self._iris_lock:
            return self._read_register_unlocked(component, register)

    def _write_register_unlocked(
        self,
        component: str,
        register: str,
        value: int,
        verify_readback: bool = True,
    ):
        component_target = self._get_component_target(component)
        logger.debug("Writing {} to register {}".format(hex(value), register))
        was_running = self._is_executing_unlocked()
        self._halt_execution_unlocked()
        component_target.write_register(
            self._prefix_register(component, register), value)
        if verify_readback:
            new_value = self._read_register_unlocked(component, register)
            if ((new_value != value) and
                    (component, register) not in IGNORED_REGISTER_WRITEBACK_WARNINGS):
                logger.warning("Value of {} is {}, not {} as expected (write ignored?)".format(
                    register, hex(new_value), hex(value)))
        if was_running:
            self.model.run(False)
            self._cached_is_running = True

    def write_register(self, component: str, register: str, value: int):
        with self._iris_lock:
            self._write_register_unlocked(component, register, value)

    def write_register_no_verify(self, component: str, register: str, value: int):
        with self._iris_lock:
            self._write_register_unlocked(
                component, register, value, verify_readback=False)

    def _aligned_iterator(self, b: bytes, addr: int, allowed_alignments=(4, 2, 1)):
        i = 0
        n = len(b)

        allowed_alignments = sorted(allowed_alignments, reverse=True)

        while i < n:
            remaining = n - i
            current_addr = addr + i

            # pick largest valid size for current position
            for size in allowed_alignments:
                if size <= remaining and current_addr % size == 0:
                    break
            else:
                raise RuntimeError("No valid alignment found")

            yield b[i:i + size], current_addr, size, 1

            i += size

    def _memory_target_and_address(self, address: int) -> tuple[iris.debug.Target, int]:
        if registers.OTP.contains(address):
            return (
                self._get_component_target(registers.OTP.component),
                registers.OTP.offset_of(address),
            )

        return self.rse_target, address

    def _memory_space_for_target(self, memory_target: iris.debug.Target) -> str | None:
        return self._secure_memory_space if memory_target is self.rse_target else None

    def _read_memory_unlocked(self, address: int, size: int) -> bytes:
        value = b""
        for _, a, s, c in self._aligned_iterator(bytes(size), address):
            memory_target, target_address = self._memory_target_and_address(a)
            memory_space = self._memory_space_for_target(memory_target)
            value += memory_target.read_memory(target_address,
                                               memory_space=memory_space, size=s, count=c)
        logger.debug("Read {} bytes from {} : {}".format(
            size, address, value.hex()))
        return value

    def read_memory(self, address: int, size: int) -> bytes:
        with self._iris_lock:
            return self._read_memory_unlocked(address, size)

    def _write_memory_unlocked(self, address: int, value: bytes, verify_readback: bool = True):
        logger.debug("Writing {} bytes to {} : {}".format(
            len(value), address, value.hex()))
        was_running = self._is_executing_unlocked()
        self._halt_execution_unlocked()
        for b, a, s, c in self._aligned_iterator(value, address):
            memory_target, target_address = self._memory_target_and_address(a)
            memory_space = self._memory_space_for_target(memory_target)
            memory_target.write_memory(target_address, bytearray(
                b), memory_space=memory_space, size=s, count=c)
            if verify_readback:
                new_b = memory_target.read_memory(
                    target_address, memory_space=memory_space, size=s, count=c)
                if new_b != b:
                    logger.warning("Value of {} is {}, not {} as expected (write ignored?)".format(
                        a, new_b.hex(), b.hex()))
        if was_running:
            self.model.run(False)
            self._cached_is_running = True

    def write_memory(self, address: int, value: bytes):
        with self._iris_lock:
            self._write_memory_unlocked(address, value)

    def trigger_interrupt(self, interrupt: IntEnum):
        with self._iris_lock:
            ispr_name = "NVIC_ISPR{}".format(interrupt.value // 32)
            reg = self.rse_target.read_register(ispr_name)
            print(reg)
            reg |= 1 << (interrupt.value % 32)
            print(hex(reg))
            self.rse_target.write_register(ispr_name, reg)
            print(hex(self.rse_target.read_register(ispr_name)))

    def trigger_reset(self, reset_type: Enum) -> None:
        with self._iris_lock:
            was_running = self._is_executing_unlocked()
            self._halt_execution_unlocked()

            if reset_type.value == "cold":
                # Mirror tfm_hal_system_reset(): write SWRESETREQ and optional
                # syndrome bits directly to the sysctrl SWRESET register. This
                # register self-clears when reset fires, so readback is not useful.
                swreset_value = (
                    registers.SYSCTRL_SWRESET_SWRESETREQ_MASK
                    | registers.PERSISTENT_DATA_INITIALIZED_RESET_SYNDROME_MASK
                )
                self._write_memory_unlocked(
                    registers.SYSCTRL_SWRESET.address,
                    swreset_value.to_bytes(4, "little"),
                    verify_readback=False,
                )
                if was_running:
                    self.model.run(False)
                    self._cached_is_running = True
                return

            if reset_type.value == "por":
                # Fixme some of the FVP registers don't reset
                raise NotImplementedError("IRIS POR reset is not implemented")
                self.model.reset()
                if was_running:
                    self.model.run(False)
                return

            if reset_type.value == "warm":
                self.rse_target.write_register("AIRCR_S", 0x05FA0004)
                if was_running:
                    self.model.run(False)
                    self._cached_is_running = True
                return

            raise ValueError(f"Unknown reset type: {reset_type}")

    def breakpoint(self, pc_addr: int):
        with self._iris_lock:
            logger.debug(
                "Setting program breakpoint at %s in memory space %s",
                hex(pc_addr),
                self._program_memory_space,
            )
            if hasattr(self.rse_target, "add_bpt_prog"):
                return self.rse_target.add_bpt_prog(
                    pc_addr,
                    memory_space=self._program_memory_space,
                )
            return self.rse_target.add_bpt_program(pc_addr)

    def memory_watchpoint(
        self,
        address: int,
        size: int,
        on_read: bool = True,
        on_write: bool = True,
    ):
        with self._iris_lock:
            return self.rse_target.add_bpt_mem(address, on_read=on_read, on_write=on_write)

    def remove_breakpoint(self, break_point):
        with self._iris_lock:
            if hasattr(break_point, "number") and hasattr(self.rse_target, "remove_bpt"):
                try:
                    self.rse_target.remove_bpt(break_point.number)
                except ValueError as e:
                    if not _is_missing_breakpoint_error(e):
                        raise
                    logger.debug(
                        "Ignoring stale IRIS breakpoint id %s during removal",
                        break_point.number,
                    )

    def halt_execution(self):
        with self._iris_lock:
            self._halt_execution_unlocked()

    def is_executing(self) -> bool:
        if not self._iris_lock.acquire(blocking=False):
            return self._cached_is_running
        try:
            return self._is_executing_unlocked()
        finally:
            self._iris_lock.release()

    def continue_execution(self, block_until_breakpoint: bool):
        with self._iris_lock:
            if not self._is_executing_unlocked():
                self.model.run(False)
                self._cached_is_running = True

        if not block_until_breakpoint:
            return None

        while True:
            time.sleep(0.01)
            with self._iris_lock:
                if self._is_executing_unlocked():
                    continue

                return list(self.rse_target.get_hit_breakpoints())

    def finish_current_function(self):
        with self._iris_lock:
            link_register = None
            for register_name in ("LR", "lr", "R14", "r14"):
                try:
                    link_register = self._read_register_unlocked(
                        "cpu", register_name)
                    break
                except Exception:
                    continue

            if link_register is None:
                raise ValueError(
                    "Could not read LR to determine function return address")

            return_addr = link_register & ~1
            if hasattr(self.rse_target, "add_bpt_prog"):
                break_point = self.rse_target.add_bpt_prog(
                    return_addr,
                    memory_space=self._program_memory_space,
                )
            else:
                break_point = self.rse_target.add_bpt_program(return_addr)

        try:
            self.continue_execution(True)
        finally:
            try:
                self.remove_breakpoint(break_point)
            except Exception:
                logger.debug(
                    "Failed to remove finish_current_function breakpoint", exc_info=True)

        return return_addr
