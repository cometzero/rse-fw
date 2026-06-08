#!/usr/bin/env python3

# -----------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -----------------------------------------------------------------------------

from __future__ import annotations

import logging
import os
import struct
import sys
import time
import types

from dataclasses import dataclass
from enum import IntEnum


def _python_framework_dir() -> str:
    candidates = []

    if "SOURCE_DIR" in os.environ:
        candidates.append(os.path.join(
            os.environ["SOURCE_DIR"],
            "tests",
            "python_framework",
        ))

    candidates.append(os.path.join(
        os.path.dirname(__file__),
        "..",
        "python_framework",
    ))

    for candidate in candidates:
        candidate = os.path.realpath(candidate)
        if os.path.exists(os.path.join(candidate, "axf.py")):
            return candidate

    raise RuntimeError("Could not locate tests/python_framework")


PYTHON_FRAMEWORK_DIR = _python_framework_dir()

test_framework = sys.modules.get("test_framework")
if test_framework is None:
    test_framework = types.ModuleType("test_framework")
    test_framework.__path__ = []
    sys.modules["test_framework"] = test_framework

if PYTHON_FRAMEWORK_DIR not in test_framework.__path__:
    test_framework.__path__.append(PYTHON_FRAMEWORK_DIR)

import test_framework.axf as axf_helpers  # noqa: E402
import test_framework.probe as probe_module  # noqa: E402


logger = logging.getLogger(os.path.splitext(os.path.basename(__file__))[0])

CAVP_CONTROL_MAGIC = 0x43564150
DEFAULT_AXF_NAME = "rse_bl1_tests"
DEFAULT_CONTROL_SYMBOL = "g_cavp_ctrl"
DEFAULT_INPUT_SYMBOL = "g_cavp_in0"
DEFAULT_OUTPUT_SYMBOL = "g_cavp_out0"
DEFAULT_BUFFER_SIZE = 4096
DEFAULT_CASE_TIMEOUT_SECONDS = 10.0
DEFAULT_POLL_INTERVAL_SECONDS = 0.01

CONTROL_FIELDS = (
    "magic",
    "request_flag",
    "response_flag",
    "host_ack",
    "psa_status",
    "shim_status",
    # Transport metadata: the serialized request does not include its total
    # byte length, so the target needs this for exact parsing/cache handling.
    "input_len",
    # Transport metadata: the target must tell the host how many response
    # bytes were written to the fixed output buffer.
    "actual_output_len",
)
CONTROL_STRUCT = struct.Struct("<IIIIiiII")
WORD_STRUCT = struct.Struct("<I")


class CAVPBridgeError(RuntimeError):
    pass


class CAVPFlag(IntEnum):
    IDLE = 0
    READY = 1
    DONE = 2
    CONSUMED = 3
    ERROR = 4


@dataclass(frozen=True)
class SymbolRegion:
    address: int
    size: int


@dataclass(frozen=True)
class CAVPSharedMemory:
    control: SymbolRegion
    input: SymbolRegion
    output: SymbolRegion


@dataclass
class CAVPControlBlock:
    magic: int = CAVP_CONTROL_MAGIC
    request_flag: int = CAVPFlag.IDLE
    response_flag: int = CAVPFlag.IDLE
    host_ack: int = CAVPFlag.IDLE
    psa_status: int = 0
    shim_status: int = 0
    input_len: int = 0
    actual_output_len: int = 0

    def to_bytes(self) -> bytes:
        return CONTROL_STRUCT.pack(*(int(getattr(self, field)) for field in CONTROL_FIELDS))

    @classmethod
    def from_bytes(cls, value: bytes) -> "CAVPControlBlock":
        if len(value) != CONTROL_STRUCT.size:
            raise CAVPBridgeError(
                f"Control block read returned {len(value)} bytes, expected {CONTROL_STRUCT.size}"
            )

        return cls(**dict(zip(CONTROL_FIELDS, CONTROL_STRUCT.unpack(value))))


@dataclass(frozen=True)
class CAVPRequest:
    payload: bytes


@dataclass(frozen=True)
class CAVPResponse:
    output: bytes
    psa_status: int
    shim_status: int
    response_flag: int
    actual_output_len: int


def _first_existing_path(*candidates: str) -> str:
    for candidate in candidates:
        if os.path.exists(candidate):
            return candidate

    return candidates[0]


def default_build_dir() -> str:
    """Return the RSE FW build directory used for CAVP symbol lookup."""
    source_dir = os.environ.get(
        "SOURCE_DIR",
        os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", ".."),
    )
    return os.path.realpath(os.environ.get(
        "BUILD_DIR",
        os.path.join(source_dir, "build"),
    ))


def default_symbol_axf_file(axf_name: str = DEFAULT_AXF_NAME) -> str:
    """Return the preferred AXF path containing CAVP shared-memory symbols."""
    build_dir = default_build_dir()
    filename = axf_name if axf_name.endswith(".axf") else f"{axf_name}.axf"
    return _first_existing_path(
        os.path.join(build_dir, "bin", filename),
        os.path.join(build_dir, "build-spe", "bin", filename),
        os.path.join(build_dir, "build_test", "bin", filename),
        os.path.join(build_dir, "api_ns", "bin", filename),
    )


def _field_offset(field_name: str) -> int:
    return CONTROL_FIELDS.index(field_name) * WORD_STRUCT.size


def configure_cavp_axf_path(axf_name: str, axf_path: str):
    """Configure symbol lookup for the CAVP target image."""
    axf_helpers.configure_axf_path(axf_name, axf_path)


def _resolve_region(axf_name: str, symbol_name: str, fallback_size: int) -> SymbolRegion:
    symbol_info = axf_helpers.resolve_symbol_info(axf_name, symbol_name)
    return SymbolRegion(
        address=symbol_info.address,
        size=symbol_info.size if symbol_info.size is not None else fallback_size,
    )


def resolve_shared_memory(
    axf_name: str,
    control_symbol: str = DEFAULT_CONTROL_SYMBOL,
    input_symbol: str = DEFAULT_INPUT_SYMBOL,
    output_symbol: str = DEFAULT_OUTPUT_SYMBOL,
    input_buffer_size: int = DEFAULT_BUFFER_SIZE,
    output_buffer_size: int = DEFAULT_BUFFER_SIZE,
) -> CAVPSharedMemory:
    return CAVPSharedMemory(
        control=_resolve_region(axf_name, control_symbol, CONTROL_STRUCT.size),
        input=_resolve_region(axf_name, input_symbol, input_buffer_size),
        output=_resolve_region(axf_name, output_symbol, output_buffer_size),
    )


class CAVPBridge:
    def __init__(
        self,
        probe: probe_module.Probe,
        shared_memory: CAVPSharedMemory,
        case_timeout: float = DEFAULT_CASE_TIMEOUT_SECONDS,
        poll_interval: float = DEFAULT_POLL_INTERVAL_SECONDS,
    ):
        self.probe = probe
        self.shared_memory = shared_memory
        self.case_timeout = case_timeout
        self.poll_interval = poll_interval

    def _read_control(self) -> CAVPControlBlock:
        return CAVPControlBlock.from_bytes(
            self.probe.read_memory(self.shared_memory.control.address, CONTROL_STRUCT.size)
        )

    def _write_control(self, control: CAVPControlBlock):
        self.probe.write_memory(self.shared_memory.control.address, control.to_bytes())

    def _write_control_word(self, field_name: str, value: int):
        self.probe.write_memory(
            self.shared_memory.control.address + _field_offset(field_name),
            WORD_STRUCT.pack(value),
        )

    def _wait_for_target_idle(self):
        deadline = time.monotonic() + self.case_timeout
        control = None

        while time.monotonic() < deadline:
            control = self._read_control()
            if (
                control.magic == CAVP_CONTROL_MAGIC
                and control.request_flag == CAVPFlag.IDLE
                and control.response_flag == CAVPFlag.IDLE
                and control.host_ack == CAVPFlag.IDLE
            ):
                return

            time.sleep(self.poll_interval)

        if control is not None:
            raise CAVPBridgeError(
                f"Timed out waiting {self.case_timeout:g}s for target CAVP idle "
                f"(magic=0x{control.magic:08X}, request_flag={control.request_flag}, "
                f"response_flag={control.response_flag}, host_ack={control.host_ack})"
            )

        raise CAVPBridgeError(
            f"Timed out waiting {self.case_timeout:g}s for target CAVP idle"
        )

    def execute_case(self, request: CAVPRequest) -> CAVPResponse:
        if len(request.payload) > self.shared_memory.input.size:
            raise CAVPBridgeError(
                f"Input is {len(request.payload)} bytes, target buffer is "
                f"{self.shared_memory.input.size}"
            )

        self._wait_for_target_idle()
        self.probe.write_memory(self.shared_memory.input.address, request.payload)
        self._write_control(CAVPControlBlock(input_len=len(request.payload)))
        self._write_control_word("request_flag", CAVPFlag.READY)

        deadline = time.monotonic() + self.case_timeout
        while time.monotonic() < deadline:
            control = self._read_control()
            if control.response_flag in (CAVPFlag.DONE, CAVPFlag.ERROR):
                if control.magic != CAVP_CONTROL_MAGIC:
                    raise CAVPBridgeError(
                        f"Target returned bad CAVP magic 0x{control.magic:08X}"
                    )
                if control.actual_output_len > self.shared_memory.output.size:
                    raise CAVPBridgeError(
                        "Target reported output length "
                        f"{control.actual_output_len}, buffer length is "
                        f"{self.shared_memory.output.size}"
                    )

                output = self.probe.read_memory(
                    self.shared_memory.output.address,
                    control.actual_output_len,
                )
                self._write_control_word("host_ack", CAVPFlag.CONSUMED)
                self._wait_for_target_idle()
                return CAVPResponse(
                    output=output,
                    psa_status=control.psa_status,
                    shim_status=control.shim_status,
                    response_flag=control.response_flag,
                    actual_output_len=control.actual_output_len,
                )

            time.sleep(self.poll_interval)

        raise CAVPBridgeError(
            f"Timed out waiting {self.case_timeout:g}s for target CAVP response"
        )
