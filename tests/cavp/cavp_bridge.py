#!/usr/bin/env python3

# -----------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -----------------------------------------------------------------------------

from __future__ import annotations

import argparse
import json
import logging
import os
import socket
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

try:
    from test_framework.helpers import ansi_colors
except ImportError:
    class ansi_colors:
        @staticmethod
        def green(text: str) -> str:
            return text

        @staticmethod
        def red(text: str) -> str:
            return text

        @staticmethod
        def yellow(text: str) -> str:
            return text

        @staticmethod
        def cyan(text: str) -> str:
            return text


logger = logging.getLogger(os.path.splitext(os.path.basename(__file__))[0])

CAVP_CONTROL_MAGIC = 0x43564150
DEFAULT_AXF_NAME = "rse_bl1_tests"
DEFAULT_CONTROL_SYMBOL = "g_cavp_ctrl"
DEFAULT_INPUT_SYMBOL = "g_cavp_in0"
DEFAULT_OUTPUT_SYMBOL = "g_cavp_out0"
DEFAULT_BUFFER_SIZE = 4096
DEFAULT_CASE_TIMEOUT_SECONDS = 10.0
DEFAULT_POLL_INTERVAL_SECONDS = 0.01
DEFAULT_MAX_MESSAGE_SIZE = 1024 * 1024
SHUTDOWN_COMMAND = "shutdown"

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
MESSAGE_LENGTH_STRUCT = struct.Struct(">I")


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


@dataclass(frozen=True)
class CAVPEndpoint:
    address: tuple[str, int]
    description: str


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


def _read_exact(sock: socket.socket, size: int) -> bytes | None:
    chunks = []
    remaining = size

    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            if remaining == size:
                return None
            raise CAVPBridgeError("IPC stream closed mid-message")

        chunks.append(chunk)
        remaining -= len(chunk)

    return b"".join(chunks)


def receive_json(sock: socket.socket, max_message_size: int) -> dict | None:
    header = _read_exact(sock, MESSAGE_LENGTH_STRUCT.size)
    if header is None:
        return None

    message_size = MESSAGE_LENGTH_STRUCT.unpack(header)[0]
    if message_size > max_message_size:
        raise CAVPBridgeError(
            f"IPC message is {message_size} bytes, maximum is {max_message_size}"
        )

    encoded_message = _read_exact(sock, message_size)
    if encoded_message is None:
        raise CAVPBridgeError("IPC stream closed before message body")

    try:
        message = json.loads(encoded_message.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CAVPBridgeError(f"Invalid JSON IPC message: {exc}") from exc

    if not isinstance(message, dict):
        raise CAVPBridgeError("IPC message must be a JSON object")

    return message


def send_json(sock: socket.socket, message: dict):
    encoded_message = json.dumps(message, separators=(",", ":")).encode("utf-8")
    sock.sendall(MESSAGE_LENGTH_STRUCT.pack(len(encoded_message)) + encoded_message)


def _get_message_value(message: dict, name: str, default=None):
    if name in message:
        return message[name]

    meta = message.get("meta", {})
    if isinstance(meta, dict) and name in meta:
        return meta[name]

    return default


def request_from_json(message: dict) -> CAVPRequest:
    input_hex = message.get("input")
    if not isinstance(input_hex, str):
        raise CAVPBridgeError("IPC request must contain hex string field 'input'")

    try:
        payload = bytes.fromhex(input_hex)
    except ValueError as exc:
        raise CAVPBridgeError(f"IPC request input is not valid hex: {exc}") from exc

    return CAVPRequest(
        payload=payload,
    )


def response_to_json(response: CAVPResponse) -> dict:
    return {
        "output": response.output.hex().upper(),
        "meta": {
            "psa_status": response.psa_status,
            "shim_status": response.shim_status,
            "target_response_flag": response.response_flag,
            "actual_output_len": response.actual_output_len,
        },
    }


def shutdown_response_to_json() -> dict:
    """Return the JSON response for a bridge shutdown command."""
    return {
        "output": "",
        "meta": {
            "bridge_status": "shutdown",
        },
    }


def bridge_error_to_json(error: Exception) -> dict:
    meta = {"bridge_status": "error"}

    return {
        "output": "",
        "error": str(error),
        "meta": meta,
    }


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


class CAVPBridgeServer:
    def __init__(
        self,
        bridge: CAVPBridge,
        endpoint: CAVPEndpoint,
        max_message_size: int = DEFAULT_MAX_MESSAGE_SIZE,
    ):
        self.bridge = bridge
        self.endpoint = endpoint
        self.max_message_size = max_message_size
        self.stop_requested = False

    def _handle_command(self, command: str) -> dict:
        if command != SHUTDOWN_COMMAND:
            raise CAVPBridgeError(f"Unknown CAVP bridge command '{command}'")

        logger.info("%s CAVP bridge shutdown requested",
                    ansi_colors.yellow("SHUTDOWN"))
        self.stop_requested = True
        return shutdown_response_to_json()

    def _handle_message(self, message: dict) -> dict:
        request = None
        try:
            command = message.get("command")
            if command is not None:
                if not isinstance(command, str):
                    raise CAVPBridgeError("IPC command must be a string")
                return self._handle_command(command)

            request = request_from_json(message)
            response = self.bridge.execute_case(request)
            logger.info("CAVP case completed")
            return response_to_json(response)
        except Exception as exc:
            logger.warning("%s CAVP case failed: %s",
                           ansi_colors.red("FAIL"), exc)
            return bridge_error_to_json(exc)

    def _serve_connection(self, connection: socket.socket):
        while True:
            try:
                message = receive_json(connection, self.max_message_size)
            except Exception as exc:
                logger.warning("%s CAVP IPC failed: %s",
                               ansi_colors.red("FAIL"), exc)
                send_json(connection, bridge_error_to_json(exc))
                return

            if message is None:
                return

            send_json(connection, self._handle_message(message))
            if self.stop_requested:
                return

    def serve_forever(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(self.endpoint.address)
            server.listen(1)
            logger.info("%s CAVP host shim on %s",
                        ansi_colors.cyan("LISTEN"),
                        self.endpoint.description)
            while not self.stop_requested:
                connection, _ = server.accept()
                with connection:
                    connection.settimeout(30)
                    self._serve_connection(connection)


def make_server_endpoint(args) -> CAVPEndpoint:
    """Create the bridge IPC endpoint from command-line arguments."""
    return CAVPEndpoint(
        address=(args.tcp_host, args.tcp_port),
        description=f"{args.tcp_host}:{args.tcp_port}",
    )


def _positive_float(value: str) -> float:
    parsed = float(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("value must be positive")
    return parsed


def _positive_int(value: str) -> int:
    parsed = int(value, 0)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("value must be positive")
    return parsed


def _add_args(parser: argparse.ArgumentParser):
    parser.add_argument("--tcp_host", default="127.0.0.1",
                        help="TCP host/interface used by the external host shim")
    parser.add_argument("--tcp_port", type=_positive_int, required=True,
                        help="TCP port used by the external host shim")
    parser.add_argument("--symbol_axf_name", default=DEFAULT_AXF_NAME,
                        help="AXF lookup name used for CAVP shared-memory symbols")
    parser.add_argument("--symbol_axf_file", default=None,
                        help="AXF/ELF file containing CAVP shared-memory symbols")
    parser.add_argument("--control_symbol", default=DEFAULT_CONTROL_SYMBOL,
                        help="Firmware symbol for the CAVP control block")
    parser.add_argument("--input_symbol", default=DEFAULT_INPUT_SYMBOL,
                        help="Firmware symbol for the CAVP input buffer")
    parser.add_argument("--output_symbol", default=DEFAULT_OUTPUT_SYMBOL,
                        help="Firmware symbol for the CAVP output buffer")
    parser.add_argument("--input_buffer_size", type=_positive_int,
                        default=DEFAULT_BUFFER_SIZE,
                        help="Fallback input buffer size when the AXF symbol has no size")
    parser.add_argument("--output_buffer_size", type=_positive_int,
                        default=DEFAULT_BUFFER_SIZE,
                        help="Fallback output buffer size when the AXF symbol has no size")
    parser.add_argument("--case_timeout", type=_positive_float,
                        default=DEFAULT_CASE_TIMEOUT_SECONDS,
                        help="Seconds to wait for one target-side CAVP operation")
    parser.add_argument("--poll_interval", type=_positive_float,
                        default=DEFAULT_POLL_INTERVAL_SECONDS,
                        help="Seconds between control-block polls")
    parser.add_argument("--max_message_size", type=_positive_int, default=DEFAULT_MAX_MESSAGE_SIZE,
                        help="Maximum length-prefixed JSON IPC message size")


def main():
    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        description="Run the RSE CAVP Python framework shared-memory bridge",
    )
    parser.add_argument("--log_level", default="WARNING", choices=logging._levelToName.values())
    _add_args(parser)

    if any(arg in ("-h", "--help") for arg in sys.argv[1:]):
        parser.add_argument("--backend", default="iris",
                            help="Probe backend to use for target memory access")
        parser.parse_args()
        return

    current_probe = probe_module.probe_from_argument_parser(parser)
    probe_module.set_probe(current_probe)
    args = parser.parse_args()
    logging.basicConfig(level=args.log_level, force=True)

    if args.symbol_axf_file is None:
        args.symbol_axf_file = default_symbol_axf_file(args.symbol_axf_name)

    configure_cavp_axf_path(
        args.symbol_axf_name,
        os.path.realpath(args.symbol_axf_file),
    )

    try:
        current_probe.setup_from_args(args)
        shared_memory = resolve_shared_memory(
            args.symbol_axf_name,
            args.control_symbol,
            args.input_symbol,
            args.output_symbol,
            args.input_buffer_size,
            args.output_buffer_size,
        )
        bridge = CAVPBridge(
            current_probe,
            shared_memory,
            args.case_timeout,
            args.poll_interval,
        )
        CAVPBridgeServer(
            bridge,
            make_server_endpoint(args),
            args.max_message_size,
        ).serve_forever()
    finally:
        current_probe.disconnect()


if __name__ == "__main__":
    main()
