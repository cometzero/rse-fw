#!/usr/bin/env python3

# -----------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -----------------------------------------------------------------------------

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import json
import logging
import socket
import struct

try:
    import cavp_bridge
except ImportError:
    import tests.cavp.cavp_bridge as cavp_bridge

try:
    from test_framework.helpers import ansi_colors
except ImportError:
    class ansi_colors:
        @staticmethod
        def red(text: str) -> str:
            return text

        @staticmethod
        def yellow(text: str) -> str:
            return text

        @staticmethod
        def cyan(text: str) -> str:
            return text


logger = logging.getLogger(__name__)

DEFAULT_MAX_MESSAGE_SIZE = 1024 * 1024
SHUTDOWN_COMMAND = "shutdown"
MESSAGE_LENGTH_STRUCT = struct.Struct(">I")


class CAVPServerError(RuntimeError):
    pass


@dataclass(frozen=True)
class CAVPEndpoint:
    address: tuple[str, int]
    description: str


def _read_exact(sock: socket.socket, size: int) -> bytes | None:
    chunks = []
    remaining = size

    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            if remaining == size:
                return None
            raise CAVPServerError("IPC stream closed mid-message")

        chunks.append(chunk)
        remaining -= len(chunk)

    return b"".join(chunks)


def receive_json(sock: socket.socket, max_message_size: int) -> dict | None:
    header = _read_exact(sock, MESSAGE_LENGTH_STRUCT.size)
    if header is None:
        return None

    message_size = MESSAGE_LENGTH_STRUCT.unpack(header)[0]
    if message_size > max_message_size:
        raise CAVPServerError(
            f"IPC message is {message_size} bytes, maximum is "
            f"{max_message_size}"
        )

    encoded_message = _read_exact(sock, message_size)
    if encoded_message is None:
        raise CAVPServerError("IPC stream closed before message body")

    try:
        message = json.loads(encoded_message.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CAVPServerError(f"Invalid JSON IPC message: {exc}") from exc

    if not isinstance(message, dict):
        raise CAVPServerError("IPC message must be a JSON object")

    return message


def send_json(sock: socket.socket, message: dict):
    encoded_message = json.dumps(
        message,
        separators=(",", ":"),
    ).encode("utf-8")
    sock.sendall(
        MESSAGE_LENGTH_STRUCT.pack(len(encoded_message)) + encoded_message
    )


def request_from_json(message: dict) -> cavp_bridge.CAVPRequest:
    input_hex = message.get("input")
    if not isinstance(input_hex, str):
        raise CAVPServerError(
            "IPC request must contain hex string field 'input'"
        )

    try:
        payload = bytes.fromhex(input_hex)
    except ValueError as exc:
        raise CAVPServerError(
            f"IPC request input is not valid hex: {exc}"
        ) from exc

    return cavp_bridge.CAVPRequest(
        payload=payload,
    )


def response_to_json(response: cavp_bridge.CAVPResponse) -> dict:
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
    return {
        "output": "",
        "error": str(error),
        "meta": {
            "bridge_status": "error",
        },
    }


class CAVPServer:
    def __init__(
        self,
        bridge: cavp_bridge.CAVPBridge,
        endpoint: CAVPEndpoint,
        max_message_size: int = DEFAULT_MAX_MESSAGE_SIZE,
        ready_callback: Callable[[CAVPEndpoint], None] | None = None,
    ):
        self.bridge = bridge
        self.endpoint = endpoint
        self.max_message_size = max_message_size
        self.ready_callback = ready_callback
        self.stop_requested = False

    def _handle_command(self, command: str) -> dict:
        if command != SHUTDOWN_COMMAND:
            raise CAVPServerError(f"Unknown CAVP bridge command '{command}'")

        logger.info("%s CAVP bridge shutdown requested",
                    ansi_colors.yellow("SHUTDOWN"))
        self.stop_requested = True
        return shutdown_response_to_json()

    def _handle_message(self, message: dict) -> dict:
        try:
            command = message.get("command")
            if command is not None:
                if not isinstance(command, str):
                    raise CAVPServerError("IPC command must be a string")
                return self._handle_command(command)

            request = request_from_json(message)
            logger.info("CAVP request received: input_len=%u",
                        len(request.payload))
            response = self.bridge.execute_case(request)
            response_json = response_to_json(response)
            logger.info(
                "CAVP response returned: output_len=%u psa_status=%d "
                "shim_status=%d",
                response.actual_output_len,
                response.psa_status,
                response.shim_status,
            )
            return response_json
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
            if self.ready_callback is not None:
                self.ready_callback(self.endpoint)
            while not self.stop_requested:
                connection, _ = server.accept()
                with connection:
                    connection.settimeout(30)
                    self._serve_connection(connection)
