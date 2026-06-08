#!/usr/bin/env python3

# -----------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -----------------------------------------------------------------------------

import unittest

import tests.cavp.cavp_bridge as cavp_bridge
import tests.cavp.cavp_server as cavp_server
from tests.cavp.unit.test_cavp_bridge import FakeProbe, make_shared_memory


class MemorySocket:
    def __init__(self):
        self.buffer = bytearray()

    def sendall(self, value: bytes):
        self.buffer.extend(value)

    def recv(self, size: int) -> bytes:
        value = bytes(self.buffer[:size])
        del self.buffer[:size]
        return value


class CAVPServerTests(unittest.TestCase):
    def test_length_prefixed_json_roundtrip(self):
        sock = MemorySocket()
        message = {"input": "AABB", "meta": {"test": "sha256"}}
        cavp_server.send_json(sock, message)
        self.assertEqual(
            cavp_server.receive_json(
                sock,
                cavp_server.DEFAULT_MAX_MESSAGE_SIZE,
            ),
            message,
        )

    def test_request_from_json_accepts_input_payload(self):
        request = cavp_server.request_from_json({
            "input": "AABBCC",
            "meta": {"test": "sha256"},
        })

        self.assertEqual(request.payload, b"\xAA\xBB\xCC")

    def test_shutdown_command_requests_server_stop(self):
        shared_memory = make_shared_memory()
        probe = FakeProbe(shared_memory)
        bridge = cavp_bridge.CAVPBridge(probe, shared_memory)
        endpoint = cavp_server.CAVPEndpoint(("127.0.0.1", 9010),
                                            "127.0.0.1:9010")
        server = cavp_server.CAVPServer(bridge, endpoint)

        response = server._handle_message({"command": "shutdown"})

        self.assertTrue(server.stop_requested)
        self.assertEqual(response["meta"]["bridge_status"], "shutdown")
        self.assertEqual(probe.ack_values, [])

    def test_unknown_command_returns_bridge_error(self):
        shared_memory = make_shared_memory()
        probe = FakeProbe(shared_memory)
        bridge = cavp_bridge.CAVPBridge(probe, shared_memory)
        endpoint = cavp_server.CAVPEndpoint(("127.0.0.1", 9010),
                                            "127.0.0.1:9010")
        server = cavp_server.CAVPServer(bridge, endpoint)

        with self.assertLogs(cavp_server.logger, level="WARNING"):
            response = server._handle_message({"command": "unknown"})

        self.assertFalse(server.stop_requested)
        self.assertEqual(response["meta"]["bridge_status"], "error")
        self.assertIn("Unknown CAVP bridge command", response["error"])


if __name__ == "__main__":
    unittest.main()
