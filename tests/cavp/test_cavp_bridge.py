#!/usr/bin/env python3

# -----------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -----------------------------------------------------------------------------

import types
import unittest

import tests.cavp.cavp_bridge as cavp_bridge


class FakeProbe:
    def __init__(
        self,
        shared_memory: cavp_bridge.CAVPSharedMemory,
        initialize_control: bool = True,
    ):
        self.shared_memory = shared_memory
        self.memory = {}
        self.ack_values = []
        self.input_write_len = 0
        if initialize_control:
            self.write_memory(
                self.shared_memory.control.address,
                cavp_bridge.CAVPControlBlock().to_bytes(),
            )

    def read_memory(self, address: int, size: int) -> bytes:
        return bytes(self.memory.get(address + offset, 0) for offset in range(size))

    def write_memory(self, address: int, value: bytes):
        if address == self.shared_memory.input.address:
            self.input_write_len = len(value)

        for offset, byte in enumerate(value):
            self.memory[address + offset] = byte

        host_ack_addr = (
            self.shared_memory.control.address
            + cavp_bridge._field_offset("host_ack")
        )
        if address == host_ack_addr and len(value) == 4:
            ack_value = int.from_bytes(value, "little")
            self.ack_values.append(ack_value)
            if ack_value == cavp_bridge.CAVPFlag.CONSUMED:
                self._consume_ack()

        request_flag_addr = (
            self.shared_memory.control.address
            + cavp_bridge._field_offset("request_flag")
        )
        if (
            address == request_flag_addr
            and len(value) == 4
            and int.from_bytes(value, "little") == cavp_bridge.CAVPFlag.READY
        ):
            self._service_ready_request()

    def _service_ready_request(self):
        control = cavp_bridge.CAVPControlBlock.from_bytes(
            self.read_memory(
                self.shared_memory.control.address,
                cavp_bridge.CONTROL_STRUCT.size,
            )
        )
        payload = self.read_memory(
            self.shared_memory.input.address,
            control.input_len,
        )
        result = payload[::-1]
        self.write_memory(self.shared_memory.output.address, result)
        control.request_flag = cavp_bridge.CAVPFlag.IDLE
        control.response_flag = cavp_bridge.CAVPFlag.DONE
        control.psa_status = 0
        control.shim_status = 0
        control.actual_output_len = len(result)
        self.write_memory(self.shared_memory.control.address, control.to_bytes())

    def _consume_ack(self):
        control = cavp_bridge.CAVPControlBlock.from_bytes(
            self.read_memory(
                self.shared_memory.control.address,
                cavp_bridge.CONTROL_STRUCT.size,
            )
        )
        control.request_flag = cavp_bridge.CAVPFlag.IDLE
        control.response_flag = cavp_bridge.CAVPFlag.IDLE
        control.host_ack = cavp_bridge.CAVPFlag.IDLE
        self.write_memory(self.shared_memory.control.address, control.to_bytes())


class MemorySocket:
    def __init__(self):
        self.buffer = bytearray()

    def sendall(self, value: bytes):
        self.buffer.extend(value)

    def recv(self, size: int) -> bytes:
        value = bytes(self.buffer[:size])
        del self.buffer[:size]
        return value


def make_shared_memory() -> cavp_bridge.CAVPSharedMemory:
    return cavp_bridge.CAVPSharedMemory(
        control=cavp_bridge.SymbolRegion(0x1000, cavp_bridge.CONTROL_STRUCT.size),
        input=cavp_bridge.SymbolRegion(0x2000, 16),
        output=cavp_bridge.SymbolRegion(0x3000, 16),
    )


class CAVPBridgeTests(unittest.TestCase):
    def test_length_prefixed_json_roundtrip(self):
        sock = MemorySocket()
        message = {"input": "AABB", "meta": {"test": "sha256"}}
        cavp_bridge.send_json(sock, message)
        self.assertEqual(
            cavp_bridge.receive_json(sock, cavp_bridge.DEFAULT_MAX_MESSAGE_SIZE),
            message,
        )

    def test_request_from_json_accepts_input_payload(self):
        request = cavp_bridge.request_from_json({
            "input": "AABBCC",
            "meta": {"test": "sha256"},
        })

        self.assertEqual(request.payload, b"\xAA\xBB\xCC")

    def test_execute_case_writes_control_block_and_acknowledges_result(self):
        shared_memory = make_shared_memory()
        probe = FakeProbe(shared_memory)
        bridge = cavp_bridge.CAVPBridge(probe, shared_memory)

        response = bridge.execute_case(cavp_bridge.CAVPRequest(
            payload=b"abcdef",
        ))

        self.assertEqual(response.output, b"fedcba")
        self.assertEqual(response.psa_status, 0)
        self.assertEqual(response.shim_status, 0)
        self.assertEqual(response.response_flag, cavp_bridge.CAVPFlag.DONE)
        self.assertEqual(
            probe.ack_values,
            [cavp_bridge.CAVPFlag.CONSUMED],
        )

    def test_execute_case_services_multiple_cases_in_one_probe_session(self):
        shared_memory = make_shared_memory()
        probe = FakeProbe(shared_memory)
        bridge = cavp_bridge.CAVPBridge(probe, shared_memory)

        first = bridge.execute_case(cavp_bridge.CAVPRequest(payload=b"one"))
        second = bridge.execute_case(cavp_bridge.CAVPRequest(payload=b"two"))

        self.assertEqual(first.output, b"eno")
        self.assertEqual(second.output, b"owt")
        self.assertEqual(
            probe.ack_values,
            [cavp_bridge.CAVPFlag.CONSUMED, cavp_bridge.CAVPFlag.CONSUMED],
        )

    def test_execute_case_rejects_input_larger_than_target_buffer(self):
        shared_memory = make_shared_memory()
        probe = FakeProbe(shared_memory)
        bridge = cavp_bridge.CAVPBridge(probe, shared_memory)

        with self.assertRaisesRegex(cavp_bridge.CAVPBridgeError, "target buffer"):
            bridge.execute_case(cavp_bridge.CAVPRequest(payload=b"x" * 17))

    def test_execute_case_waits_for_target_control_initialization(self):
        shared_memory = make_shared_memory()
        probe = FakeProbe(shared_memory, initialize_control=False)
        bridge = cavp_bridge.CAVPBridge(
            probe,
            shared_memory,
            case_timeout=0.01,
            poll_interval=0.001,
        )

        with self.assertRaisesRegex(cavp_bridge.CAVPBridgeError, "target CAVP idle"):
            bridge.execute_case(cavp_bridge.CAVPRequest(payload=b"x"))

    def test_shutdown_command_requests_server_stop(self):
        shared_memory = make_shared_memory()
        probe = FakeProbe(shared_memory)
        bridge = cavp_bridge.CAVPBridge(probe, shared_memory)
        endpoint = cavp_bridge.CAVPEndpoint(("127.0.0.1", 9010),
                                            "127.0.0.1:9010")
        server = cavp_bridge.CAVPBridgeServer(bridge, endpoint)

        response = server._handle_message({"command": "shutdown"})

        self.assertTrue(server.stop_requested)
        self.assertEqual(response["meta"]["bridge_status"], "shutdown")
        self.assertEqual(probe.ack_values, [])

    def test_unknown_command_returns_bridge_error(self):
        shared_memory = make_shared_memory()
        probe = FakeProbe(shared_memory)
        bridge = cavp_bridge.CAVPBridge(probe, shared_memory)
        endpoint = cavp_bridge.CAVPEndpoint(("127.0.0.1", 9010),
                                            "127.0.0.1:9010")
        server = cavp_bridge.CAVPBridgeServer(bridge, endpoint)

        with self.assertLogs(cavp_bridge.logger, level="WARNING"):
            response = server._handle_message({"command": "unknown"})

        self.assertFalse(server.stop_requested)
        self.assertEqual(response["meta"]["bridge_status"], "error")
        self.assertIn("Unknown CAVP bridge command", response["error"])

    def test_control_block_status_fields_are_signed(self):
        control = cavp_bridge.CAVPControlBlock(
            psa_status=-132,
            shim_status=-5,
        )

        parsed = cavp_bridge.CAVPControlBlock.from_bytes(control.to_bytes())

        self.assertEqual(parsed.psa_status, -132)
        self.assertEqual(parsed.shim_status, -5)

    def test_make_server_endpoint_uses_tcp_address(self):
        args = types.SimpleNamespace(
            tcp_host="0.0.0.0",
            tcp_port=9010,
        )

        endpoint = cavp_bridge.make_server_endpoint(args)

        self.assertEqual(endpoint.address, ("0.0.0.0", 9010))
        self.assertEqual(endpoint.description, "0.0.0.0:9010")


if __name__ == "__main__":
    unittest.main()
