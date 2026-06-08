#!/usr/bin/env python3

# -----------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -----------------------------------------------------------------------------

from __future__ import annotations

import argparse
import json
import socket
import sys

try:
    import cavp_server
except ImportError:
    import tests.cavp.cavp_server as cavp_server


DEFAULT_TCP_HOST = "127.0.0.1"
DEFAULT_TCP_PORT = 9010
DEFAULT_REQUEST_TIMEOUT_SECONDS = 30.0


def _request_from_args(args) -> dict:
    if args.shutdown:
        if args.json is not None or args.input is not None or args.data is not None:
            raise ValueError("--shutdown must not be combined with vector input")
        return {"command": cavp_server.SHUTDOWN_COMMAND}

    if args.json is not None:
        try:
            request = json.loads(args.json)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON request: {exc}") from exc

        if not isinstance(request, dict):
            raise ValueError("JSON request must be an object")
    else:
        request = {}

    data = args.data
    if data is None:
        data = request.pop("data", None)

    if args.input is not None and data is not None:
        raise ValueError("--input and --data must not both be set")

    if args.input is not None:
        request["input"] = args.input
    elif data is not None:
        request["input"] = data

    if "input" not in request:
        raise ValueError("request needs --input, --data, or JSON field 'input'/'data'")

    return request


def send_request_tcp(host: str, port: int, request: dict,
                     max_message_size: int,
                     timeout: float = DEFAULT_REQUEST_TIMEOUT_SECONDS) -> dict:
    """Send one CAVP request to the TCP bridge and return its response."""
    with socket.create_connection((host, port), timeout=timeout) as client:
        cavp_server.send_json(client, request)
        response = cavp_server.receive_json(client, max_message_size)

    if response is None:
        raise RuntimeError("bridge closed the connection without a response")

    return response


def _positive_int(value: str) -> int:
    parsed = int(value, 0)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("value must be positive")
    return parsed


def _positive_float(value: str) -> float:
    parsed = float(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("value must be positive")
    return parsed


def main():
    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        description="Send one CAVP vector to the CAVP bridge",
    )
    parser.add_argument("--tcp_host", default=DEFAULT_TCP_HOST,
                        help="TCP host exposed by test_cavp.py online mode")
    parser.add_argument("--tcp_port", type=_positive_int,
                        default=DEFAULT_TCP_PORT,
                        help="TCP port exposed by test_cavp.py online mode")
    parser.add_argument("--input", default=None,
                        help="Hex input field sent to the bridge")
    parser.add_argument("--data", default=None,
                        help="Alias for --input, matching the old curl JSON field")
    parser.add_argument("--json", default=None,
                        help="JSON object to send; field 'data' is translated to 'input'")
    parser.add_argument("--shutdown", action="store_true",
                        help="Ask the bridge to end CAVP testing and exit")
    parser.add_argument("--max_message_size", type=_positive_int,
                        default=cavp_server.DEFAULT_MAX_MESSAGE_SIZE,
                        help="Maximum length-prefixed JSON response size")
    parser.add_argument("--request_timeout", type=_positive_float,
                        default=DEFAULT_REQUEST_TIMEOUT_SECONDS,
                        help="Seconds to wait for the bridge response")
    args = parser.parse_args()

    try:
        request = _request_from_args(args)
        response = send_request_tcp(args.tcp_host, args.tcp_port, request,
                                    args.max_message_size,
                                    args.request_timeout)
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1

    print(json.dumps(response, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
