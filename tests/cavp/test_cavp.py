#!/usr/bin/env python3

# -----------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -----------------------------------------------------------------------------

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import logging
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

try:
    import cavp_send_vector
except ImportError:
    import tests.cavp.cavp_send_vector as cavp_send_vector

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


logger = logging.getLogger(Path(__file__).stem)

DEFAULT_TCP_HOST = "0.0.0.0"
DEFAULT_TCP_CONNECT_HOST = "127.0.0.1"
DEFAULT_TCP_PORT = 9090
DEFAULT_REPEAT_COUNT = 3
DEFAULT_BRIDGE_START_TIMEOUT_SECONDS = 120.0
DEFAULT_SHUTDOWN_TIMEOUT_SECONDS = 30.0
DEFAULT_REQUEST_TIMEOUT_MARGIN_SECONDS = 30.0
DEFAULT_VECTOR_DIR = Path(__file__).resolve().parent / "vectors"


@dataclass(frozen=True)
class CAVPTestVector:
    name: str
    input: str
    expected_output: str


class CAVPTestError(RuntimeError):
    pass


def _load_cavp_vector_file(
    vector_file: Path,
    suite_filter: set[str] | None,
    algorithm_filter: set[str] | None,
) -> list[CAVPTestVector]:
    with vector_file.open("r", encoding="utf-8") as json_file:
        manifest = json.load(json_file)

    raw_vectors = manifest.get("vectors")
    if not isinstance(raw_vectors, list):
        raise CAVPTestError(f"{vector_file} does not contain a vectors list")

    vectors = []
    for idx, raw_vector in enumerate(raw_vectors, start=1):
        if not isinstance(raw_vector, dict):
            raise CAVPTestError(f"{vector_file} vector {idx} is not an object")

        suite = raw_vector.get("suite", "")
        algorithm = raw_vector.get("algorithm", "")
        if suite_filter and suite not in suite_filter:
            continue
        if algorithm_filter and algorithm not in algorithm_filter:
            continue

        try:
            vectors.append(CAVPTestVector(
                name=str(raw_vector["name"]),
                input=str(raw_vector["input"]),
                expected_output=str(raw_vector["expected_output"]),
            ))
        except KeyError as exc:
            raise CAVPTestError(
                f"{vector_file} vector {idx} is missing {exc.args[0]}"
            ) from exc

    return vectors


def _vector_files(vector_path: Path) -> list[Path]:
    if vector_path.is_file():
        return [vector_path]
    if not vector_path.is_dir():
        raise CAVPTestError(f"{vector_path} is not a vector file or directory")

    vector_files = sorted(
        path for path in vector_path.iterdir()
        if path.is_file() and path.suffix == ".json"
    )
    if not vector_files:
        raise CAVPTestError(f"{vector_path} does not contain JSON vectors")

    return vector_files


def _load_cavp_vectors(vector_path: Path, suite_filter: set[str] | None,
                       algorithm_filter: set[str] | None) -> list[CAVPTestVector]:
    vectors = []

    for vector_file in _vector_files(vector_path):
        vectors.extend(_load_cavp_vector_file(
            vector_file,
            suite_filter,
            algorithm_filter,
        ))

    if not vectors:
        raise CAVPTestError(f"No CAVP vectors selected from {vector_path}")

    return vectors


def _filter_set(values: list[str]) -> set[str] | None:
    if not values:
        return None
    return set(values)


def find_repo_root(start: Path) -> Path:
    """Return the closest parent directory containing a Git repository."""
    for candidate in (start, *start.parents):
        if (candidate / ".git").exists():
            return candidate

    raise RuntimeError(f"Could not locate repository root from {start}")


def default_source_dir() -> str:
    """Return the RSE FW source directory used by the CAVP test."""
    if "SOURCE_DIR" in os.environ:
        return os.path.realpath(os.environ["SOURCE_DIR"])

    return str(find_repo_root(Path(__file__).resolve()))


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


def _wait_for_tcp_port(host: str, port: int, process: subprocess.Popen,
                       timeout: float):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("CAVP FVP runner exited before bridge was ready")

        try:
            with socket.create_connection((host, port), timeout=1.0):
                return
        except OSError:
            time.sleep(0.2)

    raise RuntimeError(f"Timed out waiting for CAVP bridge on {host}:{port}")


def _send_cavp_vector(host: str, port: int, test_vector: CAVPTestVector,
                      timeout: float) -> dict:
    return cavp_send_vector.send_request_tcp(
        host,
        port,
        {
            "input": test_vector.input,
            "meta": {
                "test": test_vector.name,
            },
        },
        cavp_send_vector.cavp_bridge.DEFAULT_MAX_MESSAGE_SIZE,
        timeout,
    )


def _check_cavp_response(response: dict, case_id: int,
                         test_vector: CAVPTestVector):
    if "error" in response:
        raise CAVPTestError(
            f"CAVP {test_vector.name} vector {case_id} failed: "
            f"{response['error']}"
        )

    output = response.get("output")
    if not isinstance(output, str):
        raise CAVPTestError(
            f"CAVP {test_vector.name} vector {case_id} returned no output: "
            f"{json.dumps(response)}"
        )

    expected_output = test_vector.expected_output
    if output != expected_output:
        raise CAVPTestError(
            f"CAVP {test_vector.name} vector {case_id} output mismatch\n"
            f"returned: {output}\n"
            f"expected: {expected_output}"
        )


def _send_shutdown(host: str, port: int, timeout: float):
    response = cavp_send_vector.send_request_tcp(
        host,
        port,
        {"command": cavp_send_vector.cavp_bridge.SHUTDOWN_COMMAND},
        cavp_send_vector.cavp_bridge.DEFAULT_MAX_MESSAGE_SIZE,
        timeout,
    )
    if response.get("meta", {}).get("bridge_status") != "shutdown":
        raise CAVPTestError(
            f"CAVP bridge shutdown failed: {json.dumps(response)}"
        )


def _filter_runner_args(args: list[str]) -> list[str]:
    """Drop CMake config flags appended by the shared CI run template."""
    return [arg for arg in args if not arg.startswith("-D")]


def _case_timeout_from_runner_args(args: list[str]) -> float:
    """Return the bridge case timeout forwarded to cavp_fvp_runner.py."""
    timeout = cavp_send_vector.cavp_bridge.DEFAULT_CASE_TIMEOUT_SECONDS

    for idx, arg in enumerate(args):
        if arg == "--case_timeout" and idx + 1 < len(args):
            timeout = _positive_float(args[idx + 1])
        elif arg.startswith("--case_timeout="):
            timeout = _positive_float(arg.split("=", 1)[1])

    return timeout


def _log_summary(passed_cases: int, total_cases: int):
    summary = f"CAVP test summary: {passed_cases}/{total_cases} passed"

    if passed_cases == total_cases:
        logger.info("%s", ansi_colors.green(summary))
    else:
        logger.error("%s", ansi_colors.red(summary))


def _format_failed_cases(failed_cases: list[tuple[int, CAVPTestVector]]) -> str:
    return ", ".join(
        f"{case_id}:{test_vector.name}"
        for case_id, test_vector in failed_cases
    )


def _add_args(parser: argparse.ArgumentParser):
    parser.add_argument("--log_level", default="WARNING",
                        choices=logging._levelToName.values())
    parser.add_argument("--tcp_host", default=DEFAULT_TCP_HOST,
                        help="TCP host/interface passed to cavp_fvp_runner.py")
    parser.add_argument("--tcp_connect_host", default=DEFAULT_TCP_CONNECT_HOST,
                        help="TCP host used by this CAVP test client")
    parser.add_argument("--tcp_port", type=_positive_int,
                        default=DEFAULT_TCP_PORT,
                        help="TCP port used by the CAVP bridge")
    parser.add_argument("--bridge_start_timeout", type=_positive_float,
                        default=DEFAULT_BRIDGE_START_TIMEOUT_SECONDS,
                        help="Seconds to wait for the CAVP bridge TCP port")
    parser.add_argument("--shutdown_timeout", type=_positive_float,
                        default=DEFAULT_SHUTDOWN_TIMEOUT_SECONDS,
                        help="Seconds to wait for FVP runner shutdown")
    parser.add_argument("--request_timeout", type=_positive_float,
                        default=None,
                        help="Seconds to wait for each bridge response")
    parser.add_argument("--show_fvp_output",
                        action=argparse.BooleanOptionalAction,
                        default=False,
                        help="Show FVP stdout/stderr while the CAVP test runs")
    parser.add_argument("--vector_path", type=Path,
                        default=DEFAULT_VECTOR_DIR,
                        help=("JSON vector file or directory containing "
                              "offline CAVP test vector files"))
    parser.add_argument("--suite", action="append", default=[],
                        help="Run only vectors from this suite")
    parser.add_argument("--algorithm", action="append", default=[],
                        help="Run only vectors for this algorithm")


def main():
    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        description="Run CAVP test vectors through FVP and the bridge",
    )
    _add_args(parser)
    args, runner_args = parser.parse_known_args()
    runner_args = _filter_runner_args(runner_args)
    test_vectors = _load_cavp_vectors(
        args.vector_path,
        _filter_set(args.suite),
        _filter_set(args.algorithm),
    )
    if args.request_timeout is None:
        args.request_timeout = (
            _case_timeout_from_runner_args(runner_args) +
            DEFAULT_REQUEST_TIMEOUT_MARGIN_SECONDS
        )
    logging.basicConfig(level=args.log_level, force=True)

    source_dir = default_source_dir()
    runner = os.path.join(source_dir, "tests", "cavp", "cavp_fvp_runner.py")
    command = [
        sys.executable,
        runner,
        "--log_level", args.log_level,
        "--tcp_host", args.tcp_host,
        "--tcp_port", str(args.tcp_port),
    ]
    if args.show_fvp_output:
        command.append("--show_fvp_output")
    command.extend(runner_args)

    logger.info("Starting CAVP FVP runner: %s", " ".join(command))
    process = subprocess.Popen(command, cwd=source_dir)
    shutdown_sent = False
    total_cases = len(test_vectors)
    passed_cases = 0
    failed_cases = []
    try:
        logger.info(
            "Waiting for CAVP bridge on %s:%u",
            args.tcp_connect_host,
            args.tcp_port,
        )
        _wait_for_tcp_port(
            args.tcp_connect_host,
            args.tcp_port,
            process,
            args.bridge_start_timeout,
        )
        logger.info("CAVP bridge is ready")

        for case_id, test_vector in enumerate(test_vectors, start=1):
            logger.info(
                "%s CAVP %s vector %u/%u",
                ansi_colors.yellow("RUN"),
                test_vector.name,
                case_id,
                total_cases,
            )

            try:
                response = _send_cavp_vector(
                    args.tcp_connect_host,
                    args.tcp_port,
                    test_vector,
                    args.request_timeout,
                )

                _check_cavp_response(response, case_id, test_vector)
                passed_cases += 1

                logger.info(
                    "%s CAVP %s vector %u",
                    ansi_colors.green("PASS"),
                    test_vector.name,
                    case_id,
                )
            except Exception as exc:
                failed_cases.append((case_id, test_vector))
                if isinstance(exc, CAVPTestError):
                    message = str(exc)
                else:
                    message = (
                        f"CAVP {test_vector.name} vector {case_id} failed: "
                        f"{exc}"
                    )
                logger.error("%s", ansi_colors.red(message))
                continue

        logger.info("Requesting CAVP bridge shutdown")
        _send_shutdown(args.tcp_connect_host, args.tcp_port,
                       args.shutdown_timeout)
        shutdown_sent = True
        process.wait(timeout=args.shutdown_timeout)
        if process.returncode != 0:
            raise CAVPTestError(
                f"CAVP FVP runner exited with status {process.returncode}"
            )
        _log_summary(passed_cases, total_cases)
        if failed_cases:
            raise CAVPTestError(
                "CAVP failed vectors: "
                f"{_format_failed_cases(failed_cases)}"
            )
    finally:
        if process.poll() is None:
            if not shutdown_sent:
                try:
                    _send_shutdown(args.tcp_connect_host, args.tcp_port,
                                   args.shutdown_timeout)
                except Exception as exc:
                    logger.warning("Failed to request CAVP bridge shutdown: %s", exc)
            process.terminate()
            try:
                process.wait(timeout=args.shutdown_timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except CAVPTestError as exc:
        logger.error("%s", ansi_colors.red(str(exc)))
        sys.exit(1)
