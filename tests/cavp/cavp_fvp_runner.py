#!/usr/bin/env python3

# -----------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -----------------------------------------------------------------------------

from __future__ import annotations

import argparse
import logging
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time

try:
    import cavp_bridge
except ImportError:
    import tests.cavp.cavp_bridge as cavp_bridge

logger = logging.getLogger(Path(__file__).stem)

DEFAULT_FVP_START_TIMEOUT_SECONDS = 30.0
DEFAULT_IRIS_PORT = 7100
DEFAULT_POLL_INTERVAL_SECONDS = 0.1


class FVPProcess:
    """Own an FVP process started for probe-driven CAVP bridge access."""

    def __init__(self, process: subprocess.Popen):
        self.process = process
        try:
            self.process_group = os.getpgid(process.pid)
        except ProcessLookupError:
            self.process_group = None

    def close(self):
        """Stop the FVP process and wait for it to exit."""
        if self.process.poll() is not None:
            return

        if self.process_group is not None:
            os.killpg(self.process_group, signal.SIGTERM)
        else:
            self.process.terminate()

        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            if self.process_group is not None:
                os.killpg(self.process_group, signal.SIGKILL)
            else:
                self.process.kill()
            self.process.wait()


def _get_unused_port(preferred_port: int = DEFAULT_IRIS_PORT) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", preferred_port))
            return preferred_port
        except OSError:
            pass

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def find_repo_root(start: Path) -> Path:
    """Return the closest parent directory containing a Git repository."""
    for candidate in (start, *start.parents):
        if (candidate / ".git").exists():
            return candidate

    raise RuntimeError(f"Could not locate repository root from {start}")


def default_source_dir() -> str:
    """Return the RSE FW source directory used by the FVP runner."""
    if "SOURCE_DIR" in os.environ:
        return os.path.realpath(os.environ["SOURCE_DIR"])

    return str(find_repo_root(Path(__file__).resolve()))


def default_build_dir(source_dir: str) -> str:
    """Return the RSE FW build directory used by the FVP runner."""
    return os.path.realpath(os.environ.get(
        "BUILD_DIR",
        os.path.join(source_dir, "build"),
    ))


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


def start_fvp(args) -> FVPProcess:
    """Start the RSE FVP with IRIS enabled for CAVP bridge access."""
    run_script = args.run_script
    if run_script is None:
        run_script = os.path.join(args.source_dir, "scripts", "run.sh")
    run_script = os.path.realpath(run_script)
    if not os.path.exists(run_script):
        raise RuntimeError(f"FVP run script was not found: {run_script}")

    env = os.environ.copy()
    env["SOURCE_DIR"] = args.source_dir
    env["BUILD_DIR"] = args.build_dir
    env["PROBE_RUN"] = "1"
    env["NO_PROVISIONING_PRELOAD"] = "1"
    env["NO_PERSISTENT_DATA_PRELOAD"] = "1"
    env["IRIS"] = "1"
    env["IRIS_PORT"] = str(args.iris_port)
    env.pop("TRACE", None)
    env.pop("IRIS_START_PAUSED", None)

    logger.info("Starting FVP through %s", run_script)
    process = subprocess.Popen(
        [run_script],
        cwd=args.source_dir,
        env=env,
        stdout=None if args.show_fvp_output else subprocess.DEVNULL,
        stderr=None if args.show_fvp_output else subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
    )
    return FVPProcess(process)


def wait_for_iris_port(args, fvp_process: FVPProcess):
    """Wait until the started FVP accepts IRIS connections."""
    deadline = time.monotonic() + args.fvp_start_timeout
    while time.monotonic() < deadline:
        if fvp_process.process.poll() is not None:
            raise RuntimeError("FVP exited before the IRIS server was available")

        try:
            with socket.create_connection(
                (args.iris_host, args.iris_port),
                timeout=min(args.fvp_poll_interval, 1.0),
            ):
                return
        except OSError:
            time.sleep(args.fvp_poll_interval)

    raise RuntimeError(
        f"Timed out waiting for IRIS on {args.iris_host}:{args.iris_port}"
    )


def _add_args(parser: argparse.ArgumentParser):
    parser.add_argument("--log_level", default="WARNING",
                        choices=logging._levelToName.values())
    parser.add_argument("--source_dir", default=default_source_dir(),
                        help="RSE FW source tree used to run FVP")
    parser.add_argument("--build_dir", default=None,
                        help="RSE FW build directory; defaults to BUILD_DIR or <source_dir>/build")
    parser.add_argument("--run_script", default=None,
                        help="FVP run script; defaults to <source_dir>/scripts/run.sh")
    parser.add_argument("--iris_port", default=None, type=_positive_int,
                        help="IRIS port for the FVP and bridge")
    parser.add_argument("--iris_host", default="localhost",
                        help="IRIS host passed to the bridge")
    parser.add_argument("--iris_rse_component_string", default=None,
                        help="RSE component filter passed to the bridge")
    parser.add_argument("--show_fvp_output",
                        action=argparse.BooleanOptionalAction,
                        default=False,
                        help="Show FVP stdout/stderr while the bridge is running")
    parser.add_argument("--fvp_start_timeout", type=_positive_float,
                        default=DEFAULT_FVP_START_TIMEOUT_SECONDS,
                        help="Seconds to wait for the FVP IRIS server")
    parser.add_argument("--fvp_poll_interval", type=_positive_float,
                        default=DEFAULT_POLL_INTERVAL_SECONDS,
                        help="Seconds between FVP IRIS port polls")


def _bridge_argv(args, bridge_args: list[str]) -> list[str]:
    argv = [
        "cavp_bridge",
        "--log_level", args.log_level,
        "--iris_port", str(args.iris_port),
        "--iris_host", args.iris_host,
    ]
    if args.iris_rse_component_string is not None:
        argv.extend([
            "--iris_rse_component_string",
            args.iris_rse_component_string,
        ])

    argv.extend(bridge_args)
    return argv


def main():
    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        description="Start an RSE FVP and run the common CAVP bridge",
        epilog="Arguments not recognized here are forwarded to cavp_bridge.py.",
    )
    _add_args(parser)
    args, bridge_args = parser.parse_known_args()
    logging.basicConfig(level=args.log_level, force=True)

    if args.iris_port is None:
        args.iris_port = int(os.environ.get("IRIS_PORT") or _get_unused_port())

    args.source_dir = os.path.realpath(args.source_dir)
    args.build_dir = os.path.realpath(
        args.build_dir if args.build_dir is not None
        else default_build_dir(args.source_dir)
    )
    fvp_process = start_fvp(args)
    try:
        wait_for_iris_port(args, fvp_process)
        sys.argv = _bridge_argv(args, bridge_args)
        cavp_bridge.main()
    finally:
        fvp_process.close()


if __name__ == "__main__":
    main()
