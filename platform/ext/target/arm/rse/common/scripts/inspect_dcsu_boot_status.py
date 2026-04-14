#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#

"""Inspect RSE boot progress and the last logged error via the DCSU IRIS target.

The script attaches to a running FVP IRIS server, reads the DCSU BOOT_INFO and
SW_DEFINED1 registers, decodes the major postcode from an explicit
rse_postcodes.h input, and decodes the error value from an explicit
error_codes_mapping.csv input.
"""

import argparse
import csv
import signal
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import re


REGISTER_CANDIDATES = {
    "boot_info": (
        "BOOT_INFO",
        "boot_info",
        "DCSU_Diagnostics_Registers.BOOT_INFO",
    ),
    "sw_defined1": (
        "SW_DEFINED1",
        "SW_DEFINED[1]",
        "sw_defined1",
        # FVP IRIS exports this register with a misspelling.
        "SW_DEFINDED1",
        "DCSU_Diagnostics_Registers.SW_DEFINDED1",
    ),
}

POSTCODE_MAJOR_OFFSET = 24
POSTCODE_MAJOR_MASK = 0xFF
POSTCODE_MINOR_MASK = 0x00FFFFFF

KNOWN_ENUM_VALUES = {
    "UINT8_MAX": 0xFF,
}

WATCH_INTERVAL_S = 0.01
CONNECTION_TIMEOUT_S = 60


def find_repo_root(start: Path) -> Path:
    for candidate in (start, *start.parents):
        if (candidate / ".git").exists():
            return candidate

    raise RuntimeError(f"Could not locate repository root from {start}")


try:
    import test_framework.probe as test_probe
except ModuleNotFoundError as exc:
    if exc.name != "test_framework":
        raise

    repo_root = find_repo_root(Path(__file__).resolve().parent)
    tests_dir = repo_root / "tests"
    if str(tests_dir) not in sys.path:
        sys.path.append(str(tests_dir))

    import test_framework.probe as test_probe


@dataclass(frozen=True)
class BootSnapshot:
    boot_info: int
    error_code: int


@dataclass(frozen=True)
class DecodedStatus:
    snapshot: BootSnapshot
    major_postcode: int
    major_name: str
    minor_postcode: int
    error_name: str | None


class ConnectionTimeoutError(Exception):
    pass


def _handle_connection_timeout(_signum, _frame):
    raise ConnectionTimeoutError


def parse_args() -> tuple[test_probe.Probe, argparse.Namespace]:
    parser = argparse.ArgumentParser(
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        description=(
            "Attach to a running FVP IRIS server and read the RSE DCSU boot "
            "status registers."
        ),
    )
    probe = test_probe.probe_from_argument_parser(parser)
    parser.add_argument(
        "--error-codes-csv",
        type=Path,
        required=True,
        help=(
            "Path to error_codes_mapping.csv used to decode SW_DEFINED1."
        ),
    )
    parser.add_argument(
        "--postcode-header",
        type=Path,
        required=True,
        help="Path to rse_postcodes.h used to decode BOOT_INFO major postcodes.",
    )
    parser.add_argument(
        "--watch",
        action="store_true",
        help="Poll continuously and print when BOOT_INFO or SW_DEFINED1 change",
    )
    return probe, parser.parse_args()


def parse_rse_major_postcodes(header_path: Path) -> dict[int, str]:
    text = header_path.read_text(encoding="utf-8")
    match = re.search(
        r"enum\s+rse_major_postcode_t\s*\{(?P<body>.*?)\};",
        text,
        re.DOTALL,
    )
    if match is None:
        raise RuntimeError(f"Failed to find rse_major_postcode_t in {header_path}")

    current_value = -1
    result = {}

    for raw_line in match.group("body").splitlines():
        line = raw_line.split("/*", maxsplit=1)[0]
        line = line.split("//", maxsplit=1)[0].strip().rstrip(",")
        if not line:
            continue

        name, separator, value_expr = line.partition("=")
        name = name.strip()
        value_expr = value_expr.strip()

        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            continue

        if separator:
            current_value = parse_enum_value(value_expr)
        else:
            current_value += 1

        if not name.startswith("_"):
            result[current_value] = name

    return result


def parse_enum_value(value_expr: str) -> int:
    value_expr = value_expr.strip()
    if value_expr in KNOWN_ENUM_VALUES:
        return KNOWN_ENUM_VALUES[value_expr]
    return int(value_expr, 0)


def load_error_codes(error_codes_csv: Path) -> dict[int, str]:
    mapping = {}
    with error_codes_csv.open(newline="", encoding="utf-8") as csv_file:
        reader = csv.reader(csv_file, skipinitialspace=True)
        for row in reader:
            if len(row) < 2:
                continue

            name = row[0].strip()
            value = row[1].strip()
            if not name or not value:
                continue

            mapping[int(value, 0)] = name

    return mapping


def validate_existing_file(path: Path, description: str) -> Path:
    resolved_path = path.resolve()
    if not resolved_path.is_file():
        sys.exit(f"{description} not found: {path}")

    return resolved_path


def read_named_register(probe: test_probe.Probe, register_kind: str) -> int:
    last_error = None

    for register_name in REGISTER_CANDIDATES[register_kind]:
        try:
            return probe.read_register("dcsu", register_name)
        except Exception as exc:  # noqa: BLE001
            last_error = exc

    tried = ", ".join(REGISTER_CANDIDATES[register_kind])
    raise RuntimeError(
        f"Unable to read {register_kind} from DCSU. Tried: {tried}"
    ) from last_error


def read_snapshot(probe: test_probe.Probe) -> BootSnapshot:
    return BootSnapshot(
        boot_info=read_named_register(probe, "boot_info"),
        error_code=read_named_register(probe, "sw_defined1"),
    )


def decode_status(
    snapshot: BootSnapshot,
    postcode_names: dict[int, str],
    error_names: dict[int, str],
) -> DecodedStatus:
    major_postcode = (snapshot.boot_info >> POSTCODE_MAJOR_OFFSET) & (
        POSTCODE_MAJOR_MASK
    )
    minor_postcode = snapshot.boot_info & POSTCODE_MINOR_MASK

    return DecodedStatus(
        snapshot=snapshot,
        major_postcode=major_postcode,
        major_name=postcode_names.get(major_postcode, "UNKNOWN_MAJOR_POSTCODE"),
        minor_postcode=minor_postcode,
        error_name=error_names.get(snapshot.error_code),
    )


def format_status(
    decoded: DecodedStatus,
    include_timestamp: bool,
) -> str:
    prefix = ""
    if include_timestamp:
        timestamp = datetime.now(timezone.utc).astimezone().isoformat(
            timespec="seconds"
        )
        prefix = f"[{timestamp}] "

    error_suffix = ""
    if decoded.snapshot.error_code == 0:
        error_suffix = " (no error recorded)"
    elif decoded.error_name is not None:
        error_suffix = f" ({decoded.error_name})"
    else:
        error_suffix = " (unknown code)"

    return (
        f"{prefix}"
        f"BOOT_INFO=0x{decoded.snapshot.boot_info:08x} "
        f"major=0x{decoded.major_postcode:02x}({decoded.major_name}) "
        f"minor=0x{decoded.minor_postcode:06x} "
        f"SW_DEFINED1=0x{decoded.snapshot.error_code:08x}{error_suffix}"
    )


def print_snapshot(
    snapshot: BootSnapshot,
    postcode_names: dict[int, str],
    error_names: dict[int, str],
) -> None:
    decoded = decode_status(snapshot, postcode_names, error_names)
    print(
        format_status(
            decoded,
            include_timestamp=True,
        ),
        flush=True,
    )


def release_model_execution(probe: test_probe.Probe) -> None:
    model = getattr(probe, "model", None)
    run_model = getattr(model, "run", None)
    if not callable(run_model):
        raise RuntimeError("Selected probe backend cannot release a paused model")

    run_model(blocking=False)


def is_disconnect_error(exc: BaseException) -> bool:
    current = exc
    while current is not None:
        error_message = str(current).lower()
        if (
            current.__class__.__name__ == "IrisError"
            and (
                "not connected" in error_message
                or "e_not_connected" in error_message
                or "connection is closed" in error_message
            )
        ):
            return True
        current = current.__cause__

    return False


def setup_probe(probe: test_probe.Probe, args: argparse.Namespace) -> int:
    old_signal_handler = signal.signal(
        signal.SIGALRM,
        _handle_connection_timeout,
    )
    signal.setitimer(signal.ITIMER_REAL, CONNECTION_TIMEOUT_S)

    try:
        try:
            probe.setup_from_args(args, initialize_cpus=args.watch)
        except TypeError:
            probe.setup_from_args(args)
    except ConnectionTimeoutError:
        print(
            "Timed out waiting for the probe backend to connect",
            file=sys.stderr,
        )
        return 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old_signal_handler)

    return 0


def watch_snapshots(
    probe: test_probe.Probe,
    postcode_names: dict[int, str],
    error_names: dict[int, str],
) -> int:
    last_snapshot = read_snapshot(probe)
    print_snapshot(last_snapshot, postcode_names, error_names)

    release_model_execution(probe)
    return poll_snapshots(
        probe,
        postcode_names,
        error_names,
        last_snapshot,
    )


def poll_snapshots(
    probe: test_probe.Probe,
    postcode_names: dict[int, str],
    error_names: dict[int, str],
    last_snapshot: BootSnapshot | None = None,
) -> int:
    while True:
        try:
            snapshot = read_snapshot(probe)
        except Exception as exc:  # noqa: BLE001
            if last_snapshot is not None and is_disconnect_error(exc):
                return 0
            raise

        if snapshot != last_snapshot:
            print_snapshot(snapshot, postcode_names, error_names)
            last_snapshot = snapshot

        time.sleep(WATCH_INTERVAL_S)


def main() -> int:
    probe, args = parse_args()
    error_codes_csv = validate_existing_file(
        args.error_codes_csv,
        "error_codes_mapping.csv",
    )
    postcode_header = validate_existing_file(
        args.postcode_header,
        "rse_postcodes.h",
    )
    postcode_names = parse_rse_major_postcodes(postcode_header)
    error_names = load_error_codes(error_codes_csv)

    try:
        setup_status = setup_probe(probe, args)
        if setup_status != 0:
            return setup_status

        if args.watch:
            return watch_snapshots(probe, postcode_names, error_names)

        snapshot = read_snapshot(probe)
        decoded = decode_status(snapshot, postcode_names, error_names)
        print(
            format_status(
                decoded,
                include_timestamp=False,
            )
        )
        print(f"error_codes_mapping.csv: {error_codes_csv}")
        print(f"rse_postcodes.h: {postcode_header}")
    except KeyboardInterrupt:
        return 130
    finally:
        try:
            probe.disconnect(release_model=False)
        except TypeError:
            probe.disconnect()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
