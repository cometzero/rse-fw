#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#

"""Inspect RSE boot progress and key DCSU diagnostic registers via IRIS.

The script attaches to a running FVP IRIS server, reads DCSU identity fields
(SoC UID, SoC family ID, IEEE ECID), BOOT_INFO, DEVICE_STATUS, and
SW_DEFINED1, decodes BOOT_INFO using explicit postcode header inputs, decodes
DEVICE_STATUS using an explicit rse_device_status.h input, and decodes
SW_DEFINED1 using an explicit error_codes_mapping.csv input.
"""

import argparse
import csv
import signal
import sys
import time
import types
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import re


REGISTER_CANDIDATES = {
    "soc_unique_id_lo": (
        "SOC_UNIQUE_ID0",
        "SOC_UNIQUE_ID[0]",
        "soc_unique_id0",
        "soc_unique_id[0]",
        "DCSU_Diagnostics_Registers.SOC_UNIQUE_ID0",
        "DCSU_Diagnostics_Registers.SOC_UNIQUE_ID[0]",
    ),
    "soc_unique_id_hi": (
        "SOC_UNIQUE_ID1",
        "SOC_UNIQUE_ID[1]",
        "soc_unique_id1",
        "soc_unique_id[1]",
        "DCSU_Diagnostics_Registers.SOC_UNIQUE_ID1",
        "DCSU_Diagnostics_Registers.SOC_UNIQUE_ID[1]",
    ),
    "soc_unique_id_top": (
        "SOC_FAMILY_ID0",
        "soc_family_id0",
        "DCSU_Diagnostics_Registers.SOC_FAMILY_ID0",
    ),
    "soc_family_id": (
        "SOC_FAMILY_ID1",
        "soc_family_id1",
        "DCSU_Diagnostics_Registers.SOC_FAMILY_ID1",
    ),
    "soc_serial_number_lo": (
        "SOC_SERIAL_NUMBER0",
        "SOC_SERIAL_NUMBER[0]",
        "soc_serial_number0",
        "soc_serial_number[0]",
        "DCSU_Diagnostics_Registers.SOC_SERIAL_NUMBER0",
        "DCSU_Diagnostics_Registers.SOC_SERIAL_NUMBER[0]",
    ),
    "soc_serial_number_hi": (
        "SOC_SERIAL_NUMBER1",
        "SOC_SERIAL_NUMBER[1]",
        "soc_serial_number1",
        "soc_serial_number[1]",
        "DCSU_Diagnostics_Registers.SOC_SERIAL_NUMBER1",
        "DCSU_Diagnostics_Registers.SOC_SERIAL_NUMBER[1]",
    ),
    "boot_info": (
        "BOOT_INFO",
        "boot_info",
        "DCSU_Diagnostics_Registers.BOOT_INFO",
    ),
    "device_status": (
        "DEVICE_STATUS",
        "device_status",
        "DCSU_Diagnostics_Registers.DEVICE_STATUS",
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

KNOWN_ENUM_VALUES = {
    "UINT8_MAX": 0xFF,
    "RSE_POSTCODE_VALUE_INVALID": 0xFF,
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
    test_framework_dir = repo_root / "tests/python_framework"
    test_framework_package = types.ModuleType("test_framework")
    test_framework_package.__path__ = [str(test_framework_dir)]
    sys.modules["test_framework"] = test_framework_package

    import test_framework.probe as test_probe


@dataclass(frozen=True)
class BootSnapshot:
    soc_unique_id_words: tuple[int, int, int]
    soc_family_id: int
    soc_serial_number: int
    boot_info: int
    device_status: int
    error_code: int


@dataclass(frozen=True)
class DecodedStatus:
    snapshot: BootSnapshot
    device_status_code: int
    device_status_name: str | None
    major_postcode: int
    major_name: str
    minor_postcode: int
    minor_name: str
    error_name: str | None


@dataclass(frozen=True)
class PostcodeConfig:
    major_offset: int
    major_mask: int
    minor_offset: int
    minor_mask: int
    major_names: dict[int, str]
    minor_names: dict[int, str]


@dataclass(frozen=True)
class DeviceStatusConfig:
    code_shift: int
    code_mask: int
    code_names: dict[int, str]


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
        help="Path to rse_postcodes.h used to decode BOOT_INFO minor postcodes.",
    )
    parser.add_argument(
        "--postcode-values-header",
        type=Path,
        help=(
            "Path to the platform rse_postcode_values.h used to decode "
            "BOOT_INFO major postcodes."
        ),
    )
    parser.add_argument(
        "--device-status-header",
        type=Path,
        required=True,
        help="Path to rse_device_status.h used to decode DEVICE_STATUS.",
    )
    parser.add_argument(
        "--watch",
        action="store_true",
        help="Poll continuously and print when BOOT_INFO or SW_DEFINED1 change",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print the decode input file paths after the status dump.",
    )
    return probe, parser.parse_args()


def read_header_with_includes(header_path: Path) -> str:
    repo_root = find_repo_root(Path(__file__).resolve().parent)
    common_dir = repo_root / "platform/ext/target/arm/rse/common"
    include_roots = (header_path.parent, common_dir)
    seen = set()

    def read_one(path: Path) -> str:
        path = path.resolve()
        if path in seen:
            return ""
        seen.add(path)

        text = path.read_text(encoding="utf-8")
        result = []
        for line in text.splitlines():
            include_match = re.match(r'\s*#include\s+"([^"]+)"', line)
            if include_match is not None:
                include_name = include_match.group(1)
                for include_root in include_roots:
                    include_path = include_root / include_name
                    if include_path.is_file():
                        result.append(read_one(include_path))
                        break
            result.append(line)

        return "\n".join(result)

    return read_one(header_path)


def remove_c_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"//.*", "", text)


def parse_macros(header_path: Path) -> dict[str, str]:
    text = read_header_with_includes(header_path)
    text = remove_c_comments(text)
    text = text.replace("\\\n", " ")
    macros = {}

    for match in re.finditer(
        r"^\s*#define[ \t]+(?P<name>[A-Za-z_][A-Za-z0-9_]*)[ \t]+(?P<value>.+)$",
        text,
        re.MULTILINE,
    ):
        macros[match.group("name")] = match.group("value").strip()

    return macros


def parse_macro_value(value_expr: str, macros: dict[str, str]) -> int:
    value_expr = value_expr.strip()
    if value_expr in KNOWN_ENUM_VALUES:
        return KNOWN_ENUM_VALUES[value_expr]
    if value_expr in macros:
        return parse_macro_value(macros[value_expr], macros)

    value_expr = re.sub(
        r"\b(0[xX][0-9A-Fa-f]+|\d+)([uUlL]+)\b",
        r"\1",
        value_expr,
    )

    identifiers = set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", value_expr))
    for identifier in identifiers:
        if identifier in KNOWN_ENUM_VALUES:
            replacement = str(KNOWN_ENUM_VALUES[identifier])
        elif identifier in macros:
            replacement = str(parse_macro_value(macros[identifier], macros))
        else:
            continue

        value_expr = re.sub(
            rf"\b{re.escape(identifier)}\b",
            f"({replacement})",
            value_expr,
        )

    if not re.fullmatch(r"[0-9A-Fa-fxX()<>&|+\-*/%~ \t]+", value_expr):
        raise ValueError(f"Unsupported macro expression: {value_expr}")

    return int(eval(value_expr, {"__builtins__": None}, {}))


def parse_rse_major_postcodes(header_path: Path) -> dict[int, str]:
    text = header_path.read_text(encoding="utf-8")
    match = re.search(
        r"enum\s+rse_major_postcode_t\s*\{(?P<body>.*?)\};",
        text,
        re.DOTALL,
    )
    if match is None:
        raise RuntimeError(
            f"Failed to find rse_major_postcode_t in {header_path}")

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


def parse_enum_value(value_expr: str, macros: dict[str, str] | None = None) -> int:
    value_expr = value_expr.strip()
    if value_expr in KNOWN_ENUM_VALUES:
        return KNOWN_ENUM_VALUES[value_expr]
    if macros is not None and value_expr in macros:
        return parse_macro_value(macros[value_expr], macros)
    return int(value_expr, 0)


def parse_named_enum(
    header_path: Path,
    enum_name: str,
    macros: dict[str, str] | None = None,
) -> dict[int, str]:
    text = read_header_with_includes(header_path)
    text = remove_c_comments(text)
    match = re.search(
        rf"enum\s+{re.escape(enum_name)}\s*\{{(?P<body>.*?)\}};",
        text,
        re.DOTALL,
    )
    if match is None:
        raise RuntimeError(f"Failed to find {enum_name} in {header_path}")

    current_value = -1
    result = {}

    for raw_line in match.group("body").splitlines():
        line = raw_line.strip().rstrip(",")
        if not line:
            continue

        name, separator, value_expr = line.partition("=")
        name = name.strip()
        value_expr = value_expr.strip()

        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            continue

        if separator:
            current_value = parse_enum_value(value_expr, macros)
        else:
            current_value += 1

        if not name.startswith("_"):
            result[current_value] = name

    return result


def parse_rse_minor_postcodes(header_path: Path) -> dict[int, str]:
    text = header_path.read_text(encoding="utf-8")
    match = re.search(
        r"enum\s+rse_startup_minor_postcode_t\s*\{(?P<body>.*?)\};",
        text,
        re.DOTALL,
    )
    if match is None:
        raise RuntimeError(
            f"Failed to find rse_startup_minor_postcode_t in {header_path}"
        )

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


def parse_postcode_config(
    postcode_header: Path,
    postcode_values_header: Path | None,
) -> PostcodeConfig:
    minor_names = parse_rse_minor_postcodes(postcode_header)

    if postcode_values_header is None:
        major_names = parse_rse_major_postcodes(postcode_header)
        return PostcodeConfig(
            major_offset=24,
            major_mask=0xFF,
            minor_offset=0,
            minor_mask=0x00FFFFFF,
            major_names=major_names,
            minor_names=minor_names,
        )

    macros = parse_macros(postcode_values_header)
    major_offset = parse_macro_value("RSE_POSTCODE_MAJ_OFFSET", macros)
    major_width = parse_macro_value("RSE_POSTCODE_MAJ_WIDTH", macros)
    minor_offset = parse_macro_value("RSE_POSTCODE_MIN_OFFSET", macros)
    minor_width = parse_macro_value("RSE_POSTCODE_MIN_WIDTH", macros)

    major_names = {}
    for name, value_expr in macros.items():
        if not name.startswith("RSE_MAJOR_POSTCODE_"):
            continue

        value = parse_macro_value(value_expr, macros)
        if value == parse_macro_value("RSE_POSTCODE_VALUE_INVALID", macros):
            continue

        major_names[value] = name

    return PostcodeConfig(
        major_offset=major_offset,
        major_mask=(1 << major_width) - 1,
        minor_offset=minor_offset,
        minor_mask=(1 << minor_width) - 1,
        major_names=major_names,
        minor_names=minor_names,
    )


def parse_device_status_config(header_path: Path) -> DeviceStatusConfig:
    macros = parse_macros(header_path)
    code_shift = parse_macro_value("RSE_DEVICE_STATUS_CODE_SHIFT", macros)
    code_mask = parse_macro_value("RSE_DEVICE_STATUS_CODE_MASK", macros)
    code_names = parse_named_enum(
        header_path,
        "rse_device_status_code",
        macros=macros,
    )

    return DeviceStatusConfig(
        code_shift=code_shift,
        code_mask=code_mask,
        code_names=code_names,
    )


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


def normalize_platform_error_name(name: str) -> str:
    return name.removeprefix("TFM_PLAT_ERR_")


def decode_device_status(
    device_status: int,
    device_status_config: DeviceStatusConfig,
) -> tuple[int, str | None]:
    device_status_code = (
        (device_status & device_status_config.code_mask)
        >> device_status_config.code_shift
    )
    device_status_name = device_status_config.code_names.get(
        device_status_code)
    return device_status_code, device_status_name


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


def read_register_pair(
    probe: test_probe.Probe,
    low_register_kind: str,
    high_register_kind: str,
) -> int:
    low_word = read_named_register(probe, low_register_kind)
    high_word = read_named_register(probe, high_register_kind)
    return low_word | (high_word << 32)


def read_register_triple(
    probe: test_probe.Probe,
    low_register_kind: str,
    mid_register_kind: str,
    high_register_kind: str,
) -> tuple[int, int, int]:
    return (
        read_named_register(probe, low_register_kind),
        read_named_register(probe, mid_register_kind),
        read_named_register(probe, high_register_kind),
    )


def read_snapshot(probe: test_probe.Probe) -> BootSnapshot:
    return BootSnapshot(
        soc_unique_id_words=read_register_triple(
            probe,
            "soc_unique_id_lo",
            "soc_unique_id_hi",
            "soc_unique_id_top",
        ),
        soc_family_id=read_named_register(probe, "soc_family_id"),
        soc_serial_number=read_register_pair(
            probe,
            "soc_serial_number_lo",
            "soc_serial_number_hi",
        ),
        boot_info=read_named_register(probe, "boot_info"),
        device_status=read_named_register(probe, "device_status"),
        error_code=read_named_register(probe, "sw_defined1"),
    )


def decode_status(
    snapshot: BootSnapshot,
    postcode_config: PostcodeConfig,
    device_status_config: DeviceStatusConfig,
    error_names: dict[int, str],
) -> DecodedStatus:
    (
        device_status_code,
        device_status_name,
    ) = decode_device_status(snapshot.device_status, device_status_config)
    major_postcode = (
        snapshot.boot_info >> postcode_config.major_offset
    ) & postcode_config.major_mask
    minor_postcode = (
        snapshot.boot_info >> postcode_config.minor_offset
    ) & postcode_config.minor_mask

    return DecodedStatus(
        snapshot=snapshot,
        device_status_code=device_status_code,
        device_status_name=device_status_name,
        major_postcode=major_postcode,
        major_name=postcode_config.major_names.get(
            major_postcode,
            "UNKNOWN_MAJOR_POSTCODE",
        ),
        minor_postcode=minor_postcode,
        minor_name=postcode_config.minor_names.get(
            minor_postcode,
            "UNKNOWN_MINOR_POSTCODE",
        ),
        error_name=error_names.get(snapshot.error_code),
    )


def format_status(
    decoded: DecodedStatus,
    include_timestamp: bool,
) -> str:
    lines = []
    title = "DCSU status"
    if include_timestamp:
        timestamp = datetime.now(timezone.utc).astimezone().isoformat(
            timespec="seconds"
        )
        title = f"DCSU status @ {timestamp}"

    lines.extend(
        (
            title,
            "=" * len(title),
        )
    )

    error_suffix = ""
    if decoded.snapshot.error_code == 0:
        error_suffix = " (no error recorded)"
    elif decoded.error_name is not None:
        error_suffix = f" ({decoded.error_name})"
    else:
        error_suffix = " (unknown code)"

    device_status_summary = f"0x{decoded.device_status_code:04x}"
    if decoded.device_status_code == 0:
        device_status_summary += " (no status recorded)"
    elif decoded.device_status_name is None:
        device_status_summary += " (unknown)"
    else:
        device_status_summary += f" ({decoded.device_status_name})"

    lines.extend(
        (
            f"  SoC UID         : 0x"
            f"{decoded.snapshot.soc_unique_id_words[2]:08x}_"
            f"{decoded.snapshot.soc_unique_id_words[1]:08x}_"
            f"{decoded.snapshot.soc_unique_id_words[0]:08x}",
            f"  SoC family ID   : 0x{decoded.snapshot.soc_family_id:08x}",
            f"  IEEE ECID       : 0x"
            f"{decoded.snapshot.soc_serial_number >> 32:08x}_"
            f"{decoded.snapshot.soc_serial_number & 0xFFFFFFFF:08x}",
            f"  Boot info       : 0x{decoded.snapshot.boot_info:08x}",
            f"    major         : 0x{decoded.major_postcode:02x} "
            f"({decoded.major_name})",
            f"    minor         : 0x{decoded.minor_postcode:06x} "
            f"({decoded.minor_name})",
            f"  Device status   : 0x{decoded.snapshot.device_status:08x}",
            f"    code          : {device_status_summary}",
            f"  SW defined1     : 0x{
                decoded.snapshot.error_code:08x}{error_suffix}",
        )
    )

    return "\n".join(lines)


def print_snapshot(
    snapshot: BootSnapshot,
    postcode_config: PostcodeConfig,
    device_status_config: DeviceStatusConfig,
    error_names: dict[int, str],
) -> None:
    decoded = decode_status(
        snapshot,
        postcode_config,
        device_status_config,
        error_names,
    )
    print(
        format_status(
            decoded,
            include_timestamp=True,
        )
        + "\n",
        end="",
        flush=True,
    )


def release_model_execution(probe: test_probe.Probe) -> None:
    model = getattr(probe, "model", None)
    run_model = getattr(model, "run", None)
    if not callable(run_model):
        raise RuntimeError(
            "Selected probe backend cannot release a paused model")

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
    postcode_config: PostcodeConfig,
    device_status_config: DeviceStatusConfig,
    error_names: dict[int, str],
) -> int:
    last_snapshot = read_snapshot(probe)
    print_snapshot(
        last_snapshot,
        postcode_config,
        device_status_config,
        error_names,
    )

    release_model_execution(probe)
    return poll_snapshots(
        probe,
        postcode_config,
        device_status_config,
        error_names,
        last_snapshot,
    )


def poll_snapshots(
    probe: test_probe.Probe,
    postcode_config: PostcodeConfig,
    device_status_config: DeviceStatusConfig,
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
            print_snapshot(
                snapshot,
                postcode_config,
                device_status_config,
                error_names,
            )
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
    postcode_values_header = None
    if args.postcode_values_header is not None:
        postcode_values_header = validate_existing_file(
            args.postcode_values_header,
            "rse_postcode_values.h",
        )
    device_status_header = validate_existing_file(
        args.device_status_header,
        "rse_device_status.h",
    )
    postcode_config = parse_postcode_config(
        postcode_header, postcode_values_header)
    device_status_config = parse_device_status_config(device_status_header)
    error_names = load_error_codes(error_codes_csv)

    try:
        setup_status = setup_probe(probe, args)
        if setup_status != 0:
            return setup_status

        if args.watch:
            return watch_snapshots(
                probe,
                postcode_config,
                device_status_config,
                error_names,
            )

        snapshot = read_snapshot(probe)
        decoded = decode_status(
            snapshot,
            postcode_config,
            device_status_config,
            error_names,
        )
        print(
            format_status(
                decoded,
                include_timestamp=True,
            )
        )
        if args.verbose:
            print(f"error_codes_mapping.csv: {error_codes_csv}")
            print(f"rse_postcodes.h: {postcode_header}")
            if postcode_values_header is not None:
                print(f"rse_postcode_values.h: {postcode_values_header}")
            print(f"rse_device_status.h: {device_status_header}")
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
