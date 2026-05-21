#!/usr/bin/python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

import csv
import logging
import os

from enum import Enum
from .. import probe as probe_module
from .output_helpers import test_assert, test_passed

logger = logging.getLogger(__name__)

_error_code_csv_file: str | None = None
_loaded_error_code_csv_file: str | None = None
_error_code_names: dict[int, str] = {}
_error_code_values: dict[str, int] = {}
_DCSU_BOOT_STAGE_REGISTER = "BOOT_INFO"
_DCSU_SW_DEFINED_1_REGISTER = "SW_DEFINDED1"  # No, this isn't a typo (here)


def validate_boot_fails(allowable_errors: list[str] = [], allowable_stages: list[str] = []):
    error_string = get_dcsu_error_string()
    boot_stage = get_boot_stage()

    test_assert(
        not allowable_stages or boot_stage in allowable_stages,
        f"DCSU reported boot stage {error_string} not in acceptable stages "
        f"{allowable_stages}",
    )

    test_assert(
        not allowable_errors or error_string in allowable_errors,
        f"DCSU reported boot failure error code {error_string} not in "
        f"acceptable errors {allowable_errors}",
    )

    test_assert(error_string != "TFM_PLAT_ERR_SUCCESS",
                f"DCSU reported boot success")

    return test_passed()


def set_error_code_csv_path(error_code_csv_file: str | None):
    global _error_code_csv_file
    global _loaded_error_code_csv_file
    global _error_code_names
    global _error_code_values

    if error_code_csv_file == _error_code_csv_file:
        return

    _error_code_csv_file = error_code_csv_file
    _loaded_error_code_csv_file = None
    _error_code_names = {}
    _error_code_values = {}


def _normalize_error_code_value(error_code: int | Enum) -> int:
    if isinstance(error_code, Enum):
        return int(error_code.value)

    return int(error_code)


def _load_error_code_names():
    global _loaded_error_code_csv_file
    global _error_code_names
    global _error_code_values

    if _loaded_error_code_csv_file == _error_code_csv_file:
        return

    _loaded_error_code_csv_file = _error_code_csv_file
    _error_code_names = {}
    _error_code_values = {}

    if _error_code_csv_file is None:
        raise RuntimeError("Error code CSV path was not configured")

    if not os.path.isfile(_error_code_csv_file):
        raise FileNotFoundError(f"Error code CSV file does not exist: {
                                _error_code_csv_file}")

    with open(_error_code_csv_file, newline="", encoding="utf-8") as csv_file:
        reader = csv.reader(csv_file, skipinitialspace=True)
        for row in reader:
            if len(row) < 2:
                continue

            name = row[0].strip()
            value = row[1].strip()

            if not name or not value:
                continue

            try:
                parsed_value = int(value, 0)
                _error_code_names[parsed_value] = name
                _error_code_values[name] = parsed_value
            except ValueError:
                logger.debug(
                    "Skipping malformed error code row in %s: %s",
                    _error_code_csv_file,
                    row,
                )

    if not _error_code_values:
        raise RuntimeError(f"No error codes were loaded from CSV: {
                           _error_code_csv_file}")


def validate_error_code_csv():
    _load_error_code_names()


def get_error_code_name(error_code: int | Enum) -> str | None:
    try:
        error_code_value = _normalize_error_code_value(error_code)
    except (TypeError, ValueError):
        return None

    _load_error_code_names()
    return _error_code_names.get(error_code_value)


def get_error_code_value(error_code_name: str) -> int | None:
    _load_error_code_names()
    return _error_code_values.get(error_code_name)


def _read_optional_dcsu_register(register_name: str) -> int | None:
    probe = probe_module.get_probe()
    if probe is None:
        return None

    try:
        return probe.read_register("dcsu", register_name)
    except ValueError as exc:
        logger.debug(
            "DCSU component is unavailable while reading %s: %s",
            register_name,
            exc,
        )
        return None
    except Exception:
        logger.debug("Failed to read DCSU register %s",
                     register_name, exc_info=True)
        return None


def get_dcsu_error_string() -> str | None:
    error_code = _read_optional_dcsu_register(_DCSU_SW_DEFINED_1_REGISTER)
    if error_code is None:
        return None

    if error_code == 0:
        return None

    return get_error_code_name(error_code) or hex(error_code)


def get_boot_stage() -> int | None:
    return _read_optional_dcsu_register(_DCSU_BOOT_STAGE_REGISTER)
