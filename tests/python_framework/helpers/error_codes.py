#!/usr/bin/python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

import csv
import logging
import os

from enum import Enum

logger = logging.getLogger(__name__)

_error_code_csv_file: str | None = None
_loaded_error_code_csv_file: str | None = None
_error_code_names: dict[int, str] = {}
_error_code_values: dict[str, int] = {}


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

    if _error_code_csv_file is None or not os.path.isfile(_error_code_csv_file):
        return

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
                logger.debug("Skipping malformed error code row in %s: %s", _error_code_csv_file, row)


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