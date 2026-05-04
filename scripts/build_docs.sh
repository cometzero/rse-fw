#!/usr/bin/env bash
#
# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

set -eo pipefail

SCRIPT_DIR=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
SOURCE_DIR=$(realpath "${SOURCE_DIR:-"$SCRIPT_DIR/.."}")
source "${SOURCE_DIR}/tools/util.sh"

${SOURCE_DIR}/scripts/pull_submodules.sh

set_default DOCS_BUILD_DIR "${BUILD_DIR}/docs"
mkdir -p "${DOCS_BUILD_DIR}"

setup_python_venv "${BUILD_DIR}/venv" "${SOURCE_DIR}[docs]"

log_cmd cmake -S "${SOURCE_DIR}/docs" -B "${DOCS_BUILD_DIR}"
log_cmd cmake --build "${DOCS_BUILD_DIR}" -- $@

if find "${DOCS_BUILD_DIR}" -name '*.html' -print -quit | grep -q .
then
    DOCS_BUILD_DIR="${DOCS_BUILD_DIR}" python3 - <<'PY'
import os
from pathlib import Path
import html5lib

build_dir = Path(os.environ["DOCS_BUILD_DIR"])
html_files = sorted(build_dir.rglob("*.html"))
parser = html5lib.HTMLParser(strict=True)

for html_file in html_files:
    with html_file.open("r", encoding="utf-8") as f:
        parser.parse(f)
    print(f"Validated HTML: {html_file}")
PY
fi
