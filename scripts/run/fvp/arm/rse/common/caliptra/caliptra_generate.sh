#!/usr/bin/env bash
#
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Config
OUTPUT_DIR="$SCRIPT_DIR"
ROM_TAG="rom-2.1.0"
FW_TAG="fw-2.1.0"
ROM_LOG_OPTION="--rom-with-log"   # --rom-with-log or --rom-no-log

REPO_URL="https://github.com/chipsalliance/caliptra-sw"
CALIPTRA_ROM="$OUTPUT_DIR/caliptra-rom.bin"
CALIPTRA_FW_BUNDLE="$OUTPUT_DIR/caliptra-fw-bundle.bin"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

mkdir -p "$OUTPUT_DIR"

apply_patches() {
    local patch

    for patch in "$SCRIPT_DIR/patches/"*.patch; do
        # Return if there are no patches
        if [ ! -e "$patch" ]; then
            return
        fi

        if ! git apply --check "$patch"; then
            echo "Error: patch is not applicable to current checkout: $(basename "$patch")" >&2
            exit 1
        fi

        echo "Applying patch: $(basename "$patch")"
        git apply "$patch"
    done
}

echo "Cloning Caliptra into temporary folder: $TMP_DIR"

git clone "$REPO_URL" "$TMP_DIR/caliptra-sw" \
    --config submodule.recurse=true \
    --recurse-submodules=dpe

cd "$TMP_DIR/caliptra-sw"

echo "Checking out ROM tag: $ROM_TAG"
git checkout "$ROM_TAG"
git submodule update --init --recursive
apply_patches

echo "Building ROM"
if ! rm -f "$CALIPTRA_ROM"; then
    echo "Error: failed to delete $CALIPTRA_ROM" >&2
    exit 1
fi
cargo run -p caliptra-builder --release -- \
    "$ROM_LOG_OPTION" ${CALIPTRA_ROM}

echo "Checking out firmware tag: $FW_TAG"
git checkout "$FW_TAG"
git submodule update --init --recursive
apply_patches

echo "Building firmware bundle"
if ! rm -f "$CALIPTRA_FW_BUNDLE"; then
    echo "Error: failed to delete $CALIPTRA_FW_BUNDLE" >&2
    exit 1
fi
cargo run --release -p caliptra-builder -- \
    --fw ${CALIPTRA_FW_BUNDLE}

echo "Done."
