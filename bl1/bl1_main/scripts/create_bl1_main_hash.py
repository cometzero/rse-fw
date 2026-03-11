# -------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
# -------------------------------------------------------------------------------

import argparse
import hashlib
import importlib.util
from pathlib import Path


def load_macro_parser():
    script_dir = Path(__file__).resolve().parent
    repo_root = script_dir.parents[2]
    macro_parser_path = repo_root / "bl2" / "ext" / "mcuboot" / "scripts" / "macro_parser.py"
    spec = importlib.util.spec_from_file_location("macro_parser", macro_parser_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load macro_parser from {macro_parser_path}")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def evaluate_macro(file_path: Path, macro_name: str) -> int:
    macro_parser = load_macro_parser()
    regexp = rf"^\s*#define\s+{macro_name}\s+([A-Za-z0-9_xXa-fA-F()+\-*/ ]+?)(?:\s*/[/*].*)?$"
    value = macro_parser.evaluate_macro(str(file_path), regexp, 0, 1, bracketless=True)
    if value is None:
        raise ValueError(f"Unable to evaluate macro {macro_name} from {file_path}")

    return int(value)


def calculate_rse_bl1_main_pad_size() -> int:
    script_dir = Path(__file__).resolve().parent
    repo_root = script_dir.parents[2]
    platform_base_address = repo_root / "platform" / "ext" / "target" / "arm" / "rse" / "common" / "partition" / "platform_base_address.h"
    rse_memory_sizes = repo_root / "platform" / "ext" / "target" / "arm" / "rse" / "common" / "partition" / "rse_memory_sizes_common.h"

    rom_size = evaluate_macro(platform_base_address, "ROM_SIZE")
    rom_dma_ics_size = evaluate_macro(rse_memory_sizes, "ROM_DMA_ICS_SIZE")
    rom_bl1_loader_code_size = evaluate_macro(rse_memory_sizes, "ROM_BL1_LOADER_CODE_SIZE")

    return rom_size - rom_dma_ics_size - rom_bl1_loader_code_size


def hash_binary_blob(blob: bytes, hash_alg: str) -> bytes:
    h = getattr(hashlib, hash_alg.lower())()
    h.update(blob)
    return h.digest()


def main() -> None:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--input_file", required=True)
    parser.add_argument("--hash_output_file", required=True)
    parser.add_argument("--hash_alg", required=True)
    parser.add_argument("--pad_to", type=lambda x: int(x, 0))
    args = parser.parse_args()

    with open(args.input_file, "rb") as in_file:
        image = in_file.read()

    pad_to = args.pad_to if args.pad_to is not None else calculate_rse_bl1_main_pad_size()
    if len(image) > pad_to:
        raise ValueError(f"Input size {len(image)} exceeds pad_to {pad_to}")
    if len(image) < pad_to:
        image = image + (b"\x00" * (pad_to - len(image)))

    digest = hash_binary_blob(image, args.hash_alg)

    with open(args.hash_output_file, "wb") as out_file:
        out_file.write(digest)


if __name__ == "__main__":
    main()
