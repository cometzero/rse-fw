# -------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
# -------------------------------------------------------------------------------

import argparse
import hashlib
import importlib.util
import re
import sys
from pathlib import Path
from typing import List, Optional, Set

SCRIPT_NAME = Path(__file__).name
ERROR_COLOR = "\033[31m"
RESET_COLOR = "\033[0m"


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


def load_rom_layout_helper():
    script_dir = Path(__file__).resolve().parent
    repo_root = script_dir.parents[2]
    helper_path = repo_root / "scripts" / "build" / "get_rse_rom_layout_value.py"
    spec = importlib.util.spec_from_file_location(
        "get_rse_rom_layout_value",
        helper_path,
    )
    if spec is None or spec.loader is None:
        raise ImportError(
            f"Unable to load get_rse_rom_layout_value from {helper_path}"
        )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def try_evaluate_macro(file_path: Path, macro_name: str) -> Optional[int]:
    macro_parser = load_macro_parser()
    regexp = rf"^\s*#define\s+{macro_name}\s+([A-Za-z0-9_xXa-fA-F()+\-*/ ]+?)(?:\s*/[/*].*)?$"
    value = macro_parser.evaluate_macro(str(file_path), regexp, 0, 1, bracketless=True)
    if value is None:
        return None

    return int(value)


def evaluate_rom_layout_macro(compile_commands_file: Path, macro_name: str) -> int:
    helper = load_rom_layout_helper()
    entry = helper.load_compile_command(compile_commands_file)
    return helper.parse_macro_value(entry, compile_commands_file, macro_name)


def calculate_rse_bl1_main_pad_size(compile_commands_file: Path) -> int:
    rom_size = evaluate_rom_layout_macro(compile_commands_file, "ROM_SIZE")
    rom_dma_ics_size = evaluate_rom_layout_macro(
        compile_commands_file,
        "ROM_DMA_ICS_SIZE",
    )
    rom_bl1_loader_code_size = evaluate_rom_layout_macro(
        compile_commands_file,
        "ROM_BL1_LOADER_CODE_SIZE",
    )

    return rom_size - rom_dma_ics_size - rom_bl1_loader_code_size


def iter_local_includes(file_path: Path):
    include_re = re.compile(r'^\s*#include\s+"([^"]+)"')

    with open(file_path, "r", encoding="utf-8") as config_file:
        for line in config_file:
            match = include_re.match(line)
            if match is not None:
                yield match.group(1)


def resolve_include(
    source_file: Path,
    include_name: str,
    include_dirs: List[Path],
) -> Optional[Path]:
    candidate = (source_file.parent / include_name).resolve()
    if candidate.is_file():
        return candidate

    for include_dir in include_dirs:
        candidate = (include_dir / include_name).resolve()
        if candidate.is_file():
            return candidate

    return None


def find_macro_value(file_path: Path,
                     macro_name: str,
                     include_dirs: List[Path],
                     visited: Optional[Set[Path]] = None) -> Optional[int]:
    if visited is None:
        visited = set()

    file_path = file_path.resolve()
    if file_path in visited or not file_path.is_file():
        return None
    visited.add(file_path)

    value = try_evaluate_macro(file_path, macro_name)
    if value is not None:
        return value

    for include_name in iter_local_includes(file_path):
        include_path = resolve_include(file_path, include_name, include_dirs)
        if include_path is None:
            continue

        value = find_macro_value(include_path, macro_name, include_dirs, visited)
        if value is not None:
            return value

    return None


def get_bl1_main_hash_alg(otp_config_file: Path) -> str:
    script_dir = Path(__file__).resolve().parent
    repo_root = script_dir.parents[2]
    include_dirs = [
        otp_config_file.parent,
        repo_root / "platform" / "ext" / "target" / "arm" / "rse" / "common",
    ]

    digest_bits = find_macro_value(
        otp_config_file,
        "RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG",
        include_dirs,
    )
    if digest_bits is None:
        raise ValueError(
            f"Unable to resolve RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG from {otp_config_file}"
        )

    hash_algs = {
        256: "SHA256",
        384: "SHA384",
        512: "SHA512",
    }
    try:
        return hash_algs[digest_bits]
    except KeyError as exc:
        raise ValueError(
            f"Unsupported BL1 main hash algorithm width {digest_bits}"
        ) from exc


def hash_binary_blob(blob: bytes, hash_alg: str) -> bytes:
    h = getattr(hashlib, hash_alg.lower())()
    h.update(blob)
    return h.digest()


def format_size_kib(size_bytes: int) -> str:
    return f"{size_bytes / 1024:.2f} KiB"


def main() -> None:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--input_file", required=True)
    parser.add_argument("--hash_output_file", required=True)
    parser.add_argument("--hash_alg")
    parser.add_argument("--otp_config_file")
    parser.add_argument("--compile_commands_file")
    parser.add_argument("--pad_to", type=lambda x: int(x, 0))
    args = parser.parse_args()

    if args.hash_alg is None and args.otp_config_file is None:
        raise ValueError("Either --hash_alg or --otp_config_file must be provided")

    with open(args.input_file, "rb") as in_file:
        image = in_file.read()

    if args.pad_to is not None:
        pad_to = args.pad_to
    else:
        if args.compile_commands_file is None:
            raise ValueError(
                "--compile_commands_file is required when --pad_to is omitted"
            )
        pad_to = calculate_rse_bl1_main_pad_size(
            Path(args.compile_commands_file)
        )
    if len(image) > pad_to:
        overflow = len(image) - pad_to
        raise ValueError(
            f"input_size exceeds pad_to {format_size_kib(pad_to)} "
            f"by {overflow} bytes"
        )
    if len(image) < pad_to:
        image = image + (b"\x00" * (pad_to - len(image)))

    hash_alg = args.hash_alg
    if hash_alg is None:
        hash_alg = get_bl1_main_hash_alg(Path(args.otp_config_file))

    digest = hash_binary_blob(image, hash_alg)

    with open(args.hash_output_file, "wb") as out_file:
        out_file.write(digest)


if __name__ == "__main__":
    try:
        main()
    except (ImportError, OSError, ValueError) as err:
        print(
            f"{ERROR_COLOR}{SCRIPT_NAME}: ***ERROR: {err}{RESET_COLOR}",
            file=sys.stderr,
        )
        sys.exit(1)
