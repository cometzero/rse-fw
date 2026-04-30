#!/usr/bin/env python3
import argparse
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
import sys


HASH_SIZE = 48

def validate_hash_size(value: bytes, field_name: str, src: str) -> bytes:
    if len(value) != HASH_SIZE:
        raise ValueError(
            f"{field_name} for source {src} is {len(value)} bytes, expected {HASH_SIZE}"
        )
    return value


@dataclass(frozen=True)
class StashMeasurement:
    metadata: str
    svn: str  # Currently not used by RSE
    measurement: bytes
    context: bytes


STASH_RE = re.compile(
    r"\[STASH_MEASUREMENT\]\s+"
    r"metadata=(?P<metadata>[0-9a-fA-F]+)\s+"
    r"svn=(?P<svn>\d+)\s+"
    r"measurement=(?P<measurement>[0-9a-fA-F]+)\s+"
    r"context=(?P<context>[0-9a-fA-F]+)"
)


def normalize_hex(s: str) -> str:
    return re.sub(r"[^0-9a-fA-F]", "", s).upper()


def dedupe_preserve_order(items, key_fn):
    seen = set()
    out = []
    for item in items:
        key = key_fn(item)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def parse_fvp_log(path: Path) -> list[StashMeasurement]:
    records = []

    for line in path.read_text(errors="replace").splitlines():
        m = STASH_RE.search(line)
        if not m:
            continue

        records.append(
            StashMeasurement(
                metadata=bytes.fromhex(normalize_hex(m.group("metadata")))
                .decode("ascii")
                .rstrip("\x00"),
                svn=m.group("svn"),
                measurement=bytes.fromhex(normalize_hex(m.group("measurement"))),
                context=bytes.fromhex(normalize_hex(m.group("context"))),
            )
        )

    return dedupe_preserve_order(
        records,
        lambda r: (r.metadata, r.svn, r.measurement, r.context),
    )

def read_build_hash(path: Path, field_name: str) -> bytes:
    if not path.exists():
        raise FileNotFoundError(f"Missing {field_name} file: {path}")

    value = path.read_bytes()
    return validate_hash_size(value, field_name, str(path))


def find_build_hash_files(bin_dir: Path) -> list[Path]:
    result = subprocess.run(
        ["find", ".", "-name", "*_hash.bin"],
        cwd=bin_dir,
        check=True,
        capture_output=True,
        text=True,
    )

    hash_files = []
    for line in result.stdout.splitlines():
        if not line:
            continue

        path = (bin_dir / line).resolve()
        if path.is_file():
            hash_files.append(path)

    return sorted(hash_files)


def read_build_hashes(bin_dir: Path) -> dict[str, bytes]:
    build_hashes = {}

    for path in find_build_hash_files(bin_dir):
        key = str(path.relative_to(bin_dir))
        build_hashes[key] = read_build_hash(path, key)

    return build_hashes

def is_hash_in_measurements(hash_value: bytes, measurements: list[StashMeasurement]) -> bool:
    return any(obj.measurement == hash_value for obj in measurements)


def main():
    parser = argparse.ArgumentParser(
        description="Parse FVP and measured boot logs and compare measurements."
    )

    # Expected measurement format: [STASH_MEASUREMENT] metadata=XXXX svn=X measurement=XXXX context=XXXX
    parser.add_argument(
        "--fvp-log",
        type=Path,
        required=True,
        help="Path to the fvp log file containing measurements sent to Caliptra",
    )

    parser.add_argument(
        "--bin-dir",
        type=Path,
        help="Path to the build directory containing binaries",
    )

    args = parser.parse_args()

    if not args.fvp_log.exists():
        sys.exit(f"Error: {args.fvp_log} does not exist")
    if args.bin_dir is None:
        sys.exit("Error: --bin-dir is required")
    if not args.bin_dir.exists():
        sys.exit(f"Error: {args.bin_dir} does not exist")

    caliptra_measurements = parse_fvp_log(args.fvp_log)
    build_hashes = read_build_hashes(args.bin_dir)
    if not build_hashes:
        sys.exit(f"Error: no *_hash.bin files found under {args.bin_dir}")

    missing_binaries = []
    for filename, hash_value in build_hashes.items():
        if is_hash_in_measurements(hash_value, caliptra_measurements):
            print(f"Found {filename} in measurements sent to Caliptra")
        else:
            print(f"{filename} NOT found in measurements sent to Caliptra")
            missing_binaries.append(filename)

    if missing_binaries:
        print("\nBinaries not part of the measurements:")
        for filename in missing_binaries:
            print(filename)

    return len(missing_binaries)


if __name__ == "__main__":
    sys.exit(main())
