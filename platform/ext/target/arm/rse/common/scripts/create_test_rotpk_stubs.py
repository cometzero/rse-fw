#!/usr/bin/env python3
# -------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
# -------------------------------------------------------------------------------

import sign_data
import argparse
import hashlib
import sys
from pathlib import Path

TOOLS_MODULES = Path(__file__).resolve().parents[7] / "tools" / "modules"
sys.path.insert(0, str(TOOLS_MODULES))


HASH_ALGS = {
    "SHA256": hashlib.sha256,
    "SHA384": hashlib.sha384,
}

ROTPK_TYPES = {
    "ECDSA": 0b00,
    "LMS": 0b01,
    "MLDSA": 0b10,
}

ROTPK_POLICIES = {
    "SIG_OPTIONAL": 0b00,
    "SIG_REQUIRED": 0b01,
}

ROTPK_HASH_ALGS = {
    "SHA256": 0b00,
    "SHA384": 0b01,
}


class RotpkEntry:
    def __init__(self, idx: int, rotpk_hash: bytes, rotpk_type: str, hash_alg: str,
                 policy: str):
        self.idx = idx
        self.rotpk_hash = rotpk_hash
        self.rotpk_type = rotpk_type
        self.hash_alg = hash_alg
        self.policy = policy


def format_bytes(data: bytes) -> str:
    return ", ".join(f"0x{byte:02x}" for byte in data)


def get_rotpk_hash(sign_key: str, sign_alg: str, hash_alg: str) -> bytes:
    pubkey = sign_data.get_pubkey(sign_key=sign_key, sign_alg=sign_alg)
    return HASH_ALGS[hash_alg](pubkey).digest()


def get_rotpk_hash_from_file(path: str, hash_alg: str) -> bytes:
    rotpk_hash = Path(path).read_bytes()
    expected_len = HASH_ALGS[hash_alg]().digest_size

    if len(rotpk_hash) != expected_len:
        raise ValueError(f"{path} does not contain a {hash_alg} ROTPK hash")

    return rotpk_hash


def get_rotpk_entries(sign_keys: list[list[str]], hash_files: list[list[str]]) -> list[RotpkEntry]:
    rotpk_entries = {}

    for idx, sign_key, sign_alg, hash_alg, policy in sign_keys:
        rotpk_entries[int(idx)] = RotpkEntry(
            int(idx),
            get_rotpk_hash(sign_key, sign_alg, hash_alg),
            sign_alg,
            hash_alg,
            policy,
        )

    for idx, hash_file, rotpk_type, hash_alg, policy in hash_files:
        rotpk_entries[int(idx)] = RotpkEntry(
            int(idx),
            get_rotpk_hash_from_file(hash_file, hash_alg),
            rotpk_type,
            hash_alg,
            policy,
        )

    return [rotpk_entries[idx] for idx in sorted(rotpk_entries)]


def get_rotpk_policy_word(rotpk_entries: list[RotpkEntry]) -> int:
    policy_word = 0

    for entry in rotpk_entries:
        policy_word |= ROTPK_TYPES[entry.rotpk_type] << (2 * entry.idx)
        policy_word |= ROTPK_HASH_ALGS[entry.hash_alg] << (12 + entry.idx)
        policy_word |= ROTPK_POLICIES[entry.policy] << (18 + entry.idx)

    return policy_word


def emit_area(f, domain: str, rotpk_entries: list[RotpkEntry]) -> None:
    area_type = f"struct rse_otp_{domain}_rotpk_area_t"
    policy_field = f"{domain}_rotpk_policies"

    if not rotpk_entries:
        f.write(f"const {area_type} test_rotpk_{domain}_area = {{0}};\n\n")
        return

    f.write(f"const {area_type} test_rotpk_{domain}_area = {{\n")
    f.write(f"    .{policy_field} = 0x{
            get_rotpk_policy_word(rotpk_entries):08x},\n")
    f.write("    .rotpk = {\n")
    for entry in rotpk_entries:
        f.write(
            f"        [{entry.idx}] = {{ {format_bytes(entry.rotpk_hash)} }},\n")
    f.write("    },\n")
    f.write("};\n\n")


def main() -> int:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--output-file", required=True)
    parser.add_argument("--cm-sign-key", nargs=5, action="append", default=[],
                        metavar=("IDX", "SIGN_KEY", "SIGN_ALG", "HASH_ALG", "POLICY"))
    parser.add_argument("--cm-hash-file", nargs=5, action="append", default=[],
                        metavar=("IDX", "HASH_FILE", "ROTPK_TYPE", "HASH_ALG", "POLICY"))
    parser.add_argument("--dm-sign-key", nargs=5, action="append", default=[],
                        metavar=("IDX", "SIGN_KEY", "SIGN_ALG", "HASH_ALG", "POLICY"))
    parser.add_argument("--dm-hash-file", nargs=5, action="append", default=[],
                        metavar=("IDX", "HASH_FILE", "ROTPK_TYPE", "HASH_ALG", "POLICY"))
    args = parser.parse_args()

    cm_rotpk_entries = get_rotpk_entries(args.cm_sign_key, args.cm_hash_file)
    dm_rotpk_entries = get_rotpk_entries(args.dm_sign_key, args.dm_hash_file)

    output = Path(args.output_file)
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("w", encoding="utf-8") as f:
        f.write(
            "/*\n"
            " * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors\n"
            " *\n"
            " * SPDX-License-Identifier: BSD-3-Clause\n"
            " *\n"
            " */\n\n"
            "#include \"test_rotpk_stubs.h\"\n\n"
        )

        emit_area(f, "cm", cm_rotpk_entries)
        emit_area(f, "dm", dm_rotpk_entries)

    return 0


if __name__ == "__main__":
    sys.exit(main())
