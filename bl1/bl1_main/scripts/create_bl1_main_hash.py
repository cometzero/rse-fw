# -------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
# -------------------------------------------------------------------------------

import argparse
import hashlib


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

    if args.pad_to is not None:
        if len(image) > args.pad_to:
            raise ValueError(f"Input size {len(image)} exceeds pad_to {args.pad_to}")
        if len(image) < args.pad_to:
            image = image + (b"\x00" * (args.pad_to - len(image)))

    digest = hash_binary_blob(image, args.hash_alg)

    with open(args.hash_output_file, "wb") as out_file:
        out_file.write(digest)


if __name__ == "__main__":
    main()
