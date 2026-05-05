#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#

import argparse
import struct
import sys
from pathlib import Path

IMAGE_HEADER_MAGIC = 0x96F3B83D
IMAGE_TLV_PROT_INFO_MAGIC = 0x6908
IMAGE_TLV_INFO_MAGIC = 0x6907
IMAGE_TLV_BIND_METADATA = 0x00A4
IMAGE_TLV_BIND_TAG = 0x00A5
PLACEHOLDER_LEN = 16
PLACEHOLDER_VALUE = b"\xFF" * PLACEHOLDER_LEN
TLV_INFO_STRUCT = struct.Struct("<HH")
TLV_ENTRY_STRUCT = struct.Struct("<HH")
IMAGE_HEADER_STRUCT = struct.Struct("<IIHHIIBBHI")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Append MCUboot image binding placeholder TLVs to images."
    )
    parser.add_argument("images", nargs="+", type=Path)
    return parser.parse_args()


def append_binding_placeholders(image_path: Path) -> bool:
    data = bytearray(image_path.read_bytes())
    if len(data) < IMAGE_HEADER_STRUCT.size:
        raise ValueError(f"{image_path}: image is smaller than the MCUboot header")

    (
        magic,
        _load_addr,
        hdr_size,
        protect_tlv_size,
        img_size,
        _flags,
        _ver_major,
        _ver_minor,
        _ver_revision,
        _ver_build_num,
    ) = IMAGE_HEADER_STRUCT.unpack_from(data, 0)

    if magic != IMAGE_HEADER_MAGIC:
        raise ValueError(f"{image_path}: invalid MCUboot image magic 0x{magic:08x}")

    prot_off = hdr_size + img_size
    prot_magic, prot_tlv_tot = TLV_INFO_STRUCT.unpack_from(data, prot_off)
    if prot_magic != IMAGE_TLV_PROT_INFO_MAGIC:
        raise ValueError(f"{image_path}: missing protected TLV info header")
    if prot_tlv_tot != protect_tlv_size:
        raise ValueError(
            f"{image_path}: protected TLV size mismatch "
            f"(header={protect_tlv_size}, info={prot_tlv_tot})"
        )

    unprot_off = prot_off + prot_tlv_tot
    unprot_magic, unprot_tlv_tot = TLV_INFO_STRUCT.unpack_from(data, unprot_off)
    if unprot_magic != IMAGE_TLV_INFO_MAGIC:
        raise ValueError(f"{image_path}: missing unprotected TLV info header")

    cursor = unprot_off + TLV_INFO_STRUCT.size
    unprot_end = unprot_off + unprot_tlv_tot
    present_types = set()

    while cursor + TLV_ENTRY_STRUCT.size <= unprot_end:
        tlv_type, tlv_len = TLV_ENTRY_STRUCT.unpack_from(data, cursor)
        present_types.add(tlv_type)
        cursor += TLV_ENTRY_STRUCT.size + tlv_len

    missing_types = []
    if IMAGE_TLV_BIND_METADATA not in present_types:
        missing_types.append(IMAGE_TLV_BIND_METADATA)
    if IMAGE_TLV_BIND_TAG not in present_types:
        missing_types.append(IMAGE_TLV_BIND_TAG)

    if not missing_types:
        return False

    append_size = len(missing_types) * (TLV_ENTRY_STRUCT.size + PLACEHOLDER_LEN)
    if unprot_end + append_size > len(data):
        raise ValueError(f"{image_path}: not enough space to append binding TLVs")

    erased_region = data[unprot_end : unprot_end + append_size]
    if any(byte != 0xFF for byte in erased_region):
        raise ValueError(f"{image_path}: append region is not erased")

    cursor = unprot_end
    for tlv_type in missing_types:
        TLV_ENTRY_STRUCT.pack_into(data, cursor, tlv_type, PLACEHOLDER_LEN)
        cursor += TLV_ENTRY_STRUCT.size
        data[cursor : cursor + PLACEHOLDER_LEN] = PLACEHOLDER_VALUE
        cursor += PLACEHOLDER_LEN

    TLV_INFO_STRUCT.pack_into(data, unprot_off, unprot_magic, unprot_tlv_tot + append_size)
    image_path.write_bytes(data)
    return True


def main() -> int:
    args = parse_args()
    updated = False

    for image_path in args.images:
        if append_binding_placeholders(image_path):
            print(f"Added binding TLVs to {image_path}")
            updated = True

    if not updated:
        print("Binding TLVs already present")

    return 0


if __name__ == "__main__":
    sys.exit(main())
