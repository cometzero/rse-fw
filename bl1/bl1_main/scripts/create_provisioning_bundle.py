# -------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
# -------------------------------------------------------------------------------

import argparse
from tfm_tools.struct_pack import struct_pack


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--bl2_encryption_key_input_file",
                        help="the key that BL2 was encrypted with", required=True)
    parser.add_argument("--bl2_signing_key_input_file",
                        help="the key that BL2 was signed with", required=False)
    parser.add_argument("--guk_input_file", help="the GUK", required=True)
    parser.add_argument("--bl1_main_padded_hash_input_file",
                        help="the hash of the final BL1 main image", required=True)
    parser.add_argument("--bl1_main_input_file",
                        help="the final BL1 main image", required=True)
    parser.add_argument("--bundle_output_file",
                        help="bundle output file", required=True)
    args = parser.parse_args()

    with open(args.bl2_encryption_key_input_file, "rb") as in_file:
        bl2_encryption_key = in_file.read()

    with open(args.guk_input_file, "rb") as in_file:
        guk = in_file.read()

    with open(args.bl1_main_padded_hash_input_file, "rb") as in_file:
        bl1_main_padded_hash = in_file.read()

    with open(args.bl1_main_input_file, "rb") as in_file:
        bl1_main = in_file.read()

    if args.bl2_signing_key_input_file:
        with open(args.bl2_signing_key_input_file, "rb") as in_file:
            # Remove the first 4 bytes since it's HSS info
            bl1_rotpk_0 = in_file.read()[4:]
    else:
        bl1_rotpk_0 = bytes(56)

    bl1_main_image_len = len(bl1_main).to_bytes(4, byteorder='little')

    bundle = struct_pack([
        int("0xC0DEFEED", 16).to_bytes(4, 'little'),
        bl2_encryption_key,
        guk,
        bl1_main_padded_hash,
        bl1_main,
        bl1_main_image_len,
        bl1_rotpk_0
    ])

    with open(args.bundle_output_file, "wb") as out_file:
        out_file.write(bundle)

if __name__ == "__main__":
    main()
