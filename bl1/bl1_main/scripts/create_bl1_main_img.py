# -------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
# -------------------------------------------------------------------------------

import argparse
import hashlib
from bl2.macro_parser import evaluate_macro
from tfm_tools.struct_pack import struct_pack


def hash_binary_blob(blob, hash_alg):
    hash = getattr(hashlib, hash_alg.lower())()
    hash.update(blob)
    return hash.digest()


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument(
        "--input_file", help="the image to process", required=True)
    parser.add_argument("--img_output_file",
                        help="image output file", required=True)
    parser.add_argument("--hash_output_file",
                        help="hash output file", required=True)
    parser.add_argument(
        "--hash_alg", help="Hash algorithm to use for measurement", required=True)
    parser.add_argument("--signing_layout_file",
                        help="signing layout file", required=True)
    args = parser.parse_args()

    with open(args.input_file, "rb") as in_file:
        bl1_main_code = in_file.read()

    bl1_main_partition_size = evaluate_macro(args.signing_layout_file,
                                             ".*(RE_BL1_MAIN_BIN_SIZE) = *(.*)",
                                             1, 2, True)['RE_BL1_MAIN_BIN_SIZE']

    image = struct_pack([bl1_main_code], pad_to=bl1_main_partition_size)
    hash = hash_binary_blob(image, args.hash_alg)

    with open(args.img_output_file, "wb") as img_out_file:
        img_out_file.write(image)

    with open(args.hash_output_file, "wb") as hash_out_file:
        hash_out_file.write(hash)

if __name__ == '__main__':
    main()
