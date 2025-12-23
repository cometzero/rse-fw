#!/usr/bin/python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

import base64
import logging
logger = logging.getLogger("TF-M.{}".format(__name__))


def encode_key(key):
    return "AES-KW:" + base64.b64encode(key).decode('utf-8')


script_description = """
Encode a binary key into the format MCUBoot expects
"""


def main():
    import argparse
    from arg_utils import arg_type_bytes_from_file, arg_type_bytes_output_file

    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        description=script_description)
    parser.add_argument(
        "--input_key",
        help="key to convert",
        type=arg_type_bytes_from_file)
    parser.add_argument(
        "--output_key_file",
        help="file to output key to",
        type=arg_type_bytes_output_file)
    parser.add_argument(
        "--log_level",
        help="log level",
        required=False,
        default="ERROR",
        choices=logging._levelToName.values())

    args = parser.parse_args()
    logging.getLogger("TF-M").setLevel(args.log_level)
    logger.addHandler(logging.StreamHandler())

    args.output_key_file.write(encode_key(args.input_key).encode('utf-8'))


if __name__ == "__main__":
    exit(main())
