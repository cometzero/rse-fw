#!/usr/bin/env python3
# -------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
# -------------------------------------------------------------------------------

from rse.provisioning_message_config import Provisioning_message_config
import rse.provisioning_message_config as pmc
import sys

import argparse
from tfm_tools import arg_utils

import logging
logger = logging.getLogger("TF-M.{}".format(__name__))


script_description = """
Create a TP mode provisioning blob
"""


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False,
                                     formatter_class=argparse.ArgumentDefaultsHelpFormatter,
                                     description=script_description)

    parser.add_argument("--log_level", help="log level", required=False, default="ERROR",
                        choices=logging._levelToName.values())
    parser.add_argument("--bundle_output_file",
                        help="bundle output file", required=True)
    arg_utils.add_prefixed_argument(parser, "provisioning_code_elf", "",
                                    help="provisioning code image elf file",
                                    type=arg_utils.arg_type_elf_section(
                                        ["CODE", "DATA"]),
                                    required=True)
    pmc.add_arguments(parser, "", required=True,
                      message_type="RSE_PROVISIONING_MESSAGE_TYPE_BLOB")

    args = parser.parse_args()
    logging.basicConfig(level=args.log_level)

    kwargs = pmc.parse_args(args, prefix="")
    kwargs |= dict(zip(["code", "data"], arg_utils.get_arg(
        args, "provisioning_code_elf", "")))
    kwargs["secret_values"] = bytes(0)
    kwargs["blob_type"] = (
        kwargs["provisioning_message_config"]
        .RSE_PROVISIONING_AUTH_MSG_TYPE_SINGLE_LCS_PROVISIONING
    )

    out = pmc.create_blob_message(**kwargs)
    with open(args.bundle_output_file, "wb") as f:
        f.write(out)


if __name__ == "__main__":
    sys.exit(main())
