#!/usr/bin/env python3
# -------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
# -------------------------------------------------------------------------------

import argparse
import logging
import sys

from tfm_tools import c_include

try:
    from rse.persistent_data_config import Persistent_data_config
except ModuleNotFoundError:
    from modules.persistent_data_config import Persistent_data_config


logger = logging.getLogger("TF-M.{}".format(__name__))


script_description = """
Create a persistent data preload image with the provisioning message staging
status set to indicate that a BL1 main provisioning blob is pending.
"""


def main() -> None:
    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        description=script_description,
    )
    parser.add_argument(
        "--rse_persistent_data_layout_h_file",
        help="path to rse_persistent_data_layout.h",
        required=True,
    )
    parser.add_argument(
        "--rse_provisioning_message_status_h_file",
        help="path to rse_provisioning_message_status.h",
        required=True,
    )
    parser.add_argument(
        "--compile_commands_file",
        help="path to compile_commands.json",
        required=True,
    )
    parser.add_argument(
        "--persistent_data_output_file",
        help="file to output the persistent data binary to",
        required=True,
    )
    parser.add_argument(
        "--log_level",
        help="log level",
        required=False,
        default="ERROR",
        choices=logging._levelToName.values(),
    )

    args = parser.parse_args()
    logging.getLogger("TF-M").setLevel(args.log_level)
    logger.addHandler(logging.StreamHandler())

    compiler = c_include.get_compiler(
        args.compile_commands_file, "rse_persistent_data.c")
    includes = c_include.get_includes(
        args.compile_commands_file, "rse_persistent_data.c")
    defines = c_include.get_defines(
        args.compile_commands_file, "rse_persistent_data.c")

    persistent_data_config = Persistent_data_config.from_h_file(
        args.rse_persistent_data_layout_h_file,
        args.rse_provisioning_message_status_h_file,
        compiler,
        includes,
        defines,
    )
    persistent_data = persistent_data_config.create_persistent_data_preload()

    with open(args.persistent_data_output_file, "wb") as output_file:
        output_file.write(persistent_data.to_bytes())


if __name__ == "__main__":
    sys.exit(main())
