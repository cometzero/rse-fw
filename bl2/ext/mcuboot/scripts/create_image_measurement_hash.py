#! /usr/bin/env python3
#
# -------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
# -------------------------------------------------------------------------------

import argparse
import yaml

# Process imgtool's dumpinfo YAML output and create
# a binary file containing the measurement hash of the image.

HASH_TLV_TYPES = {
    'SHA256': 0x10,
    'SHA384': 0x11,
    'SHA512': 0x12,
}


def parse_measurement_from_yaml(imginfo):
    try:
        tlvs = imginfo["tlv_area"]["tlvs"]
    except (KeyError, TypeError) as exc:
        raise ValueError("Input YAML does not contain tlv_area.tlvs") from exc

    for tlv in tlvs:
        if tlv["type"] in HASH_TLV_TYPES.values():
            measurement_value = tlv["data"]
            return measurement_value

    raise ValueError("Input YAML does not contain a supported hash TLV.")


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--input_file", required=True)
    parser.add_argument("--hash_output_file", required=True)
    args = parser.parse_args()

    try:
        with open(args.input_file, "r") as in_file:
            data_in = in_file.read()
    except FileNotFoundError:
        raise ValueError("Input file not found ({})".format(args.input_file))

    measurement_hash = parse_measurement_from_yaml(yaml.safe_load(data_in))

    with open(args.hash_output_file, "wb") as out_file:
        out_file.write(measurement_hash)


if __name__ == "__main__":
    main()
