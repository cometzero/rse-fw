#!/usr/bin/env python3
#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

import argparse

def format_bytes(data: bytes, width: int = 12) -> str:
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        line = ", ".join(f"0x{b:02x}" for b in chunk)
        lines.append("    " + line)
    return ",\n".join(lines)

def main() -> int:
    parser = argparse.ArgumentParser(description="Convert binary to C array.")
    parser.add_argument("--input", required=True, help="Input binary file")
    parser.add_argument("--output-c", required=True, help="Output C file")
    parser.add_argument("--output-h", required=True, help="Output header file")
    parser.add_argument("--symbol", required=True, help="C symbol base name")
    args = parser.parse_args()

    with open(args.input, "rb") as f:
        data = f.read()

    symbol = args.symbol
    array = format_bytes(data)

    with open(args.output_c, "w", encoding="utf-8") as fc:
        fc.write("#include <stddef.h>\n")
        fc.write("#include <stdint.h>\n")
        fc.write(f"const uint8_t {symbol}[] = {{\n{array}\n}};\n")
        fc.write(f"const size_t {symbol}_len = sizeof({symbol});\n")

    with open(args.output_h, "w", encoding="utf-8") as fh:
        fh.write("#pragma once\n")
        fh.write("#include <stddef.h>\n")
        fh.write("#include <stdint.h>\n")
        fh.write(f"extern const uint8_t {symbol}[];\n")
        fh.write(f"extern const size_t {symbol}_len;\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
