#!/usr/bin/python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

def _coalesce_diff_sequences(actual: bytes, expected: bytes) -> list[tuple[int, bytes, bytes]]:
    max_common_length = min(len(actual), len(expected))
    sequences: list[tuple[int, bytes, bytes]] = []
    sequence_start = None

    for offset in range(max_common_length):
        if actual[offset] == expected[offset]:
            if sequence_start is not None:
                sequences.append(
                    (
                        sequence_start,
                        actual[sequence_start:offset],
                        expected[sequence_start:offset],
                    )
                )
                sequence_start = None
            continue

        if sequence_start is None:
            sequence_start = offset

    if sequence_start is not None:
        sequences.append(
            (
                sequence_start,
                actual[sequence_start:max_common_length],
                expected[sequence_start:max_common_length],
            )
        )

    if len(actual) != len(expected):
        start = max_common_length
        sequences.append((start, actual[start:], expected[start:]))

    return sequences


def describe_binary_mismatch(
    actual: bytes,
    expected: bytes,
    max_sequences_to_print: int = 10,
) -> str:
    if actual == expected:
        return "binaries match"

    diff_sequences = _coalesce_diff_sequences(actual, expected)
    if len(diff_sequences) < max_sequences_to_print:
        return "\n".join(
            f"0x{offset:04x}: actual={actual_bytes.hex()} expected={
                expected_bytes.hex()}"
            for offset, actual_bytes, expected_bytes in diff_sequences
        )

    total_bytes = max(len(actual), len(expected))
    differing_bytes = sum(max(len(actual_bytes), len(expected_bytes))
                          for _, actual_bytes, expected_bytes in diff_sequences)
    differing_percentage = (100.0 * differing_bytes) / \
        total_bytes if total_bytes else 0.0
    return f"binaries differ in {differing_percentage:.2f}% of bytes"
