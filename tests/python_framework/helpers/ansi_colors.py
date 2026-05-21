# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

def red(text: str) -> str:
    return "\033[1;31m" + text + "\033[1;0m"


def green(text: str) -> str:
    return "\033[1;32m" + text + "\033[1;0m"


def yellow(text: str) -> str:
    return "\033[1;33m" + text + "\033[1;0m"


def blue(text: str) -> str:
    return "\033[1;34m" + text + "\033[1;0m"


def purple(text: str) -> str:
    return "\033[1;35m" + text + "\033[1;0m"


def cyan(text: str) -> str:
    return "\033[1;36m" + text + "\033[1;0m"


def bold(text: str) -> str:
    return "\033[1;01m" + text + "\033[1;0m"


def italic(text: str) -> str:
    return "\033[1;03m" + text + "\033[1;0m"


def underline(text: str) -> str:
    return "\033[1;04m" + text + "\033[1;0m"


def normal(text: str) -> str:
    return "\033[1;00m" + text + "\033[1;0m"


def plain(text: str) -> str:
    return "\033[1;10m" + text + "\033[1;0m"


def faint(text: str) -> str:
    return "\033[1;02m" + text + "\033[1;0m"


def url(text: str, link: str) -> str:
    return "\033]8;;{}\033\\{}\033]8;;\033\\".format(link, text)
