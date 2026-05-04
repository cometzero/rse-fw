#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

from setuptools import Extension, setup


setup(
    ext_modules=[
        Extension(
            "_iris_trace_decoder",
            ["scripts/code_coverage/_iris_trace_decoder.c"],
            extra_compile_args=["-O3"],
        )
    ]
)
