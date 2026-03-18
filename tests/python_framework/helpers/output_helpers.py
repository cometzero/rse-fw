#!/usr/bin/python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

from .. import framework

import logging
logger = logging.getLogger(__name__)

def test_passed(message: str = "") -> framework.TestResult:
    logger.info("passed " + message)
    return framework.TestResult(framework.Result.TEST_PASSED, message)


def test_failed(message: str) -> framework.TestResult:
    return framework.TestResult(framework.Result.TEST_FAILED, message)


def test_skipped(message: str = "") -> framework.TestResult:
    logger.info("skipped " + message)
    return framework.TestResult(framework.Result.TEST_SKIPPED, message)


def test_assert(condition: bool, message: str):
    if not condition:
        logger.error("failed" + message)
        raise framework.TestAssertionError(test_failed(message))
