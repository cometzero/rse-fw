#!/usr/bin/python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

from __future__ import annotations

from .. import framework
from . import error_codes

import logging

logger = logging.getLogger(__name__)

def test_passed(message: str = "") -> framework.TestResult:
    logger.info("passed " + message)
    return framework.TestResult(framework.Result.TEST_PASSED, message)


def test_failed(message: str) -> framework.TestResult:
    dcsu_error = error_codes.get_dcsu_error_string()
    if dcsu_error is not None:
        message = f"{message}: {dcsu_error}" if message else dcsu_error

    return framework.TestResult(framework.Result.TEST_FAILED, message)


def test_skipped(message: str = "") -> framework.TestResult:
    logger.info("skipped " + message)
    return framework.TestResult(framework.Result.TEST_SKIPPED, message)


def test_known_issue(jira_issue_id: str, message: str = "") -> framework.TestResult | None:
    full_message = f"{message} Jira: {jira_issue_id}" if message else f"Jira: {jira_issue_id}"

    args = framework.get_args()
    if args is not None and not args.skip_known_issues:
        logger.warning("known issue handling disabled " + full_message)
        return None

    logger.info("known issue " + full_message)
    return framework.TestResult(framework.Result.TEST_KNOWN_ISSUE, full_message)


def test_assert(condition: bool, message: str):
    if not condition:
        logger.error("failed" + message)
        raise framework.TestAssertionError(test_failed(message))
