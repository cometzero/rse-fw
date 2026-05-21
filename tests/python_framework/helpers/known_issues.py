#!/usr/bin/python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

from __future__ import annotations

from typing import TYPE_CHECKING

from test_framework.lcs import LCS, TP_MODE

if TYPE_CHECKING:
    from test_framework.execution import BeforeState


def format_known_issue(jira_issue_id: str, message: str) -> str:
    return f"{message} Jira: {jira_issue_id}"


def has_known_issue(state: BeforeState) -> tuple[bool, str]:
    if state.lcs == LCS.LCM_LCS_RMA:
        return True, format_known_issue("IOTPSW-7994", "Boot in RMA fails")

    if state.lcs == LCS.LCM_LCS_SE and state.tp_mode == TP_MODE.LCM_TP_MODE_PCI:
        return True, format_known_issue("IOTPSW-7993", "Boot in SE/PCI fails")

    return False, ""
