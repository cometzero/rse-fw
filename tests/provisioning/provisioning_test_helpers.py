#!/usr/bin/env python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

import test_framework.framework as framework
import test_framework.synthetic_states as synthetic_states


def get_cm_provisioning_blob(tp_mode: framework.TP_MODE):
    return synthetic_states.get_provisioning_blob_for_state(
        framework.LCS.LCM_LCS_CM,
        tp_mode,
    )


def get_dm_provisioning_blob(tp_mode: framework.TP_MODE):
    return synthetic_states.get_provisioning_blob_for_state(
        framework.LCS.LCM_LCS_DM,
        tp_mode,
    )
