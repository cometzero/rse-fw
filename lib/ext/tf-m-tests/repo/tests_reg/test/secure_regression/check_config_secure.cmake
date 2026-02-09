#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

include(utils)

########################## Check Flags Input ###################################

tfm_invalid_config(TFM_PXN_ENABLE AND PS_TEST_NV_COUNTERS)
tfm_invalid_config((NOT INTERNAL_FLASH_AVAILABLE) AND PS_TEST_NV_COUNTERS)
tfm_invalid_config(INTERNAL_FLASH_AVAILABLE AND ALIASED_ITS_TEST_NV_COUNTERS)