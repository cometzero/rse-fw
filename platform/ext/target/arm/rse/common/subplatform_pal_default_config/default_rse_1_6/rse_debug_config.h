/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __RSE_DEBUG_CONFIG_H__
#define __RSE_DEBUG_CONFIG_H__

#include "../default_base/rse_debug_default_config.h"

/* DCU word 1 covers DCU bits [63:32] */
#define WORD0_BASE 0
#define WORD1_BASE 32
#define WORD2_BASE 64
#define WORD3_BASE 96

#define RSE_DCU_WORD1_EXTERNAL_DEBUG_ENABLE         (1u << (32 - WORD1_BASE))
#define RSE_DCU_WORD1_INTERNAL_DEBUG_ENABLE         (1u << (34 - WORD1_BASE))
#define RSE_DCU_WORD1_INVASIVE_DEBUG_ENABLE         (1u << (36 - WORD1_BASE))
#define RSE_DCU_WORD1_NON_INVASIVE_DEBUG_ENABLE     (1u << (38 - WORD1_BASE))
#define RSE_DCU_WORD1_SECURE_DEBUG_ENABLE           (1u << (40 - WORD1_BASE))
#define RSE_DCU_WORD1_ROOT_DEBUG_ENABLE             (1u << (42 - WORD1_BASE))
#define RSE_DCU_WORD1_REALM_DEBUG_ENABLE            (1u << (44 - WORD1_BASE))
#define RSE_DCU_WORD1_SYSTEM_AGENT_DEBUG_ENABLE     (1u << (46 - WORD1_BASE))
#define RSE_DCU_WORD1_NS_PROTECTED_DEBUG_ENABLE     (1u << (48 - WORD1_BASE))

#define RSE_DCU_WORD1_AP_DEBUG_ENABLE               (1u << (50 - WORD1_BASE))
#define RSE_DCU_WORD1_AMB_DEBUG_ENABLE              (1u << (52 - WORD1_BASE))
#define RSE_DCU_WORD1_PCTL_DEBUG_ENABLE             (1u << (54 - WORD1_BASE))
#define RSE_DCU_WORD1_MCP_DEBUG_ENABLE              (1u << (56 - WORD1_BASE))
#define RSE_DCU_WORD1_MEM_DEBUG_ENABLE              (1u << (58 - WORD1_BASE))
#define RSE_DCU_WORD1_VPU_DEBUG_ENABLE              (1u << (60 - WORD1_BASE))
#define RSE_DCU_WORD1_DISP_DEBUG_ENABLE             (1u << (62 - WORD1_BASE))
#define RSE_DCU_WORD2_NPU_DEBUG_ENABLE              (1u << (64 - WORD2_BASE))
#define RSE_DCU_WORD2_ISP_DEBUG_ENABLE              (1u << (66 - WORD2_BASE))
#define RSE_DCU_WORD2_GPU_DEBUG_ENABLE              (1u << (68 - WORD2_BASE))
#define RSE_DCU_WORD2_TPIP_DEBUG_ENABLE             (1u << (70 - WORD2_BASE))
#define RSE_DCU_WORD2_SI_DEBUG_ENABLE               (1u << (72 - WORD2_BASE))


#define RSE_DCU_WORD3_CONF_TEST_ENABLE              (1U << (96 - WORD3_BASE))
#define RSE_DCU_WORD3_SECRET_TEST_ENABLE            (1U << (98 - WORD3_BASE))

#define RSE_DCU_WORD3_JTAG_ENABLE                   (1U << (102 - WORD3_BASE))
#define RSE_DCU_WORD3_SCAN_ENABLE                   (1U << (104 - WORD3_BASE))
#define RSE_DCU_WORD3_TRACE_ENABLE                  (1U << (106 - WORD3_BASE))
#define RSE_DCU_WORD3_SCAN_DUMP_ENABLE              (1U << (108 - WORD3_BASE))
#define RSE_DCU_WORD3_MBIST_ENABLE                  (1U << (110 - WORD3_BASE))

#undef LCM_DCU_PAIR_COUNT
#define LCM_DCU_PAIR_COUNT 48

/* The TAP should not be enabled without Arm permission */
#undef RSE_DEBUG_CONFIG_HIGH_VALUE_DEBUG_MASK
#define RSE_DEBUG_CONFIG_HIGH_VALUE_DEBUG_MASK \
{ \
    0x00000000, 0x00000000, 0x00000000, \
    RSE_DCU_WORD3_CONF_TEST_ENABLE | \
    RSE_DCU_WORD3_SECRET_TEST_ENABLE | \
    RSE_DCU_WORD3_JTAG_ENABLE | \
    RSE_DCU_WORD3_SCAN_ENABLE | \
    RSE_DCU_WORD3_TRACE_ENABLE | \
    RSE_DCU_WORD3_SCAN_DUMP_ENABLE | \
    RSE_DCU_WORD3_MBIST_ENABLE \
}

/* Debug domains which are in the Root or Realm PASes, or can issue transactions for those PASes */
#undef RSE_DEBUG_CONFIG_RESET_REQUIRED_MASK
#define RSE_DEBUG_CONFIG_RESET_REQUIRED_MASK \
{ \
    RSE_DEBUG_CONFIG_RSE_DEBUG_MASK[0], \
    RSE_DCU_WORD1_ROOT_DEBUG_ENABLE | \
    RSE_DCU_WORD1_REALM_DEBUG_ENABLE | \
    RSE_DCU_WORD1_SYSTEM_AGENT_DEBUG_ENABLE | \
    RSE_DCU_WORD1_PCTL_DEBUG_ENABLE | \
    RSE_DCU_WORD1_MCP_DEBUG_ENABLE, \
    RSE_DCU_WORD2_SI_DEBUG_ENABLE, \
    0x00000000, \
}

#endif /* __RSE_DEBUG_CONFIG_H__ */
