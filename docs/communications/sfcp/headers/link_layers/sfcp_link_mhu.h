/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __SFCP_LINK_MHU_H__
#define __SFCP_LINK_MHU_H__

#include <stdint.h>
#include <stddef.h>

#define __PACKED_STRUCT struct __attribute__((packed))
#define __PACKED_UNION union __attribute__((packed))

#ifdef __cplusplus
extern "C" {
#endif

#define MHU_NUM_CHANNELS 4

static_assert(MHU_NUM_CHANNELS > 1, "MHU link requires > 1 channel");

/* docs_anchor:sfcp_link_mhu_frame_decl:start */
__PACKED_STRUCT sfcp_link_mhu_frame {
    uint32_t payload[MHU_NUM_CHANNELS - 1];
    uint16_t remaining_len;
    uint16_t crc16;
};
/* docs_anchor:sfcp_link_mhu_frame_decl:end */

#ifdef __cplusplus
}
#endif

#endif /* __SFCP_LINK_MHU_H__ */
