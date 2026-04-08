/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __SFCP_LINK_MHU_SHARED_MEM_H__
#define __SFCP_LINK_MHU_SHARED_MEM_H__

#include <stdint.h>
#include <stddef.h>

#define __PACKED_STRUCT struct __attribute__((packed))
#define __PACKED_UNION union __attribute__((packed))

#ifdef __cplusplus
extern "C" {
#endif

#define MHU_NUM_CHANNELS 1

static_assert(MHU_NUM_CHANNELS == 1, "MHU shared memory should be used only when \
                                      only a single channel is available");

/* docs_anchor:sfcp_link_mhu_shared_mem_buffer_decl:start */
__PACKED_STRUCT sfcp_link_mhu_shared_mem_buffer {
    uint32_t crc32;
    uint32_t payload[];
};
/* docs_anchor:sfcp_link_mhu_shared_mem_buffer_decl:end */

/* docs_anchor:sfcp_link_mhu_shared_mem_frame_decl:start */
__PACKED_STRUCT sfcp_link_mhu_shared_mem_frame {
    uint16_t buffer_offset;
    uint16_t size;
};
/* docs_anchor:sfcp_link_mhu_shared_mem_frame_decl:end */


#ifdef __cplusplus
}
#endif

#endif /* __SFCP_LINK_MHU_SHARED_MEM_H__ */
