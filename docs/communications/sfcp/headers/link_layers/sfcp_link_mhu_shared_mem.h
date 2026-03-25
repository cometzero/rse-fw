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

__PACKED_STRUCT sfcp_link_mhu_shared_mem_buffer {
    uint32_t crc32;
    uint32_t payload[];
};

__PACKED_STRUCT sfcp_link_mhu_shared_mem_frame {
    uint16_t buffer_offset;
    uint16_t size;
};


#ifdef __cplusplus
}
#endif

#endif /* __SFCP_LINK_MHU_SHARED_MEM_H__ */
