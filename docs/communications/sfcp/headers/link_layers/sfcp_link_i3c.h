/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __SFCP_LINK_I3C_H__
#define __SFCP_LINK_I3C_H__

#include <stdint.h>
#include <stddef.h>

#define __PACKED_STRUCT struct __attribute__((packed))
#define __PACKED_UNION union __attribute__((packed))

#ifdef __cplusplus
extern "C" {
#endif

/* docs_anchor:sfcp_link_i3c_frame_decl:start */
__PACKED_STRUCT sfcp_link_i3c_frame {
    __PACKED_STRUCT {
        uint16_t remaining_len;
        uint8_t reserved0;
        uint8_t reserved1;
    };
    uint8_t payload[remaining_len < 128 ? remaining_len : 128];
    uint8_t crc8;
};
/* docs_anchor:sfcp_link_i3c_frame_decl:end */

#ifdef __cplusplus
}
#endif

#endif /* __SFCP_LINK_I3C_H__ */
