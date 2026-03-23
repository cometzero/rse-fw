/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __PLATFORM_HELPERS__
#define __PLATFORM_HELPERS__

#include <stddef.h>
#include <stdint.h>

#ifdef PLATFORM_INCLUDE_FILE
#include PLATFORM_INCLUDE_FILE
#else
#include <string.h>
#endif

__attribute__((always_inline))
static inline void __platform_word_copy(uint32_t *dst,
                                        const uint32_t *src,
                                        size_t word_count)
{
#ifdef PLATFORM_INCLUDE_FILE
    PLATFORM_WORD_COPY(dst, src, word_count);
#else
    memcpy(dst, src, word_count * sizeof(*src));
#endif
}

#endif /* __PLATFORM_HELPERS__ */
