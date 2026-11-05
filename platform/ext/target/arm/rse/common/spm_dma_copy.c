/*
 * Copyright (c) 2022, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stddef.h>

#ifdef RSE_FPGA_CPU_HOST_COPY
#include <stdbool.h>
#include <stdint.h>
#include "platform_base_address.h"
#endif

#include "dma350_privileged_config.h"
#include "dma350_lib.h"
#include "device_definition.h"
#include "utilities.h"

#ifndef RSE_DMA_MIN_SIZE
#define RSE_DMA_MIN_SIZE 1024
#endif /* RSE_DMA_MIN_SIZE */

#ifdef RSE_FPGA_CPU_HOST_COPY
static bool is_host_buffer(const void *buffer, size_t size)
{
    uintptr_t addr = (uintptr_t)buffer;

    /* Check the complete buffer without overflowing its end address. */
    return size != 0 &&
        ((addr >= HOST_ACCESS_BASE_NS && addr <= HOST_ACCESS_LIMIT_NS &&
          size - 1 <= HOST_ACCESS_LIMIT_NS - addr) ||
         (addr >= HOST_ACCESS_BASE_S && addr <= HOST_ACCESS_LIMIT_S &&
          size - 1 <= HOST_ACCESS_LIMIT_S - addr));
}
#endif

void *spm_dma_memcpy(void *dest, const void *src, size_t n)
{
    enum dma350_lib_error_t err;

    if (n < RSE_DMA_MIN_SIZE) {
        return memcpy(dest, src, n);
    } else {
#ifdef RSE_FPGA_CPU_HOST_COPY
        /*
         * Select the CPU before starting DMA: a failed DMA command may have
         * partially written its destination and must not be retried here.
         */
        if (is_host_buffer(src, n) || is_host_buffer(dest, n)) {
            memcpy(dest, src, n);
            return dest;
        }
#endif
        err = dma350_memcpy(&DMA350_DMA0_CH0_DEV_S, (void *)src, dest, n,
                            DMA350_LIB_EXEC_BLOCKING);
        if (err != DMA350_LIB_ERR_NONE) {
            /* Memcpy can't return an error, so this the only option */
            tfm_core_panic();
        }

        return dest;
    }
}
