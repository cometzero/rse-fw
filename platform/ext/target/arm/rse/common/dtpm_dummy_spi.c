/*
 *  SPDX-License-Identifier: BSD-3-Clause
 *  SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#include <stdint.h>

#include "spi/spi.h"
#include "platform/tpm_platform.h"
#include "transport/spi.h"

static struct spi_plat spidev;

static int default_func(struct spi_priv *context)
{
    return 0;
}

static void dummy_spi_start_stop(struct spi_priv *context)
{
    return;
}

static int spi_xfer_dummy(struct spi_priv *context, unsigned int bytes, const void *out, void *in)
{
    return 0;
}

static const struct spi_ops spidev_ops = {
    .get_access = default_func,
    .start      = dummy_spi_start_stop,
    .stop       = dummy_spi_start_stop,
    .xfer       = spi_xfer_dummy,
};

struct spi_plat *spi_platform_init(const struct spi_gpio_data *spi_data)
{
    (void)spi_data;
    spidev.ops = &spidev_ops;
    return &spidev;
}
