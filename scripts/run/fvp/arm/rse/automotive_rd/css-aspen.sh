#!/usr/bin/env bash
#
# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

FLASHLOADER_COMPONENT=css.smb.rse_flashloader
VMADDRWIDTH=18
set_default FVP ${FVP_BIN_DIR}/FVP_RD_Aspen

set_default FLASH_IMAGE ${BUILD_DIR}/bin/flash.bin

RSE_EXTRA_FVP_ARGS=" \
--parameter ros.flash_loader.fnameWrite=${SOURCE_DIR}/scripts/run/fvp/arm/rse/automotive_rd/css-aspen_ap-flash-image.img \
"
