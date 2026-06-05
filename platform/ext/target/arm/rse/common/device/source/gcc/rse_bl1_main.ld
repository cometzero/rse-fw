;/*
; * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
; *
; * Licensed under the Apache License, Version 2.0 (the "License");
; * you may not use this file except in compliance with the License.
; * You may obtain a copy of the License at
; *
; *     http://www.apache.org/licenses/LICENSE-2.0
; *
; * Unless required by applicable law or agreed to in writing, software
; * distributed under the License is distributed on an "AS IS" BASIS,
; * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
; * See the License for the specific language governing permissions and
; * limitations under the License.
; *
; *
; * This file is derivative of CMSIS V5.00 gcc_arm.ld
; */

/* Linker script to configure memory regions. */
/* This file will be run through the pre-processor. */

#include "region_defs.h"

MEMORY
{
    FLASH  (rx)  : ORIGIN = BL1_MAIN_CODE_START, LENGTH = BL1_MAIN_CODE_SIZE
    RAM    (rwx) : ORIGIN = BL1_MAIN_DATA_START, LENGTH = BL1_MAIN_DATA_SIZE
    MLDSA_RAM   (rwx) : ORIGIN = MLDSA_DATA_START, LENGTH = MLDSA_DATA_SIZE
}

__msp_stack_size__ = BL1_MSP_STACK_SIZE;

ENTRY(Reset_Handler)

SECTIONS
{
#ifdef TFM_BL1_MAIN_ENABLE_MLDSA
    /* MLDSA data: copied from FLASH to MLDSA_RAM at startup */
    .mldsa_data : ALIGN(4)
    {
        *libmldsa_native.a:*(.data*)
        . = ALIGN(4);
    } > MLDSA_RAM AT> FLASH

    /* MLDSA BSS: zeroed at startup */
    .mldsa_bss (NOLOAD) :
    {
        *libmldsa_native.a:*(.bss*)
        *libmldsa_native.a:*(COMMON)
        . = ALIGN(4);
    } > MLDSA_RAM
#endif

    .text (READONLY) :
    {
        KEEP(*(.vectors))
        __Vectors_End = .;
        __Vectors_Size = __Vectors_End - __Vectors;

        *(.text*)

        /* .copy.table */
        . = ALIGN(4);
        __copy_table_start__ = .;
        LONG (LOADADDR(.data))
        LONG (ADDR(.data))
        LONG (SIZEOF(.data) / 4)

#ifdef TFM_BL1_MAIN_ENABLE_MLDSA
        /* MLDSA data */
        LONG (LOADADDR(.mldsa_data))
        LONG (ADDR(.mldsa_data))
        LONG (SIZEOF(.mldsa_data) / 4)
#endif
        __copy_table_end__ = .;

        /* .zero.table */
        . = ALIGN(4);
        __zero_table_start__ = .;
        LONG (ADDR(.bss))
        LONG (SIZEOF(.bss) / 4)

#ifdef TFM_BL1_MAIN_ENABLE_MLDSA
        /* MLDSA BSS */
        LONG (ADDR(.mldsa_bss))
        LONG (SIZEOF(.mldsa_bss) / 4)
#endif
        __zero_table_end__ = .;

        *(.rodata*)
    } > FLASH
    ASSERT(SIZEOF(.data) % 4 == 0, ".data section size must be a multiple of 4 for processing in 32b words")
    ASSERT(SIZEOF(.bss) % 4 == 0, ".bss section size must be a multiple of 4 for processing in 32b words")

#ifdef TFM_BL1_MAIN_ENABLE_MLDSA
    ASSERT(SIZEOF(.mldsa_data) % 4 == 0, ".mldsa_data section size must be a multiple of 4 for processing in 32b words")
    ASSERT(SIZEOF(.mldsa_bss) % 4 == 0, ".mldsa_bss section size must be a multiple of 4 for processing in 32b words")
#endif

    .ARM.exidx :
    {
        __exidx_start = .;
        *(.ARM.exidx* .gnu.linkonce.armexidx.*)
        __exidx_end = .;
    } > FLASH

    . = BL1_MAIN_DATA_START;
    .data : ALIGN(4)
    {
        *(.data*)
        . = ALIGN(4);
    } > RAM AT > FLASH

    .bss (NOLOAD) : ALIGN(4)
    {
        *(.bss*)
        *(COMMON)
        . = ALIGN(4);
    } > RAM

    .msp_stack (NOLOAD) : ALIGN(32)
    {
        . += __msp_stack_size__;
    } > RAM

    Image$$ARM_LIB_STACK$$ZI$$Base = ADDR(.msp_stack);
    Image$$ARM_LIB_STACK$$ZI$$Limit = ADDR(.msp_stack) + SIZEOF(.msp_stack);
    __stack = Image$$ARM_LIB_STACK$$ZI$$Limit;

    /* No .heap section and associated symbols */
}
