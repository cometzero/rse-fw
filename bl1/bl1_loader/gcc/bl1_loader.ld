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
    FLASH  (rx)  : ORIGIN = BL1_LOADER_CODE_START, LENGTH = BL1_LOADER_CODE_SIZE
    RAM    (rwx) : ORIGIN = BL1_LOADER_DATA_START, LENGTH = BL1_LOADER_DATA_SIZE
}

__msp_stack_size__ = BL1_LOADER_MSP_STACK_SIZE;

ENTRY(Reset_Handler)

SECTIONS
{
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
        __copy_table_end__ = .;

        /* .zero.table */
        . = ALIGN(4);
        __zero_table_start__ = .;
        LONG (ADDR(.bss))
        LONG (SIZEOF(.bss) / 4)
        __zero_table_end__ = .;

        *(.rodata*)
    } > FLASH
    ASSERT(SIZEOF(.data) % 4 == 0, ".data section size must be a multiple of 4 for processing in 32b words")
    ASSERT(SIZEOF(.bss) % 4 == 0, ".bss section size must be a multiple of 4 for processing in 32b words")

    .ARM.exidx :
    {
        __exidx_start = .;
        *(.ARM.exidx* .gnu.linkonce.armexidx.*)
        __exidx_end = .;
    } > FLASH

    . = BL1_LOADER_DATA_START;
    .data : ALIGN(4)
    {
        *(.data*)
    } > RAM AT > FLASH

    .noinit (NOLOAD) : ALIGN(4)
    {
        *(.noinit*)
        *(.bss.noinit*)
    } > RAM

    .bss (NOLOAD) : ALIGN(4)
    {
        *(.bss*)
        *(COMMON)
    } > RAM

    .stack (NOLOAD) : ALIGN(8)
    {
        __STACK_LIMIT = .;
        . += __msp_stack_size__;
        __INITIAL_SP = .;
    } > RAM

    Image$$ARM_LIB_STACK$$ZI$$Base = __STACK_LIMIT;
    Image$$ARM_LIB_STACK$$ZI$$Limit = __INITIAL_SP;
    PROVIDE(__stack = __INITIAL_SP);
}
