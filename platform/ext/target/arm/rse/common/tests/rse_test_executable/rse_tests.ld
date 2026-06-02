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
    FLASH  (rx)  : ORIGIN = RSE_TESTS_CODE_START, LENGTH = RSE_TESTS_CODE_SIZE
    RAM    (rwx) : ORIGIN = RSE_TESTS_DATA_START, LENGTH = RSE_TESTS_DATA_SIZE
}

__heap_size__  = RSE_TESTS_HEAP_SIZE;
__msp_stack_size__ = RSE_TESTS_MSP_STACK_SIZE;

ENTRY(Reset_Handler)

SECTIONS
{
    .text (READONLY) :
    {
        KEEP(*(.vectors))
        __Vectors_End = .;
        __Vectors_Size = __Vectors_End - __Vectors;

        *(.text*)

        /* .copy.table
         * To copy multiple ROM to RAM sections,
         * define etext2/data2_start/data2_end and
         * define __STARTUP_COPY_MULTIPLE in startup file */
        . = ALIGN(4);
        __copy_table_start__ = .;
        LONG (LOADADDR(.data))
        LONG (ADDR(.data))
        LONG (SIZEOF(.data) / 4)
        __copy_table_end__ = .;

        /* .zero.table
         * To clear multiple BSS sections,
         * uncomment .zero.table and,
         * define __STARTUP_CLEAR_BSS_MULTIPLE in startup file */
        . = ALIGN(4);
        __zero_table_start__ = .;
        LONG (ADDR(.bss))
        LONG (SIZEOF(.bss) / 4)
        __zero_table_end__ = .;

        *(.rodata*)
    } > FLASH
    ASSERT(SIZEOF(.data) % 4 == 0, ".data section size must be a multiple of 4 for processing in 32b words")
    ASSERT(SIZEOF(.bss) % 4 == 0, ".bss section size must be a multiple of 4 for processing in 32b words")

    . = BL1_MAIN_DATA_START;
    Image$$BL1_MAIN_ER_DATA_START$$Base = .;
    .data : ALIGN(4)
    {
        *(.data*)

        . = ALIGN(4);
        /* All data end */
    } > RAM AT > FLASH

    .bss : ALIGN(4)
    {
        *(.bss*)
        *(COMMON)
        . = ALIGN(4);
    } > RAM

    .msp_stack : ALIGN(32)
    {
        . += __msp_stack_size__;
    } > RAM
    Image$$ARM_LIB_STACK$$ZI$$Base = ADDR(.msp_stack);
    Image$$ARM_LIB_STACK$$ZI$$Limit = ADDR(.msp_stack) + SIZEOF(.msp_stack);

    .heap : ALIGN(8)
    {
        . = ALIGN(8);
        __end__ = .;
        PROVIDE(end = .);
        __HeapBase = .;
        . += __heap_size__;
        __HeapLimit = .;
        __heap_limit = .; /* Add for _sbrk */
    } > RAM
    Image$$ARM_LIB_HEAP$$ZI$$Limit = ADDR(.heap) + SIZEOF(.heap);

    /* No PROVIDE as want to override shared symbol from BL1_main */
    __stack = Image$$ARM_LIB_STACK$$ZI$$Limit;
    Image$$RSE_TESTS_ER_DATA_LIMIT$$Base = .;
}
