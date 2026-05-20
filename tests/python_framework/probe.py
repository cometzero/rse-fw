#!/usr/bin/env python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

from enum import Enum
from enum import IntEnum, Enum
from typing import Protocol
import argparse
import os
import sys

import logging
from datetime import timedelta
logger = logging.getLogger(__name__)


_probe = None


class RSEInterrupt(IntEnum):
    # --- Table 4-3: CPU0 Interrupt Map ---
    IRQ0_NONSECURE_WATCHDOG_RESET = 0
    IRQ1_NONSECURE_WATCHDOG = 1
    IRQ2_SLOWCLK_TIMER = 2
    IRQ3_TIMER0 = 3
    IRQ4_TIMER1 = 4
    IRQ5_TIMER2 = 5

    IRQ9_MPC_COMBINED = 9
    IRQ10_PPC_COMBINED = 10
    IRQ11_MSC_COMBINED = 11
    IRQ12_BRIDGE_ERROR = 12
    IRQ14_PPU_COMBINED = 14
    IRQ20_KMU = 20

    IRQ24_DMA_SECURE = 24
    IRQ25_DMA_NONSECURE = 25
    IRQ26_DMA_SECURITY_VIOLATION = 26
    IRQ27_TIMER3_AON = 27

    IRQ28_CPU0_CTIIRQ0 = 28
    IRQ29_CPU0_CTIIRQ1 = 29

    # --- Table 4-4: RSE Expansion Interrupts ---
    IRQ32_SAM_CRITICAL = 32
    IRQ33_SAM_SECURITY_FAULT = 33
    IRQ34_GPIO_COMBINED = 34
    IRQ35_SDC600 = 35
    IRQ36_FPU_EXCEPTION = 36
    IRQ37_SRAM_ECC_CORRECTED = 37
    IRQ38_SECURE_ICACHE = 38
    IRQ39_ATU0 = 39

    IRQ40_MHU0_TX = 40
    IRQ41_MHU0_RX = 41
    IRQ42_MHU1_TX = 42
    IRQ43_MHU1_RX = 43
    IRQ44_MHU2_TX = 44
    IRQ45_MHU2_RX = 45
    IRQ46_MHU3_TX = 46
    IRQ47_MHU3_RX = 47
    IRQ48_MHU4_TX = 48
    IRQ49_MHU4_RX = 49
    IRQ50_MHU5_TX = 50
    IRQ51_MHU5_RX = 51
    IRQ52_MHU6_TX = 52
    IRQ53_MHU6_RX = 53
    IRQ54_MHU7_TX = 54
    IRQ55_MHU7_RX = 55
    IRQ56_MHU8_TX = 56
    IRQ57_MHU8_RX = 57

    IRQ58_CRYPTO_CLUSTER = 58
    IRQ59_SOC_TIMER0_AON = 59
    IRQ60_SOC_TIMER1_AON = 60
    IRQ61_SRAM_PARTIAL_WRITE = 61
    IRQ62_INTEGRITY_CHECKER = 62

    # --- Table 4-5: Integration Layer Interrupts ---
    IRQ96_IL_UART = 96
    IRQ97_LSIO_SHARED = 97
    IRQ98_ATU1 = 98

    IRQ99_MHU9_RX = 99
    IRQ100_MHU9_TX = 100
    IRQ101_MHU10_RX = 101
    IRQ102_MHU10_TX = 102
    IRQ103_MHU11_RX = 103
    IRQ104_MHU11_TX = 104
    IRQ105_MHU12_RX = 105
    IRQ106_MHU12_TX = 106
    IRQ107_MHU13_RX = 107
    IRQ108_MHU13_TX = 108

    IRQ109_ATU2 = 109
    IRQ110_CALIPTRA = 110

    IRQ112_OTPW = 112
    IRQ113_DCSU = 113


class ResetType(Enum):
    POR = "por"
    COLD = "cold"
    WARM = "warm"


class Breakpoint(Protocol):
    address: int

    def __eq__(): ...


class Probe(Protocol):
    setup_time: timedelta

    def setup_from_args(self, args: argparse.Namespace, initialize_cpus: bool = True): ...
    def disconnect(self, release_model: bool = True): ...
    def get_env(self, start_paused: bool, args: argparse.Namespace |
                None = None) -> dict[str, str]: ...

    def read_register(self, component: str, register: str) -> int: ...
    def write_register(self, component: str, register: str, value: int): ...
    def write_register_no_verify(self, component: str, register: str, value: int): ...

    def read_memory(self, address: int, size: int) -> bytes: ...
    def write_memory(self, address: int, value: bytes): ...

    def trigger_interrupt(self, interrupt: RSEInterrupt): ...
    def trigger_reset(self, reset_type: ResetType): ...

    def breakpoint(self, pc_addr: int) -> Breakpoint: ...

    def register_watchpoint(self, component: str, register: str,
                            on_read: bool, on_write: bool) -> Breakpoint: ...
    def memory_watchpoint(self, address: int, size: int, on_read: bool,
                          on_write: bool) -> Breakpoint: ...

    def remove_breakpoint(self, break_point: Breakpoint): ...

    def halt_execution(self): ...
    def is_executing(self) -> bool: ...
    def continue_execution(self, block_until_breakpoint: bool) -> object: ...
    def finish_current_function(self): ...


def set_probe(probe: Probe | None):
    global _probe
    _probe = probe


def get_probe() -> Probe:
    return _probe


def probe_from_argument_parser(parser: argparse.ArgumentParser) -> Probe:
    backend_dir = os.path.join(os.path.dirname(os.path.realpath(__file__)), "backends")
    backends = os.listdir(backend_dir)
    backends = [
        backend_file.removeprefix("probe_backend_").removesuffix(".py")
        for backend_file in backends
        if backend_file.startswith("probe_backend_") and backend_file.endswith(".py")
    ]
    pre_arg_parser = argparse.ArgumentParser(add_help=False)

    for p in [pre_arg_parser, parser]:
        p.add_argument("--backend", help="Backend to use for DCSU communication", choices=backends,
                       required=False, default="iris" if "iris" in backends else backends[0])

    parsed, _ = pre_arg_parser.parse_known_args()
    sys.path.append(backend_dir)
    backend = __import__("probe_backend_{}".format(parsed.backend)).Backend()
    backend.add_args_to_parser(parser)
    logger.info("Probe using {} backend".format(parsed.backend))
    return backend
