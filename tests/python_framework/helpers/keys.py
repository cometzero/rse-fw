#!/usr/bin/python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import cmac
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import algorithms
from tfm_tools.key_derivation import derive_ecc_key, derive_mldsa_public_key, derive_symmetric_key
from enum import Enum


@dataclass(frozen=True)
class BuildKeys:
    cm_provisioning_signing_key: str
    bl1_main_cm_signing_key_path: str
    bl1_main_dm_signing_key_path: str


def _source_dir() -> str:
    return os.path.realpath(os.environ.get("SOURCE_DIR", "/workspace"))


def _get_krtl_path(cmake_cache: dict[str, str], tp_mode_name: str) -> str:
    source_tp_mode_name = f"LCM_TP_MODE_{cmake_cache.get('RSE_TP_MODE', '')}"
    if tp_mode_name == source_tp_mode_name and "RSE_RTL_KEY_PATH" in cmake_cache:
        return cmake_cache["RSE_RTL_KEY_PATH"]

    krtl_dir = os.path.join(
        _source_dir(),
        "platform",
        "ext",
        "target",
        "arm",
        "rse",
        "common",
        "provisioning",
        "keys",
        "krtl",
    )

    if tp_mode_name == "LCM_TP_MODE_TCI":
        lcm_version = int(cmake_cache.get("LCM_VERSION", "0"))
        filename = "tci_krtl_lcmv1.bin" if lcm_version == 1 else "tci_krtl_lcmv0.bin"
        return os.path.join(krtl_dir, filename)

    if tp_mode_name == "LCM_TP_MODE_PCI":
        return os.path.join(krtl_dir, "pci_krtl_dummy.bin")

    raise ValueError(
        f"Unsupported TP mode for KRTL derivation: {tp_mode_name}")


def load_rtl_key(cmake_cache: dict[str, str], tp_mode_name: str) -> bytes:
    with open(_get_krtl_path(cmake_cache, tp_mode_name), "rb") as rtl_key_file:
        return rtl_key_file.read()


def get_build_keys(cmake_cache: dict[str, str]) -> BuildKeys:
    return BuildKeys(
        cm_provisioning_signing_key=cmake_cache["RSE_CM_PROVISIONING_SIGNING_KEY"],
        bl1_main_cm_signing_key_path=cmake_cache["TFM_BL1_MAIN_CM_SIGNING_KEY_PATH"],
        bl1_main_dm_signing_key_path=cmake_cache["TFM_BL1_MAIN_DM_SIGNING_KEY_PATH"],
    )


def get_source_tp_mode_name(cmake_cache: dict[str, str]) -> str:
    return f"LCM_TP_MODE_{cmake_cache['RSE_TP_MODE']}"


def _owner_context(cmake_cache: dict[str, str], key_owner: str) -> bytes:
    if key_owner == "CM":
        return int(cmake_cache.get("RSE_BATCH_NUMBER", "0")).to_bytes(4, "little")
    if key_owner == "DM":
        return int(cmake_cache.get("RSE_DM_NUMBER", "0")).to_bytes(4, "little")
    raise ValueError(f"Unsupported provisioning key owner: {key_owner}")


def derive_master_key(cmake_cache: dict[str, str], key_owner: str, tp_mode_name: str) -> bytes:
    return derive_symmetric_key(
        load_rtl_key(cmake_cache, tp_mode_name),
        _owner_context(cmake_cache, key_owner),
        f"KMASTER_{key_owner}",
        32,
    )


def derive_provisioning_key(
    cmake_cache: dict[str, str],
    key_owner: str,
    tp_mode_name: str,
) -> bytes:
    kmaster = derive_master_key(cmake_cache, key_owner, tp_mode_name)
    return derive_symmetric_key(kmaster, bytes(), f"KPROV_{key_owner}", 32)


def derive_export_key(
    cmake_cache: dict[str, str],
    tp_mode_name: str,
    soc_family_id: bytes,
) -> bytes:
    kmaster = derive_master_key(cmake_cache, "CM", tp_mode_name)
    return derive_symmetric_key(kmaster, soc_family_id, "KEXPORT_CM", 32)


def derive_bl1_image_binding_key(huk: bytes, context: bytes = bytes()) -> bytes:
    return derive_symmetric_key(
        huk,
        context,
        "BL1_MAIN_IMAGE_BINDING_KEY_DERIVATION",
        32,
    )


def derive_rak_private_key(huk: bytes) -> int:
    iak_seed = derive_symmetric_key(
        huk, bytes(), "BL1_IAK_SEED_DERIVATION", 32)
    return derive_ecc_key(iak_seed, bytes(), "RAPK_PRIV", curve="P-384")


class RakAlgorithm(str, Enum):
    ECDSA = "ecdsa"
    MLDSA = "mldsa"


def get_rak_algorithm(cmake_cache: dict[str, str]) -> RakAlgorithm:
    return (
        RakAlgorithm.MLDSA
        if cmake_cache.get("RAK_IS_MLDSA_KEY", "OFF") == "ON"
        else RakAlgorithm.ECDSA
    )


def derive_rak_public_key(huk: bytes, algorithm: RakAlgorithm) -> bytes:
    if algorithm is RakAlgorithm.MLDSA:
        iak_seed = derive_symmetric_key(
            huk, bytes(), "BL1_IAK_SEED_DERIVATION", 32)
        return derive_mldsa_public_key(iak_seed, bytes(), "RAPK_PRIV")

    private_key = ec.derive_private_key(
        derive_rak_private_key(huk), ec.SECP384R1())
    public_numbers = private_key.public_key().public_numbers()
    return (
        public_numbers.x.to_bytes(48, "big") +
        public_numbers.y.to_bytes(48, "big")
    )


def aes_cmac(key: bytes, data: bytes) -> bytes:
    mac = cmac.CMAC(algorithms.AES(key))
    mac.update(data)
    return mac.finalize()
