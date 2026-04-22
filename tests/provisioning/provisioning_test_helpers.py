#!/usr/bin/env python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------
import copy
import os
import shutil
import subprocess
import sys
import tempfile

import dcsu_protocol
import test_framework.framework as framework
from test_framework.helpers import keys as key_helpers
from test_framework.helpers import provisioning as provisioning_helpers


def _soc_id_area(otp_state):
    if hasattr(otp_state.header, "soc_id_area"):
        return otp_state.header.soc_id_area
    return otp_state.soc.soc_id_area


def get_soc_uid_from_otp_state(otp_state) -> bytes:
    return _soc_id_area(otp_state).unique_id.to_bytes()


def _first_existing_path(*candidates: str) -> str:
    for candidate in candidates:
        if os.path.exists(candidate):
            return candidate
    return candidates[0]


def _get_source_dir() -> str:
    return os.path.realpath(os.environ.get("SOURCE_DIR", os.path.join(os.path.dirname(__file__), "..", "..")))


def _get_build_dir() -> str:
    return os.path.realpath(os.environ.get("BUILD_DIR", os.path.join(_get_source_dir(), "build")))


def _resolve_build_path(path: str) -> str:
    if os.path.exists(path):
        return path

    source_dir = _get_source_dir()
    build_dir = _get_build_dir()
    path_mappings = {
        "/workspace": source_dir,
        "/build": build_dir,
    }

    for container_prefix, host_prefix in path_mappings.items():
        if path == container_prefix or path.startswith(container_prefix + os.sep):
            candidate = path.replace(container_prefix, host_prefix, 1)
            if os.path.exists(candidate):
                return candidate

    return path


def _stage_signing_key(sign_key: str, sign_alg: str, temp_dir: str) -> str:
    resolved_key = _resolve_build_path(sign_key)
    staged_key = os.path.join(temp_dir, os.path.basename(resolved_key))
    shutil.copy2(resolved_key, staged_key)

    if sign_alg in ("LMS", "MLDSA") and resolved_key.endswith(".pub"):
        private_key = resolved_key[:-4] + ".prv"
        if os.path.exists(private_key):
            shutil.copy2(private_key, os.path.join(temp_dir, os.path.basename(private_key)))

    return staged_key


def _get_bl1_main_signing_command_args(soc_uid: bytes, image_output_file: str, temp_dir: str) -> list[str]:
    cmake_cache = framework.get_args().provisioning_cmake_cache
    source_dir = _get_source_dir()
    build_dir = _get_build_dir()
    config_file = _first_existing_path(
        os.path.join(build_dir, "build-spe", "bl1", "bl1_main", "config", "bl1_main_load_image_config.pickle"),
    )
    bl2_bin = _first_existing_path(
        os.path.join(build_dir, "build-spe", "bin", "bl2.bin"),
        os.path.join(build_dir, "bin", "bl2.bin"),
    )
    python_bin = _first_existing_path(
        os.path.join(build_dir, "venv", "bin", "python3"),
        sys.executable,
    )
    script_path = os.path.join(source_dir, "bl1", "bl1_main", "scripts", "create_bl1_main_load_img.py")

    args = [
        _resolve_build_path(python_bin),
        script_path,
        "--bl1_main_load_image_config", _resolve_build_path(config_file),
        "--bl1_main_load_image_bin", _resolve_build_path(bl2_bin),
        "--image_output_file", image_output_file,
        "--image_version", cmake_cache["TFM_BL1_IMAGE_VERSION_BL2"],
        "--image_security_counter", cmake_cache["TFM_BL1_IMAGE_SECURITY_COUNTER_BL2"],
        "--soc_uid", f"0x{soc_uid.hex()}",
    ]

    signer_names = ["CM", "DM"]
    signer_amount = int(cmake_cache["TFM_BL1_MAIN_SIGNER_AMOUNT"])
    assert signer_amount <= len(signer_names), f"Unsupported BL1 main signer amount {signer_amount}"
    for index in range(signer_amount):
        signer_name = signer_names[index]
        sign_alg = cmake_cache[f"TFM_BL1_MAIN_{signer_name}_SIGNING_ALG"]
        sign_key = _stage_signing_key(
            cmake_cache[f"TFM_BL1_MAIN_{signer_name}_SIGNING_KEY_PATH"],
            sign_alg,
            temp_dir,
        )
        args.extend(
            [
                f"--signer_{index}:sign_alg", sign_alg,
                f"--signer_{index}:sign_key", sign_key,
                f"--signer_{index}:sign_hash_alg", cmake_cache["TFM_BL1_MAIN_MEASUREMENT_HASH_ALG"],
            ]
        )

    if cmake_cache.get("TFM_BL1_MAIN_IMAGE_ENCRYPTION") == "ON" and "TFM_BL2_ENCRYPTION_KEY_PATH" in cmake_cache:
        args.extend(
            [
                "--encrypt_key", _resolve_build_path(cmake_cache["TFM_BL2_ENCRYPTION_KEY_PATH"]),
                "--encrypt_alg", "AES_CTR",
                "--kdf_alg", "sp800-108_cmac",
            ]
        )

    return args


def build_personalized_bl2_image(soc_uid: bytes) -> bytes:
    source_dir = _get_source_dir()
    with tempfile.TemporaryDirectory() as temp_dir:
        output_file = os.path.join(temp_dir, "bl2_signed.bin")
        command = _get_bl1_main_signing_command_args(soc_uid, output_file, temp_dir)
        env = os.environ.copy()
        tool_modules_dir = os.path.join(source_dir, "tools", "modules")
        env["PYTHONPATH"] = (
            tool_modules_dir
            if not env.get("PYTHONPATH")
            else tool_modules_dir + os.pathsep + env["PYTHONPATH"]
        )
        subprocess.check_call(command, cwd=temp_dir, env=env)
        with open(output_file, "rb") as signed_image:
            return signed_image.read()


def build_personalized_flash_image(base_flash_image: bytes, soc_uid: bytes) -> bytes:
    build_dir = _get_build_dir()
    original_bl2_signed = _first_existing_path(
        os.path.join(build_dir, "bin", "bl2_signed.bin"),
        os.path.join(build_dir, "build-spe", "bin", "bl2_signed.bin"),
    )
    with open(original_bl2_signed, "rb") as original_image:
        original_bl2_image = original_image.read()

    personalized_bl2_image = build_personalized_bl2_image(soc_uid)
    assert len(personalized_bl2_image) == len(original_bl2_image), (
        f"Personalized BL2 image size {len(personalized_bl2_image)} did not match "
        f"the built BL2 image size {len(original_bl2_image)}"
    )

    flash_image = bytearray(base_flash_image)
    for offset in (0x0, 0x20000):
        end_offset = offset + len(personalized_bl2_image)
        assert end_offset <= len(flash_image), (
            f"Flash image size {len(flash_image)} was too small for BL2 image at offset 0x{offset:x}"
        )
        flash_image[offset:end_offset] = personalized_bl2_image

    return bytes(flash_image)


def _tp_mode_enum(target_tp_mode: framework.TP_MODE):
    tp_mode_enum_name = {
        framework.TP_MODE.LCM_TP_MODE_TCI: "RSE_PROVISIONING_AUTH_MSG_REQUIRES_TP_MODE_TCI",
        framework.TP_MODE.LCM_TP_MODE_PCI: "RSE_PROVISIONING_AUTH_MSG_REQUIRES_TP_MODE_PCI",
    }[target_tp_mode]
    return framework.get_args().provisioning_message_config.enums[
        "rse_provisioning_auth_msg_required_tp_mode_config_t"
    ].dict[tp_mode_enum_name]


def _set_blob_tp_mode(blob, target_tp_mode: framework.TP_MODE):
    args = framework.get_args()
    purpose = blob.blob.header.purpose.get_value()
    tp_mode_offset = int(
        args.provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_PURPOSE_TP_MODE_OFFSET,
        0,
    )
    tp_mode_mask = int(
        args.provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_PURPOSE_TP_MODE_MASK,
        0,
    )
    purpose &= ~(tp_mode_mask << tp_mode_offset)
    purpose |= _tp_mode_enum(target_tp_mode).get_value() << tp_mode_offset
    blob.blob.header.purpose.set_value(purpose)
    return blob


def get_cm_provisioning_signing_key() -> str:
    return key_helpers.get_build_keys(framework.get_args().provisioning_cmake_cache).cm_provisioning_signing_key


def get_cm_provisioning_encryption_key(tp_mode: framework.TP_MODE) -> bytes:
    return key_helpers.derive_provisioning_key(
        framework.get_args().provisioning_cmake_cache,
        "CM",
        tp_mode.name,
    )


def get_dm_provisioning_signing_key() -> str:
    return key_helpers.get_build_keys(framework.get_args().provisioning_cmake_cache).cm_provisioning_signing_key


def get_dm_provisioning_encryption_key(tp_mode: framework.TP_MODE) -> bytes:
    return key_helpers.derive_provisioning_key(
        framework.get_args().provisioning_cmake_cache,
        "DM",
        tp_mode.name,
    )


def _get_retargeted_provisioning_blob(blob, target_tp_mode: framework.TP_MODE, signing_key: str, encryption_key: bytes, key_owner: str):
    blob = _set_blob_tp_mode(copy.deepcopy(blob), target_tp_mode)
    source_encryption_key = key_helpers.derive_provisioning_key(
        framework.get_args().provisioning_cmake_cache,
        key_owner,
        key_helpers.get_source_tp_mode_name(framework.get_args().provisioning_cmake_cache),
    )
    return provisioning_helpers.sign_blob(
        blob,
        signing_key,
        encryption_key,
        source_encryption_key=source_encryption_key,
    )


def get_cm_provisioning_blob(tp_mode: framework.TP_MODE):
    return _get_retargeted_provisioning_blob(
        framework.get_args().cm_provisioning_blob,
        tp_mode,
        get_cm_provisioning_signing_key(),
        get_cm_provisioning_encryption_key(tp_mode),
        "CM",
    )


def get_dm_provisioning_blob(tp_mode: framework.TP_MODE):
    return _get_retargeted_provisioning_blob(
        framework.get_args().dm_provisioning_blob,
        tp_mode,
        get_dm_provisioning_signing_key(),
        get_dm_provisioning_encryption_key(tp_mode),
        "DM",
    )


def output_cod(otp_state):
    reply_size = provisioning_helpers.chip_output_data_reply_size(otp_state)
    total_words = (reply_size + 3) // 4
    reply = bytearray()

    for offset in range(0, total_words, 4):
        size = min(4, total_words - offset)
        status, data = dcsu_protocol.read_cod_data(offset, size)
        if status != dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
            return status, None
        reply.extend(data)

    return dcsu_protocol.dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS, bytes(reply[:reply_size])
