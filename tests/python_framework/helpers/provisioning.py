#!/usr/bin/python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

from __future__ import annotations
import os
import copy
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from elftools.elf.elffile import ELFFile

import rse.provisioning_message_config as provisioning_message_module
from rse.provisioning_config import Provisioning_config
from rse.provisioning_message_config import Provisioning_message_config
from tfm_tools.crypto_conversion_utils import convert_hash_define
from tfm_tools.c_macro import C_macro

from . import keys as key_helpers
from ..lcs import LCS, TP_MODE


@dataclass
class ProvisioningMessage:
    kind: str
    blob: object
    header: object
    code: bytes
    non_secret_values: object
    secret_values: object


@dataclass(frozen=True)
class ChipOutputData:
    reply_type: int
    data_length: int
    cod_metadata: int
    cod_cmac: bytes
    soc_uid: bytes
    soc_family_id: bytes
    soc_ieee_ecid: bytes
    soc_die_id: bytes
    rak_pub: bytes
    cm_prov_blob_version: int
    bl1_main_hash: bytes
    dma_ics_hash: bytes


RSE_PROVISIONING_REPLY_TYPE_CHIP_OUTPUT_DATA = 0x33330C0D
THUMB_RETURN_0 = bytes.fromhex("00207047")
THUMB_RETURN_1 = bytes.fromhex("01207047")


def _decrypt_aes_ctr(data: bytes, key: bytes, iv: bytes) -> bytes:
    if not data:
        return data

    iv = iv + bytes(16 - len(iv))
    cipher = Cipher(algorithms.AES(key), modes.CTR(iv))
    return cipher.decryptor().update(data)


def load_provisioning_blob(
    blob: bytes,
    provisioning_message_config: Provisioning_message_config,
):
    message = copy.deepcopy(provisioning_message_config.message)
    message_header_size = message.header.get_size()
    blob_header_size = message.blob.header.get_size()
    header_size = message_header_size + blob_header_size

    message.header.set_value_from_bytes(blob[:message_header_size])
    message.blob.header.set_value_from_bytes(
        blob[message_header_size:header_size])
    message.payload = blob[header_size:header_size +
                           message.header.data_length.get_value() - blob_header_size]
    return message


def provisioning_blob_to_bytes(blob) -> bytes:
    message_header_size = blob.header.get_size()
    blob_header_size = blob.blob.header.get_size()
    header_size = message_header_size + blob_header_size
    return blob.to_bytes()[:header_size] + getattr(blob, "payload", bytes())


def _enum_from_value(enum, value: int):
    for enum_value in enum.dict.values():
        if enum_value.get_value() == value:
            return enum_value
    raise ValueError(f"Value {value} was not found in enum {enum.name}")


def _soc_id_area(otp_state):
    if hasattr(otp_state.defines, "RSE_OTP_HAS_SOC_AREA"):
        return otp_state.soc.soc_id_area
    if hasattr(otp_state.header, "soc_id_area"):
        return otp_state.header.soc_id_area
    return otp_state.soc.soc_id_area


def _otp_dma_ics_hash(otp_state) -> bytes:
    digest = hashes.Hash(hashes.SHA384())
    digest.update(otp_state.header.dma_ics.to_bytes())
    return digest.finalize()


def _cod_rak_pub_size() -> int:
    from .. import framework

    args = framework.get_args()
    chip_output_data_h = os.path.join(
        os.path.dirname(args.rse_otp_layout_h_file),
        "rse_chip_output_data.h",
    )

    macros = C_macro.from_h_file(
        chip_output_data_h,
        args.compile_includes,
        args.compile_defines,
    )
    return int(macros.RSE_COD_RAK_PUB_SIZE)


def _cod_layout(otp_state) -> dict[str, int]:
    soc_id_area = _soc_id_area(otp_state)
    return {
        "reply_header": 8,
        "cod_metadata": 4,
        "cod_cmac": len(otp_state.cm.cod.cod_cmac.to_bytes()),
        "soc_uid": len(soc_id_area.unique_id.to_bytes()),
        "soc_family_id": len(soc_id_area.family_id.to_bytes()),
        "soc_ieee_ecid": len(soc_id_area.ieee_ecid.to_bytes()),
        "soc_die_id": 4,
        "rak_pub": _cod_rak_pub_size(),
        "cm_prov_blob_version": 4,
        "bl1_main_hash": len(otp_state.bl1_patch.bl1_main_hash.to_bytes()),
        "dma_ics_hash": 48,
    }


def chip_output_data_reply_size(otp_state) -> int:
    return sum(_cod_layout(otp_state).values())


def _expected_chip_output_data(
    otp_state,
    cmake_cache: dict[str, str],
    tp_mode_name: str,
) -> ChipOutputData:
    soc_id_area = _soc_id_area(otp_state)
    rak_algorithm = key_helpers.get_rak_algorithm(cmake_cache)
    rak_pub = key_helpers.derive_rak_public_key(
        otp_state.header.lcm_hardware_area.huk.to_bytes(), rak_algorithm)
    cod_fields = b"".join(
        (
            soc_id_area.unique_id.to_bytes(),
            soc_id_area.family_id.to_bytes(),
            soc_id_area.ieee_ecid.to_bytes(),
            bytes(4),
            rak_pub,
            otp_state.cm.provisioning_blob_version.get_value().to_bytes(4, "little"),
            otp_state.bl1_patch.bl1_main_hash.to_bytes(),
            _otp_dma_ics_hash(otp_state),
        )
    )
    cod_cmac = key_helpers.aes_cmac(
        key_helpers.derive_export_key(
            cmake_cache,
            tp_mode_name,
            soc_id_area.family_id.to_bytes(),
        ),
        cod_fields,
    )
    return ChipOutputData(
        reply_type=RSE_PROVISIONING_REPLY_TYPE_CHIP_OUTPUT_DATA,
        data_length=chip_output_data_reply_size(otp_state) - 8,
        cod_metadata=0,
        cod_cmac=cod_cmac,
        soc_uid=soc_id_area.unique_id.to_bytes(),
        soc_family_id=soc_id_area.family_id.to_bytes(),
        soc_ieee_ecid=soc_id_area.ieee_ecid.to_bytes(),
        soc_die_id=bytes(4),
        rak_pub=rak_pub,
        cm_prov_blob_version=otp_state.cm.provisioning_blob_version.get_value(),
        bl1_main_hash=otp_state.bl1_patch.bl1_main_hash.to_bytes(),
        dma_ics_hash=_otp_dma_ics_hash(otp_state),
    )


def parse_chip_output_data(reply: bytes, otp_state) -> ChipOutputData:
    expected_size = chip_output_data_reply_size(otp_state)
    if len(reply) != expected_size:
        raise ValueError(
            f"Expected {expected_size} bytes of COD reply data, got {len(reply)}")

    layout = _cod_layout(otp_state)
    offset = 0

    def take(size: int) -> bytes:
        nonlocal offset
        value = reply[offset:offset + size]
        offset += size
        return value

    reply_type = int.from_bytes(take(layout["reply_header"] // 2), "little")
    data_length = int.from_bytes(take(layout["reply_header"] // 2), "little")
    cod_metadata = int.from_bytes(take(layout["cod_metadata"]), "little")
    cod_cmac = take(layout["cod_cmac"])
    soc_uid = take(layout["soc_uid"])
    soc_family_id = take(layout["soc_family_id"])
    soc_ieee_ecid = take(layout["soc_ieee_ecid"])
    soc_die_id = take(layout["soc_die_id"])
    rak_pub = take(layout["rak_pub"])
    cm_prov_blob_version = int.from_bytes(
        take(layout["cm_prov_blob_version"]), "little")
    bl1_main_hash = take(layout["bl1_main_hash"])
    dma_ics_hash = take(layout["dma_ics_hash"])

    return ChipOutputData(
        reply_type=reply_type,
        data_length=data_length,
        cod_metadata=cod_metadata,
        cod_cmac=cod_cmac,
        soc_uid=soc_uid,
        soc_family_id=soc_family_id,
        soc_ieee_ecid=soc_ieee_ecid,
        soc_die_id=soc_die_id,
        rak_pub=rak_pub,
        cm_prov_blob_version=cm_prov_blob_version,
        bl1_main_hash=bl1_main_hash,
        dma_ics_hash=dma_ics_hash,
    )


def validate_chip_output_data(
    reply: bytes,
    otp_state,
    cmake_cache: dict[str, str],
    tp_mode_name: str,
) -> list[str]:
    actual = parse_chip_output_data(reply, otp_state)
    expected = _expected_chip_output_data(otp_state, cmake_cache, tp_mode_name)
    errors = []

    for field_name in actual.__dataclass_fields__:
        actual_value = getattr(actual, field_name)
        expected_value = getattr(expected, field_name)
        if actual_value == expected_value:
            continue

        if isinstance(actual_value, bytes):
            errors.append(
                f"{field_name}: expected {expected_value.hex()}, got {
                    actual_value.hex()}"
            )
        else:
            errors.append(
                f"{field_name}: expected 0x{
                    expected_value:x}, got 0x{actual_value:x}"
            )

    return errors


def _split_blob_payload(blob, blob_header) -> tuple[bytes, bytes, bytes]:
    payload = getattr(blob, "payload", bytes())
    code_size = blob_header.code_size.get_value()
    data_size = blob_header.data_size.get_value()
    secret_values_size = blob_header.secret_values_size.get_value()

    code = payload[:code_size]
    data_offset = code_size
    data = payload[data_offset:data_offset + data_size]
    secret_values_offset = data_offset + data_size
    secret_values = payload[secret_values_offset:
                            secret_values_offset + secret_values_size]
    return code, data, secret_values


def _extract_blob_purpose_field(provisioning_message_config: Provisioning_message_config,
                                purpose: int,
                                field_name: str,
                                enum_name: str):
    offset = int(getattr(provisioning_message_config,
                 f"{field_name}_OFFSET"), 0)
    mask = int(getattr(provisioning_message_config, f"{field_name}_MASK"), 0)
    value = (purpose >> offset) & mask
    return _enum_from_value(provisioning_message_config.enums[enum_name], value)


def _extract_blob_valid_lcses(
    provisioning_message_config: Provisioning_message_config,
    purpose: int,
):
    offset = int(
        provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_PURPOSE_LCS_MASK_OFFSET,
        0,
    )
    mask = int(
        provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_PURPOSE_LCS_MASK_MASK,
        0,
    )
    valid_lcs_mask = (purpose >> offset) & mask
    enum = provisioning_message_config.enums[
        "rse_provisioning_auth_msg_valid_lcs_mask_t"
    ]
    valid_lcses = []

    for enum_value in enum.dict.values():
        if valid_lcs_mask & enum_value.get_value():
            valid_lcses.append(enum_value)

    return valid_lcses


def _extract_blob_details_field(provisioning_message_config: Provisioning_message_config,
                                metadata: int,
                                field_name: str,
                                enum_name: str):
    offset = int(getattr(provisioning_message_config,
                 f"{field_name}_OFFSET"), 0)
    mask = int(getattr(provisioning_message_config, f"{field_name}_MASK"), 0)
    value = (metadata >> offset) & mask
    return _enum_from_value(provisioning_message_config.enums[enum_name], value)


def _extract_sign_key_cm_rotpk_idx(provisioning_message_config: Provisioning_message_config,
                                   metadata: int) -> int:
    offset = int(
        provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_DETAILS_CM_ROTPK_NUMBER_OFFSET, 0)
    mask = int(
        provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_DETAILS_CM_ROTPK_NUMBER_MASK, 0)
    return (metadata >> offset) & mask


def _extract_details(
    metadata: int,
    provisioning_message_config: Provisioning_message_config,
) -> tuple[int, int]:
    code_data_decryption_offset = (
        provisioning_message_config
        .RSE_PROVISIONING_AUTH_MSG_DETAILS_CODE_DATA_DECRYPTION_OFFSET
    )
    code_data_decryption_mask = (
        provisioning_message_config
        .RSE_PROVISIONING_AUTH_MSG_DETAILS_CODE_DATA_DECRYPTION_MASK
    )
    secret_values_decryption_offset = (
        provisioning_message_config
        .RSE_PROVISIONING_AUTH_MSG_DETAILS_SECRET_VALUES_DECRYPTION_OFFSET
    )
    secret_values_decryption_mask = (
        provisioning_message_config
        .RSE_PROVISIONING_AUTH_MSG_DETAILS_SECRET_VALUES_DECRYPTION_MASK
    )
    code_data_decryption = (
        metadata >> int(code_data_decryption_offset, 0)
    ) & int(code_data_decryption_mask, 0)
    secret_values_decryption = (
        metadata >> int(secret_values_decryption_offset, 0)
    ) & int(secret_values_decryption_mask, 0)
    return code_data_decryption, secret_values_decryption


def extract_provisioning_message(
    blob,
    provisioning_message_config: Provisioning_message_config,
    provisioning_config: Provisioning_config,
    encryption_key: bytes,
) -> ProvisioningMessage:
    if isinstance(blob, bytes):
        blob = load_provisioning_blob(blob, provisioning_message_config)

    blob_header = blob.blob.header
    metadata = blob_header.metadata.get_value()
    code_data_decryption, secret_values_decryption = _extract_details(
        metadata, provisioning_message_config)
    aes_code_data_decryption = (
        provisioning_message_config
        .RSE_PROVISIONING_AUTH_MSG_CODE_DATA_DECRYPTION_AES
        .get_value()
    )
    aes_secret_values_decryption = (
        provisioning_message_config
        .RSE_PROVISIONING_AUTH_MSG_SECRET_VALUES_DECRYPTION_AES
        .get_value()
    )
    code, data, secret_values = _split_blob_payload(blob, blob_header)

    if code_data_decryption == aes_code_data_decryption:
        plaintext = _decrypt_aes_ctr(
            code + data, encryption_key, blob_header.iv.to_bytes())
        code = plaintext[:len(code)]
        data = plaintext[len(code):]

    if secret_values_decryption == aes_secret_values_decryption:
        secret_values = _decrypt_aes_ctr(
            secret_values, encryption_key, blob_header.iv.to_bytes())

    provisioning_code_elf = getattr(blob, "provisioning_code_elf", None)
    if provisioning_code_elf:
        with open(provisioning_code_elf, "rb") as elf_file:
            elf = ELFFile(elf_file)
            data_section = elf.get_section_by_name("DATA")
            symbol_table = elf.get_section_by_name(".symtab")
            data_limit = symbol_table.get_symbol_by_name(
                "Image$$DATA$$Limit")[0]
            if data_section:
                data = data[data_limit["st_value"] - data_section["sh_addr"]:]

    cm_secret_size = provisioning_config.secret_cm_layout.get_size()
    cm_data_size = provisioning_config.non_secret_cm_layout.get_size()
    dm_secret_size = provisioning_config.secret_dm_layout.get_size()
    dm_data_size = provisioning_config.non_secret_dm_layout.get_size()

    if len(data) >= cm_data_size and len(secret_values) >= cm_secret_size:
        kind = "cm"
        non_secret_values = copy.deepcopy(
            provisioning_config.non_secret_cm_layout)
        secret_layout = copy.deepcopy(provisioning_config.secret_cm_layout)
        data = data[:cm_data_size]
        secret_values = secret_values[:cm_secret_size]
    elif len(data) >= dm_data_size and len(secret_values) >= dm_secret_size:
        kind = "dm"
        non_secret_values = copy.deepcopy(
            provisioning_config.non_secret_dm_layout)
        secret_layout = copy.deepcopy(provisioning_config.secret_dm_layout)
        data = data[:dm_data_size]
        secret_values = secret_values[:dm_secret_size]
    else:
        raise ValueError(
            "Unable to determine provisioning blob payload layout")

    non_secret_values.set_value_from_bytes(data)
    secret_layout.set_value_from_bytes(secret_values)

    return ProvisioningMessage(kind=kind,
                               blob=blob,
                               header=blob_header,
                               code=code,
                               non_secret_values=non_secret_values,
                               secret_values=secret_layout)


def load_cmake_cache(cmake_cache_file: str) -> dict[str, str]:
    config = {}
    with open(cmake_cache_file, encoding="utf-8") as cache_file:
        for line in cache_file:
            line = line.strip()
            if not line or line.startswith("//") or line.startswith("#"):
                continue

            name_and_type, _, value = line.partition("=")
            if not _ or ":" not in name_and_type:
                continue

            name, _, _type = name_and_type.partition(":")
            config[name] = value

    return config


def derive_provisioning_key(
    cmake_cache: dict[str, str],
    key_owner: str,
    tp_mode_name: str,
) -> bytes:
    return key_helpers.derive_provisioning_key(cmake_cache, key_owner, tp_mode_name)


def _tp_mode_enum(provisioning_message_config: Provisioning_message_config, target_tp_mode):
    tp_mode_enum_name = {
        "LCM_TP_MODE_TCI": "RSE_PROVISIONING_AUTH_MSG_REQUIRES_TP_MODE_TCI",
        "LCM_TP_MODE_PCI": "RSE_PROVISIONING_AUTH_MSG_REQUIRES_TP_MODE_PCI",
    }[target_tp_mode.name]
    return provisioning_message_config.enums[
        "rse_provisioning_auth_msg_required_tp_mode_config_t"
    ].dict[tp_mode_enum_name]


def set_blob_tp_mode(
    blob,
    target_tp_mode,
    provisioning_message_config: Provisioning_message_config,
):
    blob = copy.deepcopy(blob)
    purpose = blob.blob.header.purpose.get_value()
    tp_mode_offset = int(
        provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_PURPOSE_TP_MODE_OFFSET,
        0,
    )
    tp_mode_mask = int(
        provisioning_message_config.RSE_PROVISIONING_AUTH_MSG_PURPOSE_TP_MODE_MASK,
        0,
    )
    purpose &= ~(tp_mode_mask << tp_mode_offset)
    purpose |= _tp_mode_enum(provisioning_message_config,
                             target_tp_mode).get_value() << tp_mode_offset
    blob.blob.header.purpose.set_value(purpose)
    return blob


def retarget_provisioning_blob(
    blob,
    target_tp_mode,
    signing_key: str,
    encryption_key: bytes,
    key_owner: str,
):
    from .. import framework

    args = framework.get_args()
    blob = set_blob_tp_mode(blob, target_tp_mode,
                            args.provisioning_message_config)
    source_encryption_key = key_helpers.derive_provisioning_key(
        args.provisioning_cmake_cache,
        key_owner,
        key_helpers.get_source_tp_mode_name(args.provisioning_cmake_cache),
    )
    return sign_blob(
        blob,
        signing_key,
        encryption_key,
        source_encryption_key=source_encryption_key,
    )


def get_blob_sign_and_encrypt_kwargs(cmake_cache: dict[str, str], encryption_key: bytes,
                                     sign_key: str | None = None) -> dict:
    kwargs = {
        "encrypt_key": encryption_key,
        "encrypt_alg": cmake_cache["RSE_PROVISIONING_ENCRYPTION_ALG"],
        "kdf_args": {},
        "sign_alg": cmake_cache["RSE_PROVISIONING_SIGN_ALG"],
        "sign_hash_alg": convert_hash_define(cmake_cache["RSE_PROVISIONING_HASH_ALG"]),
    }

    if sign_key is not None:
        kwargs["sign_key"] = sign_key
    elif "RSE_CM_PROVISIONING_SIGNING_KEY" in cmake_cache:
        kwargs["sign_key"] = key_helpers.get_build_keys(
            cmake_cache).cm_provisioning_signing_key

    return kwargs


def sign_blob(
    blob,
    signing_key: str,
    encryption_key: bytes | None = None,
    *,
    source_encryption_key: bytes | None = None,
    code_override: bytes | None = None,
    data_override: bytes | None = None,
    secret_values_override: bytes | None = None,
):
    from .. import framework

    args = framework.get_args()
    provisioning_message_config = args.provisioning_message_config
    cmake_cache = args.provisioning_cmake_cache

    if isinstance(blob, bytes):
        blob = load_provisioning_blob(blob, provisioning_message_config)

    blob_header = blob.blob.header
    metadata = blob_header.metadata.get_value()
    purpose = blob_header.purpose.get_value()
    code, data, secret_values = _split_blob_payload(blob, blob_header)
    code_data_decryption, secret_values_decryption = _extract_details(
        metadata, provisioning_message_config)
    decrypt_key = encryption_key if source_encryption_key is None else source_encryption_key

    sign_and_encrypt_kwargs = get_blob_sign_and_encrypt_kwargs(
        cmake_cache,
        encryption_key,
        sign_key=signing_key,
    )
    aes_code_data_decryption = (
        provisioning_message_config
        .RSE_PROVISIONING_AUTH_MSG_CODE_DATA_DECRYPTION_AES
        .get_value()
    )
    aes_secret_values_decryption = (
        provisioning_message_config
        .RSE_PROVISIONING_AUTH_MSG_SECRET_VALUES_DECRYPTION_AES
        .get_value()
    )

    if code_data_decryption == aes_code_data_decryption and (
        code_override is None or data_override is None
    ):
        if decrypt_key is None:
            raise ValueError(
                "An encryption key is required to re-sign an encrypted provisioning blob")
        plaintext = _decrypt_aes_ctr(
            code + data, decrypt_key, blob_header.iv.to_bytes())
        code = plaintext[:len(code)]
        data = plaintext[len(code):]

    if (
        secret_values_decryption == aes_secret_values_decryption
        and secret_values_override is None
    ):
        if decrypt_key is None:
            raise ValueError(
                "An encryption key is required to re-sign an encrypted provisioning blob")
        secret_values = _decrypt_aes_ctr(
            secret_values, decrypt_key, blob_header.iv.to_bytes())

    if code_override is not None:
        code = code_override
    if data_override is not None:
        data = data_override
    if secret_values_override is not None:
        secret_values = secret_values_override

    blob_type = _extract_blob_purpose_field(
        provisioning_message_config,
        purpose,
        "RSE_PROVISIONING_AUTH_MSG_PURPOSE_TYPE",
        "rse_provisioning_auth_msg_type_t",
    )
    sp_mode = _extract_blob_purpose_field(
        provisioning_message_config,
        purpose,
        "RSE_PROVISIONING_AUTH_MSG_PURPOSE_SP_MODE",
        "rse_provisioning_auth_msg_required_sp_mode_config_t",
    )
    valid_lcses = _extract_blob_valid_lcses(
        provisioning_message_config, purpose)
    signature_config = _extract_blob_details_field(
        provisioning_message_config,
        metadata,
        "RSE_PROVISIONING_AUTH_MSG_DETAILS_SIGNATURE",
        "rse_provisioning_auth_msg_signature_config_t",
    )
    non_rom_pk_config = _extract_blob_details_field(
        provisioning_message_config,
        metadata,
        "RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE",
        "rse_provisioning_auth_msg_non_rom_pk_type_config_t",
    )
    encrypt_code_and_data = _extract_blob_details_field(
        provisioning_message_config,
        metadata,
        "RSE_PROVISIONING_AUTH_MSG_DETAILS_CODE_DATA_DECRYPTION",
        "rse_provisioning_auth_msg_code_and_data_decryption_config_t",
    )
    encrypt_secret_values = _extract_blob_details_field(
        provisioning_message_config,
        metadata,
        "RSE_PROVISIONING_AUTH_MSG_DETAILS_SECRET_VALUES_DECRYPTION",
        "rse_provisioning_auth_msg_secret_values_decryption_config_t",
    )
    sign_key_cm_rotpk = _extract_sign_key_cm_rotpk_idx(
        provisioning_message_config, metadata)
    tp_mode = _extract_blob_purpose_field(
        provisioning_message_config,
        purpose,
        "RSE_PROVISIONING_AUTH_MSG_PURPOSE_TP_MODE",
        "rse_provisioning_auth_msg_required_tp_mode_config_t",
    )
    soc_uid = blob_header.soc_uid.to_bytes()
    if not any(soc_uid):
        soc_uid = None

    rebuilt_blob = provisioning_message_module.create_blob_message(
        provisioning_message_config=provisioning_message_config,
        blob_type=blob_type,
        tp_mode=tp_mode,
        sp_mode=sp_mode,
        valid_lcs=valid_lcses,
        signature_config=signature_config,
        non_rom_pk_config=non_rom_pk_config,
        sign_key_cm_rotpk=sign_key_cm_rotpk,
        soc_uid=soc_uid,
        version=blob_header.version.get_value(),
        code=code,
        data=data,
        secret_values=secret_values,
        encrypt_code_and_data=encrypt_code_and_data,
        encrypt_secret_values=encrypt_secret_values,
        sign_and_encrypt_kwargs=sign_and_encrypt_kwargs,
    )

    rebuilt_message = load_provisioning_blob(rebuilt_blob, provisioning_message_config)
    provisioning_code_elf = getattr(blob, "provisioning_code_elf", None)
    if provisioning_code_elf is not None:
        rebuilt_message.provisioning_code_elf = provisioning_code_elf
    return rebuilt_message


def _noop_provisioning_payload(
    return_value: int,
) -> tuple[bytes, bytes, bytes, str | None]:
    if return_value == 0:
        from .. import synthetic_states

        template_blob = synthetic_states.get_provisioning_blob_for_state(
            LCS.LCM_LCS_CM,
            TP_MODE.LCM_TP_MODE_VIRGIN,
        )
        if template_blob is None:
            raise RuntimeError(
                "Synthetic CM/VIRGIN start-state provisioning blob is unavailable"
            )
        template_header = template_blob.blob.header
        code, data, secret_values = _split_blob_payload(template_blob, template_header)
        return (
            code,
            data,
            secret_values,
            getattr(template_blob, "provisioning_code_elf", None),
        )
    if return_value == 1:
        return THUMB_RETURN_1, bytes(0), bytes(0), None

    raise ValueError(
        f"Unsupported noop provisioning return value {return_value}")


def cm_blob_encryption_tp_mode(tp_mode: TP_MODE) -> TP_MODE:
    if tp_mode == TP_MODE.LCM_TP_MODE_VIRGIN:
        return TP_MODE.LCM_TP_MODE_TCI

    return tp_mode


def provisioning_key_owner_for_lcs(lcs: LCS) -> str:
    return "CM" if lcs == LCS.LCM_LCS_CM else "DM"


def _provisioning_signing_key(key_owner: str) -> str:
    from .. import framework

    # Current CM and DM provisioning blobs are signed by the CM provisioning
    # signing key.
    return key_helpers.get_build_keys(
        framework.get_args().provisioning_cmake_cache).cm_provisioning_signing_key


def _provisioning_encryption_key(key_owner: str, tp_mode: TP_MODE) -> bytes:
    from .. import framework

    if key_owner == "CM":
        tp_mode = cm_blob_encryption_tp_mode(tp_mode)

    return key_helpers.derive_provisioning_key(
        framework.get_args().provisioning_cmake_cache,
        key_owner,
        tp_mode.name,
    )


def make_noop_provisioning_blob(
    blob,
    key_owner: str,
    tp_mode: TP_MODE,
    return_value: int = 0,
):
    code_override, data_override, secret_values_override, template_code_elf = (
        _noop_provisioning_payload(return_value)
    )
    noop_blob = sign_blob(
        blob,
        _provisioning_signing_key(key_owner),
        _provisioning_encryption_key(key_owner, tp_mode),
        code_override=code_override,
        data_override=data_override,
        secret_values_override=secret_values_override,
    )
    if template_code_elf is not None:
        noop_blob.provisioning_code_elf = template_code_elf
    return noop_blob
