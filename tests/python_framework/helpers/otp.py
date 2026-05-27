#!/usr/bin/python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

from __future__ import annotations

import copy
import logging
import secrets
from math import log2

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from rse.otp_config import OTP_config

from ..lcs import LCS, LCSState, TP_MODE
from . import keys as key_helpers
from .provisioning import ProvisioningMessage
from sys import getsizeof
from .. import framework


logger = logging.getLogger("TF-M.{}".format(__name__))


TP_MODE_CONFIG_FROM_LCM_SPEC = {
    # Life Cycle Manager Architecture Specification, Table 3-16 / step 5.2.1:
    # TP mode is encoded in OTP at offset 0x00E0 using these raw values.
    TP_MODE.LCM_TP_MODE_VIRGIN: 0x00000000,
    TP_MODE.LCM_TP_MODE_TCI: 0x0000FFFF,
    TP_MODE.LCM_TP_MODE_PCI: 0xFFFF0000,
}

RMA_FLAG_SET_VALUE = 0xFFFFFFFF
SOC_UID_FIXED = bytes.fromhex("b22cf2404ce646c67e77943a")
SOC_FAMILY_ID_DUMMY = bytes.fromhex("deadbeef")
IEEE_ECID_DUMMY = bytes.fromhex("feedc0defeedc0defeedc0defeedc0de")

_reference_start_states = {}


def set_reference_start_states(reference_start_states):
    global _reference_start_states
    _reference_start_states = copy.deepcopy(reference_start_states)


OTP_AREA_AUTH_TAG_BITS = 21
OTP_AREA_ZERO_COUNT_MASK = (1 << (32 - OTP_AREA_AUTH_TAG_BITS)) - 1
OTP_AREA_ZERO_COUNT_SHIFT = OTP_AREA_AUTH_TAG_BITS


def lcm_tp_mode_register_value(tp_mode: TP_MODE) -> int:
    return TP_MODE_CONFIG_FROM_LCM_SPEC[tp_mode]


def _count_zero_bits(data: bytes) -> int:
    return sum(8 - byte.bit_count() for byte in data)


def _otp_key_mask_slice(
    otp_state: OTP_config,
    field_name: str,
    field_len: int,
) -> bytes | None:
    if _tp_mode_for_state(otp_state) != TP_MODE.LCM_TP_MODE_PCI:
        return None

    mask = framework.get_args().otp_key_mask
    if len(mask) != 192:
        raise ValueError(f"OTP key mask was {len(mask)} bytes, expected 192")

    key_offset = _field_offset_in_struct(
        otp_state.header.lcm_hardware_area,
        field_name,
    )
    key_end = key_offset + field_len
    if key_end > len(mask):
        raise ValueError(
            f"OTP key mask is too short for {field_name} at offset 0x{key_offset:x}"
        )

    return mask[key_offset:key_end]


def _hw_key_zero_count(otp_state: OTP_config, field_name: str) -> int:
    key = getattr(otp_state.header.lcm_hardware_area, field_name).to_bytes()
    mask = _otp_key_mask_slice(otp_state, field_name, len(key))
    if mask is not None:
        key = bytes(key_byte ^ mask_byte
                    for key_byte, mask_byte in zip(key, mask))

    return _count_zero_bits(key)


def _set_zero_count(field, data: bytes):
    field.set_value(_count_zero_bits(data))


def _otp_area_authentication_enabled(otp_state: OTP_config) -> bool:
    return hasattr(otp_state.defines, "RSE_OTP_AREA_AUTHENTICATION")


def _pack_otp_area_zero_count(zero_count: int) -> int:
    return (zero_count & OTP_AREA_ZERO_COUNT_MASK) << OTP_AREA_ZERO_COUNT_SHIFT


def _unpack_otp_area_zero_count(zero_count: int) -> int:
    return (zero_count >> OTP_AREA_ZERO_COUNT_SHIFT) & OTP_AREA_ZERO_COUNT_MASK


def _expected_otp_area_zero_count_value(
    otp_state: OTP_config,
    data: bytes,
    skip_write_if_empty: bool = False,
) -> int:
    if skip_write_if_empty and not any(data):
        return 0

    zero_count = _count_zero_bits(data)
    if _otp_area_authentication_enabled(otp_state):
        return _pack_otp_area_zero_count(zero_count)

    return zero_count


def _set_authenticated_zero_count(otp_state: OTP_config, field, data: bytes):
    field.set_value(_expected_otp_area_zero_count_value(otp_state, data))


def _pack_zero_bit_counts(*values: int) -> int:
    packed = 0

    for index, value in enumerate(values):
        packed |= (value & 0xFF) << (index * 8)

    return packed


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0

    counts = {}
    for byte in data:
        counts[byte] = counts.get(byte, 0) + 1

    entropy = 0.0
    for count in counts.values():
        probability = count / len(data)
        entropy -= probability * log2(probability)

    return entropy


def _has_high_entropy(data: bytes) -> bool:
    if not data or data == bytes(len(data)) or data == bytes([0xFF]) * len(data):
        return False

    if len(set(data)) < min(4, len(data)):
        return False

    return _shannon_entropy(data) >= 3.0


def _all_ones_bytes(length: int) -> bytes:
    return bytes([0xFF]) * length


def _is_all_ones(data: bytes) -> bool:
    return data == _all_ones_bytes(len(data))


def _soc_id_area(otp_state: OTP_config):
    if hasattr(otp_state.defines, "RSE_OTP_HAS_SOC_AREA"):
        return otp_state.soc.soc_id_area
    if hasattr(otp_state.header, "soc_id_area"):
        return otp_state.header.soc_id_area
    return otp_state.soc.soc_id_area


def _soc_id_prefix(otp_state: OTP_config) -> str:
    soc_id_area = _soc_id_area(otp_state)
    if hasattr(otp_state.header, "soc_id_area"):
        return "header.soc_id_area"

    soc_prefix = f"{soc_id_area.name}"
    if not soc_prefix.startswith("soc."):
        soc_prefix = f"soc.{soc_prefix}"
    return soc_prefix


def _expected_soc_uid_fixed_value(length: int) -> bytes | None:
    if length > len(SOC_UID_FIXED):
        return None

    return SOC_UID_FIXED[:length]


def _soc_uid_is_valid(unique_id: bytes) -> bool:
    return (
        _has_high_entropy(unique_id)
        or unique_id == _expected_soc_uid_fixed_value(len(unique_id))
    )


def _ensure_soc_area_serialized(otp_state: OTP_config):
    if not hasattr(otp_state.defines, "RSE_OTP_HAS_SOC_AREA"):
        return

    if (
        otp_state.header.soc_area_info.offset.get_value() != 0
        and otp_state.header.soc_area_info.size.get_value() != 0
    ):
        return

    soc_area_info = copy.deepcopy(otp_state.header.soc_area_info)
    soc_area_info.offset.set_value(
        int(otp_state.RSE_OTP_SIZE) - otp_state.soc.get_size())
    soc_area_info.size.set_value(otp_state.soc.get_size())
    otp_state.header.soc_area_info.set_value_from_bytes(
        soc_area_info.to_bytes())
    _set_zero_count(otp_state.header.soc_area_info_zero_count,
                    otp_state.header.soc_area_info.to_bytes())


def _expected_soc_area_info_bytes(otp_state: OTP_config) -> bytes:
    soc_area_info = copy.deepcopy(otp_state.header.soc_area_info)
    soc_area_info.offset.set_value(
        int(otp_state.RSE_OTP_SIZE) - otp_state.soc.get_size())
    soc_area_info.size.set_value(otp_state.soc.get_size())
    return soc_area_info.to_bytes()


def _expected_soc_family_id(otp_state: OTP_config) -> bytes:
    soc_id_area = _soc_id_area(otp_state)
    return SOC_FAMILY_ID_DUMMY[:len(soc_id_area.family_id.to_bytes())]


def _expected_soc_ieee_ecid(otp_state: OTP_config) -> bytes:
    soc_id_area = _soc_id_area(otp_state)
    return IEEE_ECID_DUMMY[:len(soc_id_area.ieee_ecid.to_bytes())]


def _populate_soc_id_area(otp_state: OTP_config):
    _ensure_soc_area_serialized(otp_state)
    soc_id_area = _soc_id_area(otp_state)
    unique_id = SOC_UID_FIXED[:len(soc_id_area.unique_id.to_bytes())]
    family_id = SOC_FAMILY_ID_DUMMY[:len(soc_id_area.family_id.to_bytes())]
    ieee_ecid = IEEE_ECID_DUMMY[:len(soc_id_area.ieee_ecid.to_bytes())]

    soc_id_area.unique_id.set_value_from_bytes(unique_id)
    soc_id_area.family_id.set_value_from_bytes(family_id)
    soc_id_area.ieee_ecid.set_value_from_bytes(ieee_ecid)
    _set_zero_count(soc_id_area.zero_count_unique_id, unique_id)
    _set_zero_count(soc_id_area.zero_count_id, family_id + ieee_ecid)


def populate_soc_id(
    otp_state: OTP_config,
    unique_id: bytes | None = None,
    family_id: bytes | None = None,
    ieee_ecid: bytes | None = None,
):
    _ensure_soc_area_serialized(otp_state)
    soc_id_area = _soc_id_area(otp_state)

    if unique_id is None:
        unique_id = SOC_UID_FIXED[:len(soc_id_area.unique_id.to_bytes())]
    if family_id is None:
        family_id = SOC_FAMILY_ID_DUMMY[:len(soc_id_area.family_id.to_bytes())]
    if ieee_ecid is None:
        ieee_ecid = IEEE_ECID_DUMMY[:len(soc_id_area.ieee_ecid.to_bytes())]

    soc_id_area.unique_id.set_value_from_bytes(unique_id)
    soc_id_area.family_id.set_value_from_bytes(family_id)
    soc_id_area.ieee_ecid.set_value_from_bytes(ieee_ecid)
    _set_zero_count(soc_id_area.zero_count_unique_id, unique_id)
    _set_zero_count(soc_id_area.zero_count_id, family_id + ieee_ecid)


def populate_soc_uid(otp_state: OTP_config, unique_id: bytes | None = None):
    _ensure_soc_area_serialized(otp_state)
    soc_id_area = _soc_id_area(otp_state)
    if unique_id is None:
        unique_id = SOC_UID_FIXED[:len(soc_id_area.unique_id.to_bytes())]

    soc_id_area.unique_id.set_value_from_bytes(unique_id)
    _set_zero_count(soc_id_area.zero_count_unique_id, unique_id)


def _zero_bytes_field(field):
    field.set_value_from_bytes(bytes(len(field.to_bytes())))


def _top_level_field_offset(struct_obj, field_name: str) -> int:
    offset = 0

    for field in struct_obj._fields:
        if field.name == field_name:
            return offset

        offset += field.get_size()

    struct_name = getattr(struct_obj, "name", type(struct_obj).__name__)
    raise KeyError(f"Field {field_name} was not found in {struct_name}")


def _cm_zero_count_data(otp_state: OTP_config) -> bytes:
    cm_bytes = otp_state.cm.to_bytes()
    if hasattr(otp_state.cm, "security_characterization"):
        end = _top_level_field_offset(
            otp_state.cm, "security_characterization")
    else:
        rotpk_bytes_len = otp_state.cm.rotpk_areas.get_size(
        ) if hasattr(otp_state.cm, "rotpk_areas") else 0
        end = len(cm_bytes) - \
            rotpk_bytes_len if rotpk_bytes_len else len(cm_bytes)
    return cm_bytes[4:end]


def _cm_security_characterization_zero_count_data(otp_state: OTP_config) -> bytes:
    return otp_state.cm.security_characterization.to_bytes()[4:]


def _dm_zero_count_data(otp_state: OTP_config) -> bytes:
    dm_bytes = otp_state.dm.to_bytes()
    rotpk_bytes_len = otp_state.dm.rotpk_areas.get_size(
    ) if hasattr(otp_state.dm, "rotpk_areas") else 0
    end = len(dm_bytes) - rotpk_bytes_len if rotpk_bytes_len else len(dm_bytes)
    return dm_bytes[4:end]


def _aes_ctr_crypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    if not data:
        return data

    cipher = Cipher(algorithms.AES(key), modes.CTR(iv))
    return cipher.encryptor().update(data)


def _field_offset_in_struct(struct_obj, field_name: str) -> int:
    offset = 0

    for field in struct_obj._fields:
        if field.name == field_name:
            return offset

        if not field.name and hasattr(field, "_fields"):
            try:
                return offset + _field_offset_in_struct(field, field_name)
            except KeyError:
                pass

        offset += field.get_size()

    raise KeyError(f"Field {field_name} was not found in {
                   getattr(struct_obj, 'name', type(struct_obj).__name__)}")


def _secret_keys_iv(area_offset: int, area_struct) -> bytes:
    iv0 = area_offset + _field_offset_in_struct(area_struct, "secret_keys")
    return iv0.to_bytes(4, "little") + bytes(12)


def _encrypt_secret_keys(
    plaintext: bytes,
    key: bytes,
    area_offset: int,
    area_struct,
) -> bytes:
    return _aes_ctr_crypt(plaintext, key, _secret_keys_iv(area_offset, area_struct))


def _decrypt_secret_keys(ciphertext: bytes, key: bytes, area_offset: int, area_struct) -> bytes:
    return _aes_ctr_crypt(ciphertext, key, _secret_keys_iv(area_offset, area_struct))


def _iter_named_fields(node, prefix: str):
    if hasattr(node, "_fields"):
        for field in node._fields:
            next_prefix = prefix
            if field.name:
                next_prefix = f"{prefix}.{
                    field.name}" if prefix else field.name
            yield from _iter_named_fields(field, next_prefix)
        return

    if hasattr(node, "_members") and not hasattr(node, "dict"):
        yield prefix, node
        return

    yield prefix, node


def _iter_otp_fields(otp_state: OTP_config):
    for region_name in otp_state.region_names:
        yield from _iter_named_fields(getattr(otp_state, region_name), region_name)


def _is_region_active(otp_state: OTP_config, region_name: str) -> bool:
    if region_name == "header":
        return True

    area_info = getattr(otp_state.header, f"{region_name}_area_info", None)
    if area_info is None:
        return True

    return area_info.offset.get_value() != 0 and area_info.size.get_value() != 0


def _format_field_value(field) -> str:
    if hasattr(field, "_members") and not hasattr(field, "dict"):
        return field.to_bytes().hex()

    if hasattr(field, "get_value"):
        return f"0x{field.get_value():0{field.get_size() * 2}x}"

    return field.to_bytes().hex()


def _is_incrementing_ones_bit_counter(data: bytes) -> bool:
    value = int.from_bytes(data, "little")
    return value == 0 or (value & (value + 1)) == 0


def _is_nv_counter_field_path(path: str) -> bool:
    field_name = path.rsplit(".", 1)[-1]

    if field_name.endswith("zero_count"):
        return False

    return (
        field_name in {
            "krtl_usage_counter",
            "lft_counter",
            "cm_reprovisioning",
            "cm_rotpk_revocation",
            "dm_rotpk_revocation",
        }
        or field_name.startswith("security_version_counters_bank_")
    )


def _is_otp_area_authenticated_zero_count_path(path: str) -> bool:
    return (
        path == "cm.security_characterization.cm_char_zc"
        or (path.startswith("cm.rotpk_areas") and path.endswith(".zero_count"))
        or (path.startswith("dm.rotpk_areas") and path.endswith(".zero_count"))
    )


def _source_lcs_for_validation(lcs: LCS) -> tuple[LCS, ...]:
    if lcs == LCS.LCM_LCS_RMA:
        return (LCS.LCM_LCS_CM, LCS.LCM_LCS_DM, LCS.LCM_LCS_SE)
    return (lcs,)


def _source_reference_states_for_validation(
    lcs: LCS,
    tp_mode: TP_MODE,
) -> list[tuple[LCS, OTP_config]]:
    candidates: list[tuple[LCS, OTP_config]] = []

    for source_lcs in _source_lcs_for_validation(lcs):
        reference_state = _reference_start_states.get(
            LCSState(source_lcs, tp_mode))
        if reference_state is None:
            continue

        candidate_otp = reference_state.otp_state
        if lcs == LCS.LCM_LCS_RMA:
            candidate_otp = generate_rma_state(candidate_otp)

        candidates.append((source_lcs, candidate_otp))

    return candidates


def _device_specific_field_paths_for_lcs(
    otp_state: OTP_config,
    source_lcs: LCS,
    validation_lcs: LCS,
) -> set[str]:
    paths = set()

    paths.update(
        {
            # The LCM HW does not read these back as ordinary OTP state after
            # lifecycle-transition trigger writes.
            "header.lcm_hardware_area.cm_config_1",
            "header.lcm_hardware_area.dm_config",
        }
    )

    if source_lcs in (LCS.LCM_LCS_DM, LCS.LCM_LCS_SE):
        paths.update(
            {
                "header.lcm_hardware_area.huk",
                "header.lcm_hardware_area.kp_cm",
                "header.lcm_hardware_area.kce_cm",
                "cm.secret_keys",
                "cm.zero_count",
                "cm.cod.cod_cmac",
                "cm.cod.rak_pub",
            }
        )

    if source_lcs in (LCS.LCM_LCS_CM, LCS.LCM_LCS_DM, LCS.LCM_LCS_SE):
        if hasattr(otp_state.defines, "RSE_OTP_HAS_SOC_AREA"):
            paths.update(
                {
                    "header.soc_area_info",
                    "header.soc_area_info_zero_count",
                }
            )

        soc_prefix = _soc_id_prefix(otp_state)
        paths.add(f"{soc_prefix}.unique_id")
        paths.add(f"{soc_prefix}.family_id")
        paths.add(f"{soc_prefix}.ieee_ecid")
        paths.add(f"{soc_prefix}.zero_count_unique_id")
        paths.add(f"{soc_prefix}.zero_count_id")

    if source_lcs == LCS.LCM_LCS_SE:
        paths.update(
            {
                "header.lcm_hardware_area.kp_dm",
                "header.lcm_hardware_area.kce_dm",
                "dm.secret_keys",
                "dm.zero_count",
            }
        )

    if validation_lcs == LCS.LCM_LCS_RMA:
        paths.update(
            {
                "header.lcm_hardware_area.guk",
                "header.lcm_hardware_area.huk",
                "header.lcm_hardware_area.kp_cm",
                "header.lcm_hardware_area.kce_cm",
                "header.lcm_hardware_area.kp_dm",
                "header.lcm_hardware_area.kce_dm",
                "cm.secret_keys",
                "dm.secret_keys",
            }
        )

    return paths


def _tp_mode_name_for_state(otp_state: OTP_config) -> str:
    tp_mode_value = otp_state.header.lcm_hardware_area.tp_mode_config.get_value()
    for tp_mode, raw_value in TP_MODE_CONFIG_FROM_LCM_SPEC.items():
        if raw_value == tp_mode_value:
            return tp_mode.name

    raise ValueError(f"Unsupported TP mode register value: 0x{
                     tp_mode_value:08x}")


def _tp_mode_for_state(otp_state: OTP_config) -> TP_MODE:
    tp_mode_value = otp_state.header.lcm_hardware_area.tp_mode_config.get_value()
    for tp_mode, raw_value in TP_MODE_CONFIG_FROM_LCM_SPEC.items():
        if raw_value == tp_mode_value:
            return tp_mode

    raise ValueError(f"Unsupported TP mode register value: 0x{
                     tp_mode_value:08x}")


def _otp_dma_ics_hash(otp_state: OTP_config) -> bytes:
    digest = hashes.Hash(hashes.SHA384())
    digest.update(otp_state.header.dma_ics.to_bytes())
    return digest.finalize()


def _cod_fields_bytes(otp_state: OTP_config, rak_pub: bytes) -> bytes:
    soc_id_area = _soc_id_area(otp_state)
    return b"".join(
        (
            soc_id_area.unique_id.to_bytes(),
            soc_id_area.family_id.to_bytes(),
            soc_id_area.ieee_ecid.to_bytes(),
            # Firmware currently leaves cod_fields.soc_die_id as zero.
            bytes(4),
            rak_pub,
            otp_state.cm.provisioning_blob_version.get_value().to_bytes(4, "little"),
            otp_state.bl1_patch.bl1_main_hash.to_bytes(),
            _otp_dma_ics_hash(otp_state),
        )
    )


def _expected_cod_rak_pub(otp_state: OTP_config) -> bytes:
    cmake_cache = framework.get_args().provisioning_cmake_cache
    rak_algorithm = key_helpers.get_rak_algorithm(cmake_cache)
    return key_helpers.derive_rak_public_key(
        otp_state.header.lcm_hardware_area.huk.to_bytes(),
        rak_algorithm,
    )


def _expected_cod_cmac(otp_state: OTP_config, tp_mode_name: str) -> bytes:
    from .. import framework

    soc_family_id = _soc_id_area(otp_state).family_id.to_bytes()
    export_key = key_helpers.derive_export_key(
        framework.get_args().provisioning_cmake_cache,
        tp_mode_name,
        soc_family_id,
    )
    rak_pub = _expected_cod_rak_pub(otp_state)
    return key_helpers.aes_cmac(export_key, _cod_fields_bytes(otp_state, rak_pub))


def _chip_output_data_enabled(config: object | None) -> bool:
    return config is None or hasattr(config, "RSE_ENABLE_CHIP_OUTPUT_DATA")


def _populate_cm_cod(otp_state: OTP_config, config: object | None = None):
    if not _chip_output_data_enabled(config) or not hasattr(otp_state.cm, "cod"):
        return

    tp_mode_name = _tp_mode_name_for_state(otp_state)
    rak_pub = _expected_cod_rak_pub(otp_state)
    cmake_cache = framework.get_args().provisioning_cmake_cache
    rak_algorithm = key_helpers.get_rak_algorithm(cmake_cache)
    if hasattr(otp_state.cm.cod, "rak_pub") and rak_algorithm != "mldsa":
        otp_state.cm.cod.rak_pub.set_value_from_bytes(rak_pub)
    otp_state.cm.cod.cod_cmac.set_value_from_bytes(
        _expected_cod_cmac(otp_state, tp_mode_name))


def _validate_soc_area_info_fields(
    otp_state: OTP_config,
    validation_lcs: LCS,
) -> list[str]:
    errors = []

    if not hasattr(otp_state.defines, "RSE_OTP_HAS_SOC_AREA"):
        return errors

    soc_area_info_may_be_set = validation_lcs == LCS.LCM_LCS_CM
    soc_area_info_must_be_set = not soc_area_info_may_be_set

    soc_area_info = otp_state.header.soc_area_info.to_bytes()
    soc_area_info_zero_count = otp_state.header.soc_area_info_zero_count.get_value()
    expected_soc_area_info = _expected_soc_area_info_bytes(otp_state)
    expected_soc_area_info_zero_count = _count_zero_bits(
        expected_soc_area_info)

    if any(soc_area_info):
        if soc_area_info != expected_soc_area_info:
            expected_description = expected_soc_area_info.hex()
            if soc_area_info_may_be_set:
                expected_description += " or zeroed"
            errors.append(
                "header.soc_area_info: expected "
                f"{expected_description}, got {soc_area_info.hex()}"
            )
        if soc_area_info_zero_count != expected_soc_area_info_zero_count:
            errors.append(
                "header.soc_area_info_zero_count: expected "
                f"0x{expected_soc_area_info_zero_count:08x}, "
                f"got 0x{soc_area_info_zero_count:08x}"
            )
    else:
        if soc_area_info_must_be_set:
            errors.append(
                "header.soc_area_info: expected populated data, got zeroed")
        if soc_area_info_zero_count != 0:
            errors.append(
                "header.soc_area_info_zero_count: expected 0x00000000, "
                f"got 0x{soc_area_info_zero_count:08x}"
            )

    return errors


def _validate_soc_id_fields(
    otp_state: OTP_config,
    validation_lcs: LCS,
    tp_mode: TP_MODE,
) -> list[str]:
    errors = []

    soc_ids_must_be_unset = (
        validation_lcs == LCS.LCM_LCS_CM
        and tp_mode == TP_MODE.LCM_TP_MODE_VIRGIN
    )
    soc_ids_may_be_set = (
        validation_lcs == LCS.LCM_LCS_CM
        and tp_mode in (TP_MODE.LCM_TP_MODE_TCI, TP_MODE.LCM_TP_MODE_PCI)
    )
    soc_ids_must_be_set = not soc_ids_must_be_unset and not soc_ids_may_be_set

    soc_id_area = _soc_id_area(otp_state)
    soc_prefix = _soc_id_prefix(otp_state)
    unique_id = soc_id_area.unique_id.to_bytes()
    family_id = soc_id_area.family_id.to_bytes()
    ieee_ecid = soc_id_area.ieee_ecid.to_bytes()
    zero_count_unique_id = soc_id_area.zero_count_unique_id.get_value()
    zero_count_id = soc_id_area.zero_count_id.get_value()

    if any(unique_id):
        if soc_ids_must_be_unset:
            errors.append(
                f"{soc_prefix}: expected zeroed values, got populated data")

        if not _soc_uid_is_valid(unique_id):
            expected_fixed_unique_id = _expected_soc_uid_fixed_value(
                len(unique_id))
            fixed_uid_description = (
                expected_fixed_unique_id.hex()
                if expected_fixed_unique_id is not None
                else "the platform fixed value"
            )
            errors.append(
                f"{soc_prefix}.unique_id: expected high-entropy device-specific data "
                f"or fixed value {fixed_uid_description}"
            )

        expected_unique_id_zero_count = _count_zero_bits(unique_id)
        if zero_count_unique_id != expected_unique_id_zero_count:
            errors.append(
                f"{soc_prefix}.zero_count_unique_id: expected "
                f"0x{expected_unique_id_zero_count:08x}, got 0x{
                    zero_count_unique_id:08x}"
            )
    else:
        if soc_ids_must_be_set:
            errors.append(
                f"{soc_prefix}: expected populated data, got zeroed values")
        if zero_count_unique_id != 0:
            errors.append(
                f"{soc_prefix}.zero_count_unique_id: expected 0x00000000, "
                f"got 0x{zero_count_unique_id:08x}"
            )

    if any(family_id + ieee_ecid):
        if soc_ids_must_be_unset:
            errors.append(
                f"{soc_prefix}: expected zeroed values, got populated data")

        expected_family_id = _expected_soc_family_id(otp_state)
        expected_ieee_ecid = _expected_soc_ieee_ecid(otp_state)
        expected_suffix = " or zeroed" if soc_ids_may_be_set else ""

        if family_id != expected_family_id:
            errors.append(
                f"{soc_prefix}.family_id: expected {
                    expected_family_id.hex()}{expected_suffix}, "
                f"got {family_id.hex()}"
            )
        if ieee_ecid != expected_ieee_ecid:
            errors.append(
                f"{soc_prefix}.ieee_ecid: expected {
                    expected_ieee_ecid.hex()}{expected_suffix}, "
                f"got {ieee_ecid.hex()}"
            )

        expected_id_zero_count = _count_zero_bits(family_id + ieee_ecid)
        if zero_count_id != expected_id_zero_count:
            errors.append(
                f"{soc_prefix}.zero_count_id: expected "
                f"0x{expected_id_zero_count:08x}, got 0x{
                    zero_count_id:08x}"
            )
    else:
        if soc_ids_must_be_set:
            errors.append(
                f"{soc_prefix}: expected populated data, got zeroed values")
        if zero_count_id != 0:
            errors.append(
                f"{soc_prefix}.zero_count_id: expected 0x00000000, "
                f"got 0x{zero_count_id:08x}"
            )

    return errors


def _validate_device_specific_fields_for_lcs(
    otp_state: OTP_config,
    source_lcs: LCS,
    validation_lcs: LCS,
    config: object | None = None,
) -> list[str]:
    errors = []

    if validation_lcs in (LCS.LCM_LCS_CM, LCS.LCM_LCS_DM, LCS.LCM_LCS_SE, LCS.LCM_LCS_RMA):
        tp_mode = _tp_mode_for_state(otp_state)
        errors.extend(_validate_soc_area_info_fields(otp_state, validation_lcs))
        errors.extend(_validate_soc_id_fields(
            otp_state, validation_lcs, tp_mode))

    if validation_lcs == LCS.LCM_LCS_RMA:
        rma_overwritten_fields = [
            ("header.lcm_hardware_area.guk",
             otp_state.header.lcm_hardware_area.guk.to_bytes()),
            ("header.lcm_hardware_area.huk",
             otp_state.header.lcm_hardware_area.huk.to_bytes()),
            ("header.lcm_hardware_area.kp_cm",
             otp_state.header.lcm_hardware_area.kp_cm.to_bytes()),
            ("header.lcm_hardware_area.kce_cm",
             otp_state.header.lcm_hardware_area.kce_cm.to_bytes()),
            ("header.lcm_hardware_area.kp_dm",
             otp_state.header.lcm_hardware_area.kp_dm.to_bytes()),
            ("header.lcm_hardware_area.kce_dm",
             otp_state.header.lcm_hardware_area.kce_dm.to_bytes()),
        ]
        for path, value in rma_overwritten_fields:
            expected_value = _all_ones_bytes(len(value))
            if value != expected_value:
                errors.append(f"{path}: expected {
                              expected_value.hex()}, got {value.hex()}")

        if (
            hasattr(otp_state.cm, "secret_keys")
            and not _has_high_entropy(otp_state.cm.secret_keys.to_bytes())
        ):
            errors.append(
                "cm.secret_keys: expected high-entropy encrypted data")

        if (
            hasattr(otp_state.dm, "secret_keys")
            and not _has_high_entropy(otp_state.dm.secret_keys.to_bytes())
        ):
            errors.append(
                "dm.secret_keys: expected high-entropy encrypted data")

        return errors

    if source_lcs in (LCS.LCM_LCS_DM, LCS.LCM_LCS_SE):
        if not _has_high_entropy(otp_state.header.lcm_hardware_area.huk.to_bytes()):
            errors.append(
                "header.lcm_hardware_area.huk: expected high-entropy device-specific data")
        if not _has_high_entropy(otp_state.header.lcm_hardware_area.kp_cm.to_bytes()):
            errors.append(
                "header.lcm_hardware_area.kp_cm: expected high-entropy device-specific data")
        if not _has_high_entropy(otp_state.header.lcm_hardware_area.kce_cm.to_bytes()):
            errors.append(
                "header.lcm_hardware_area.kce_cm: expected high-entropy device-specific data")

        expected_cm_zero_count = _count_zero_bits(
            _cm_zero_count_data(otp_state))
        if otp_state.cm.zero_count.get_value() != expected_cm_zero_count:
            errors.append(
                f"cm.zero_count: expected 0x{expected_cm_zero_count:08x}, "
                f"got 0x{otp_state.cm.zero_count.get_value():08x}"
            )

        if hasattr(otp_state.cm, "security_characterization"):
            cm_security_characterization_data = _cm_security_characterization_zero_count_data(
                otp_state)
            actual_cm_char_zc = otp_state.cm.security_characterization.cm_char_zc.get_value()
            expected_cm_char_zc = _expected_otp_area_zero_count_value(
                otp_state,
                cm_security_characterization_data,
                skip_write_if_empty=True,
            )
            if _otp_area_authentication_enabled(otp_state):
                actual_cm_char_zc = _unpack_otp_area_zero_count(
                    actual_cm_char_zc)
                expected_cm_char_zc = _unpack_otp_area_zero_count(
                    expected_cm_char_zc)
            if actual_cm_char_zc != expected_cm_char_zc:
                errors.append(
                    "cm.security_characterization.cm_char_zc: expected "
                    f"0x{expected_cm_char_zc:08x}, got 0x{
                        actual_cm_char_zc:08x}"
                )

        if _chip_output_data_enabled(config) and hasattr(otp_state.cm, "cod"):
            cmake_cache = framework.get_args().provisioning_cmake_cache
            rak_algorithm = key_helpers.get_rak_algorithm(cmake_cache)
            if hasattr(otp_state.cm.cod, "rak_pub") and rak_algorithm != "mldsa":
                expected_rak_pub = _expected_cod_rak_pub(otp_state)
                actual_rak_pub = otp_state.cm.cod.rak_pub.to_bytes()
                if actual_rak_pub != expected_rak_pub:
                    errors.append(
                        f"cm.cod.rak_pub: expected {expected_rak_pub.hex()}, "
                        f"got {actual_rak_pub.hex()}"
                    )

            expected_cod_cmac = _expected_cod_cmac(
                otp_state, _tp_mode_name_for_state(otp_state))
            actual_cod_cmac = otp_state.cm.cod.cod_cmac.to_bytes()
            if actual_cod_cmac != expected_cod_cmac:
                errors.append(
                    f"cm.cod.cod_cmac: expected {expected_cod_cmac.hex()}, "
                    f"got {actual_cod_cmac.hex()}"
                )

    if source_lcs == LCS.LCM_LCS_SE:
        if not _has_high_entropy(otp_state.header.lcm_hardware_area.kp_dm.to_bytes()):
            errors.append(
                "header.lcm_hardware_area.kp_dm: expected high-entropy device-specific data")
        if not _has_high_entropy(otp_state.header.lcm_hardware_area.kce_dm.to_bytes()):
            errors.append(
                "header.lcm_hardware_area.kce_dm: expected high-entropy device-specific data")
        expected_dm_zero_count = _count_zero_bits(
            _dm_zero_count_data(otp_state))
        if otp_state.dm.zero_count.get_value() != expected_dm_zero_count:
            errors.append(
                f"dm.zero_count: expected 0x{expected_dm_zero_count:08x}, "
                f"got 0x{otp_state.dm.zero_count.get_value():08x}"
            )

    return errors


def _validate_decrypted_secret_keys_against_reference(
    otp_state: OTP_config,
    reference_state: OTP_config,
    source_lcs: LCS,
    validation_lcs: LCS,
) -> list[str]:
    errors = []

    if validation_lcs == LCS.LCM_LCS_RMA:
        return errors

    if source_lcs in (LCS.LCM_LCS_DM, LCS.LCM_LCS_SE) and hasattr(otp_state.cm, "secret_keys"):
        actual_plaintext = _decrypt_secret_keys(
            otp_state.cm.secret_keys.to_bytes(),
            otp_state.header.lcm_hardware_area.kce_cm.to_bytes(),
            otp_state.header.cm_area_info.offset.get_value(),
            otp_state.cm,
        )
        expected_plaintext = _decrypt_secret_keys(
            reference_state.cm.secret_keys.to_bytes(),
            reference_state.header.lcm_hardware_area.kce_cm.to_bytes(),
            reference_state.header.cm_area_info.offset.get_value(),
            reference_state.cm,
        )
        if actual_plaintext != expected_plaintext:
            errors.append(
                "cm.secret_keys (decrypted): expected "
                f"{expected_plaintext.hex()}, got {actual_plaintext.hex()}"
            )

    if source_lcs == LCS.LCM_LCS_SE and hasattr(otp_state.dm, "secret_keys"):
        actual_plaintext = _decrypt_secret_keys(
            otp_state.dm.secret_keys.to_bytes(),
            otp_state.header.lcm_hardware_area.kce_dm.to_bytes(),
            otp_state.header.dm_area_info.offset.get_value(),
            otp_state.dm,
        )
        expected_plaintext = _decrypt_secret_keys(
            reference_state.dm.secret_keys.to_bytes(),
            reference_state.header.lcm_hardware_area.kce_dm.to_bytes(),
            reference_state.header.dm_area_info.offset.get_value(),
            reference_state.dm,
        )
        if actual_plaintext != expected_plaintext:
            errors.append(
                "dm.secret_keys (decrypted): expected "
                f"{expected_plaintext.hex()}, got {actual_plaintext.hex()}"
            )

    return errors


def _otp_state_validation_errors_against_reference(
    otp_state: OTP_config,
    reference_state: OTP_config,
    source_lcs: LCS,
    validation_lcs: LCS,
    config: object | None = None,
) -> list[str]:
    actual_fields = dict(_iter_otp_fields(otp_state))
    expected_fields = dict(_iter_otp_fields(reference_state))
    ignored_paths = _device_specific_field_paths_for_lcs(
        otp_state, source_lcs, validation_lcs)
    errors = []

    for path, actual_field in actual_fields.items():
        region_name = path.split(".", 1)[0]
        if (
            not _is_region_active(otp_state, region_name)
            and not _is_region_active(reference_state, region_name)
        ):
            continue

        if any(
            path == ignored_path or path.startswith(f"{ignored_path}.")
            for ignored_path in ignored_paths
        ):
            continue

        expected_field = expected_fields.get(path)
        if expected_field is None:
            errors.append(f"{path}: missing from reference state")
            continue

        if _is_nv_counter_field_path(path):
            continue

        if (
            _is_otp_area_authenticated_zero_count_path(path)
            and _otp_area_authentication_enabled(otp_state)
        ):
            actual_zero_count = _unpack_otp_area_zero_count(
                actual_field.get_value())
            expected_zero_count = _unpack_otp_area_zero_count(
                expected_field.get_value())
            if actual_zero_count != expected_zero_count:
                errors.append(
                    f"{path}: expected zero-count 0x{expected_zero_count:08x}, "
                    f"got 0x{actual_zero_count:08x}"
                )
            continue

        if actual_field.to_bytes() != expected_field.to_bytes():
            errors.append(
                f"{path}: expected {_format_field_value(expected_field)}, "
                f"got {_format_field_value(actual_field)}"
            )

    errors.extend(
        _validate_decrypted_secret_keys_against_reference(
            otp_state,
            reference_state,
            source_lcs,
            validation_lcs,
        )
    )
    errors.extend(_validate_device_specific_fields_for_lcs(
        otp_state, source_lcs, validation_lcs, config))
    return errors


def set_tp_mode(otp_state: OTP_config, tp_mode: TP_MODE) -> OTP_config:
    new_state = copy.deepcopy(otp_state)
    new_state.header.lcm_hardware_area.tp_mode_config.set_value(
        TP_MODE_CONFIG_FROM_LCM_SPEC[tp_mode]
    )
    soc_area_info = copy.deepcopy(new_state.header.soc_area_info)
    soc_area_info.offset.set_value(
        int(new_state.RSE_OTP_SIZE) - new_state.soc.get_size())
    soc_area_info.size.set_value(new_state.soc.get_size())
    new_state.header.soc_area_info.set_value_from_bytes(
        soc_area_info.to_bytes())
    _set_zero_count(new_state.header.soc_area_info_zero_count,
                    new_state.header.soc_area_info.to_bytes())

    return new_state


def _update_cm_transition_zero_counts(otp_state: OTP_config):
    _set_zero_count(otp_state.header.cm_area_info_zero_count,
                    otp_state.header.cm_area_info.to_bytes())
    _set_zero_count(otp_state.cm.zero_count, _cm_zero_count_data(otp_state))
    if hasattr(otp_state.cm, "security_characterization"):
        cm_security_characterization_data = _cm_security_characterization_zero_count_data(
            otp_state)
        otp_state.cm.security_characterization.cm_char_zc.set_value(
            _expected_otp_area_zero_count_value(
                otp_state,
                cm_security_characterization_data,
                skip_write_if_empty=True,
            )
        )
    _set_authenticated_zero_count(
        otp_state,
        otp_state.cm.rotpk_areas[0].zero_count,
        otp_state.cm.rotpk_areas[0].to_bytes()[4:],
    )
    _set_zero_count(otp_state.header.bl1_patch_area_info_zero_count,
                    otp_state.header.bl1_patch_area_info.to_bytes())
    _set_zero_count(otp_state.bl1_patch.zero_count,
                    otp_state.bl1_patch.to_bytes()[4:])

    if not hasattr(otp_state.defines, "DM_SETS_DM_AND_DYNAMIC_AREA_SIZE"):
        _set_zero_count(otp_state.header.dm_area_info_zero_count,
                        otp_state.header.dm_area_info.to_bytes())
        _set_zero_count(otp_state.header.dynamic_area_info_zero_count,
                        otp_state.header.dynamic_area_info.to_bytes())

    otp_state.header.lcm_hardware_area.cm_config_1.set_value(
        _pack_zero_bit_counts(
            _hw_key_zero_count(otp_state, "huk"),
            _hw_key_zero_count(otp_state, "guk"),
            _hw_key_zero_count(otp_state, "kp_cm"),
            _hw_key_zero_count(otp_state, "kce_cm"),
        )
    )
    cm_config_2 = otp_state.header.lcm_hardware_area.cm_config_2.get_value()
    cm_config_2 &= 0x00FFFF00
    cm_config_2 |= _count_zero_bits(
        otp_state.header.lcm_hardware_area.rotpk.to_bytes()) & 0xFF
    cm_config_2 |= 0x800
    otp_state.header.lcm_hardware_area.cm_config_2.set_value(cm_config_2)


def _update_dm_transition_zero_counts(otp_state: OTP_config):
    if hasattr(otp_state.defines, "DM_SETS_DM_AND_DYNAMIC_AREA_SIZE"):
        _set_zero_count(otp_state.header.dm_area_info_zero_count,
                        otp_state.header.dm_area_info.to_bytes())
        _set_zero_count(otp_state.header.dynamic_area_info_zero_count,
                        otp_state.header.dynamic_area_info.to_bytes())

    _set_zero_count(otp_state.dm.zero_count, _dm_zero_count_data(otp_state))
    _set_authenticated_zero_count(
        otp_state,
        otp_state.dm.rotpk_areas[0].zero_count,
        otp_state.dm.rotpk_areas[0].to_bytes()[4:],
    )
    otp_state.header.lcm_hardware_area.dm_config.set_value(
        _pack_zero_bit_counts(
            _hw_key_zero_count(otp_state, "kp_dm"),
            _hw_key_zero_count(otp_state, "kce_dm"),
        )
    )


def apply_provisioning_message(
    otp_state: OTP_config,
    provisioning_message: ProvisioningMessage,
    config: object | None = None,
) -> OTP_config:
    new_state = copy.deepcopy(otp_state)
    non_secret_values = provisioning_message.non_secret_values
    secret_values = provisioning_message.secret_values

    if provisioning_message.kind == "cm":
        new_state.header.lcm_hardware_area.huk.set_value_from_bytes(
            secrets.token_bytes(32))
        new_state.header.lcm_hardware_area.kp_cm.set_value_from_bytes(
            secrets.token_bytes(32))
        new_state.header.lcm_hardware_area.kce_cm.set_value_from_bytes(
            secrets.token_bytes(32))
        _populate_soc_id_area(new_state)

        new_state.header.lcm_hardware_area.guk.set_value_from_bytes(
            secret_values.guk.to_bytes())
        new_state.header.dma_ics.set_value_from_bytes(
            non_secret_values.otp_dma_ics.to_bytes())
        new_state.header.cm_area_info.set_value_from_bytes(
            non_secret_values.cm_area_info.to_bytes())

        bl1_patch_area_info = copy.deepcopy(
            non_secret_values.bl1_patch_area_info)
        if bl1_patch_area_info.size.get_value() == 0:
            bl1_patch_area_info.offset.set_value(
                new_state.header.get_size() + new_state.cm.get_size())
            bl1_patch_area_info.size.set_value(new_state.bl1_patch.get_size())
        new_state.header.bl1_patch_area_info.set_value_from_bytes(
            bl1_patch_area_info.to_bytes())

        new_state.header.soc_area_info.offset.set_value(
            int(new_state.RSE_OTP_SIZE) - new_state.soc.get_size())
        new_state.header.soc_area_info.size.set_value(new_state.soc.get_size())

        if hasattr(non_secret_values, "dm_area_info"):
            new_state.header.dm_area_info.set_value_from_bytes(
                non_secret_values.dm_area_info.to_bytes())
        if hasattr(non_secret_values, "dynamic_area_info"):
            new_state.header.dynamic_area_info.set_value_from_bytes(
                non_secret_values.dynamic_area_info.to_bytes())

        new_state.bl1_patch.set_value_from_bytes(
            non_secret_values.bl1_patch.to_bytes())
        new_state.cm.set_value_from_bytes(non_secret_values.cm.to_bytes())
        if hasattr(secret_values, "secret_keys"):
            encrypted_secret_keys = _encrypt_secret_keys(
                secret_values.secret_keys.to_bytes(),
                new_state.header.lcm_hardware_area.kce_cm.to_bytes(),
                new_state.header.cm_area_info.offset.get_value(),
                new_state.cm,
            )
            new_state.cm.secret_keys.set_value_from_bytes(
                encrypted_secret_keys)
        _populate_cm_cod(new_state, config)
        _update_cm_transition_zero_counts(new_state)
        return new_state

    if provisioning_message.kind == "dm":
        new_state.header.lcm_hardware_area.kp_dm.set_value_from_bytes(
            secrets.token_bytes(32))
        new_state.header.lcm_hardware_area.kce_dm.set_value_from_bytes(
            secrets.token_bytes(32))

        if hasattr(non_secret_values, "dm_area_info"):
            new_state.header.dm_area_info.set_value_from_bytes(
                non_secret_values.dm_area_info.to_bytes())
        if hasattr(non_secret_values, "dynamic_area_info"):
            new_state.header.dynamic_area_info.set_value_from_bytes(
                non_secret_values.dynamic_area_info.to_bytes())

        new_state.dm.set_value_from_bytes(non_secret_values.dm.to_bytes())
        if hasattr(secret_values, "secret_keys"):
            encrypted_secret_keys = _encrypt_secret_keys(
                secret_values.secret_keys.to_bytes(),
                new_state.header.lcm_hardware_area.kce_dm.to_bytes(),
                new_state.header.dm_area_info.offset.get_value(),
                new_state.dm,
            )
            new_state.dm.secret_keys.set_value_from_bytes(
                encrypted_secret_keys)
        _update_dm_transition_zero_counts(new_state)
        return new_state

    raise ValueError(f"Unsupported provisioning message kind: {
                     provisioning_message.kind}")


def generate_rma_state(otp_state: OTP_config) -> OTP_config:
    new_state = copy.deepcopy(otp_state)
    for field in (
        new_state.header.lcm_hardware_area.guk,
        new_state.header.lcm_hardware_area.huk,
        new_state.header.lcm_hardware_area.kp_cm,
        new_state.header.lcm_hardware_area.kce_cm,
        new_state.header.lcm_hardware_area.kp_dm,
        new_state.header.lcm_hardware_area.kce_dm,
    ):
        field.set_value_from_bytes(_all_ones_bytes(len(field.to_bytes())))
    new_state.header.lcm_hardware_area.cm_rma_flag.set_value(
        RMA_FLAG_SET_VALUE)
    new_state.header.lcm_hardware_area.dm_rma_flag.set_value(
        RMA_FLAG_SET_VALUE)
    return new_state


def get_otp_state_validation_errors(
    otp_state: OTP_config,
    lcs: LCS,
    tp_mode: TP_MODE,
    config: object | None = None,
) -> list[str]:
    candidate_states = _source_reference_states_for_validation(lcs, tp_mode)
    if not candidate_states:
        raise RuntimeError(
            "Reference start states have not been built for OTP validation")

    best_errors = None
    for source_lcs, reference_state in candidate_states:
        errors = _otp_state_validation_errors_against_reference(
            otp_state,
            reference_state,
            source_lcs,
            lcs,
            config,
        )
        if not errors:
            return []
        if best_errors is None or len(errors) < len(best_errors):
            best_errors = errors

    return best_errors or []


def describe_otp_state_validation_errors(
    otp_state: OTP_config,
    lcs: LCS,
    tp_mode: TP_MODE,
    config: object | None = None,
) -> str:
    errors = get_otp_state_validation_errors(otp_state, lcs, tp_mode, config)
    if not errors:
        return ""
    return "\n" + "\n".join(errors)


def is_otp_valid_for_state(
    otp_state: OTP_config,
    lcs: LCS,
    tp_mode: TP_MODE,
    config: object | None = None,
) -> bool:
    return not get_otp_state_validation_errors(otp_state, lcs, tp_mode, config)


script_description = """
"""


def main():
    import argparse

    parser = argparse.ArgumentParser(allow_abbrev=False,
                                     formatter_class=argparse.ArgumentDefaultsHelpFormatter,
                                     description=script_description)
    parser.add_argument("--log_level", help="log level", required=False,
                        default="ERROR", choices=logging._levelToName.values())

    args = parser.parse_args()
    logging.getLogger("TF-M").setLevel(args.log_level)
    logger.addHandler(logging.StreamHandler())


if __name__ == "__main__":
    exit(main())
