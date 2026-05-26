#!/usr/bin/python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

from __future__ import annotations

import copy
import hashlib
import os

from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from tfm_tools import c_struct

from . import keys as key_helpers


def _find_define(defines: list[str], define_name: str) -> str | None:
    prefix = f"{define_name}="
    for define in defines:
        if define == define_name:
            return None

        if define.startswith(prefix):
            return define[len(prefix):]

    return None


def _get_define_int(defines: list[str], define_name: str, default: int) -> int:
    value = _find_define(defines, define_name)
    if value is None:
        return default

    return int(value, 0)


def _has_define(defines: list[str], define_name: str) -> bool:
    return (
        define_name in defines
        or _find_define(defines, define_name) is not None
    )


def _with_extra_includes(args, *extra_includes: str) -> list[str]:
    includes = list(args.compile_includes)
    for include in extra_includes:
        if include not in includes:
            includes.append(include)

    return includes


def _field_offset_and_size_in_struct(struct_obj, field_name: str) -> tuple[int, int]:
    offset = 0

    for field in struct_obj._fields:
        if field.name == field_name:
            return offset, field.get_size()

        if hasattr(field, "_fields"):
            try:
                nested_offset, nested_size = _field_offset_and_size_in_struct(
                    field, field_name)
                return offset + nested_offset, nested_size
            except KeyError:
                pass

        offset += field.get_size()

    raise KeyError(f"Field {field_name} was not found in {
                   getattr(struct_obj, 'name', type(struct_obj).__name__)}")


def _select_structured_image_view(struct_obj):
    if len(getattr(struct_obj, "_fields", [])) != 1:
        return struct_obj

    outer_field = struct_obj._fields[0]
    if outer_field.name or not hasattr(outer_field, "_fields"):
        return struct_obj

    for candidate in outer_field._fields:
        if hasattr(candidate, "_fields"):
            return candidate

    return struct_obj


@dataclass(frozen=True)
class Bl1ImageLayout:
    image_struct: object
    header_struct: object
    signature_struct: object
    signature_offset: int
    signer_count: int
    binding_tag_offset: int | None
    binding_tag_size: int
    verified_signer_bitmap_offset: int | None
    verified_signer_bitmap_size: int
    protected_values_offset: int
    protected_values_size: int
    binding_encryption_enabled: bool
    ctr_iv_relative_offset: int | None


def create_layout(args) -> Bl1ImageLayout:
    interface_dir = os.path.join(
        os.environ.get("SOURCE_DIR", "/workspace"),
        "bl1",
        "bl1_main",
        "lib",
        "interface",
    )
    image_struct = c_struct.C_struct.from_h_file(
        os.path.join(interface_dir, "image_layout_bl1_main.h"),
        "bl1_main_image_t",
        args.compile_compiler,
        _with_extra_includes(args, interface_dir),
        args.compile_defines,
    )
    image_struct = _select_structured_image_view(image_struct)
    signature_struct = c_struct.C_struct.from_h_file(
        os.path.join(interface_dir, "image_layout_bl1_main.h"),
        "tfm_bl1_image_signature_t",
        args.compile_compiler,
        _with_extra_includes(args, interface_dir),
        args.compile_defines,
    )

    binding_tag_offset = None
    binding_tag_size = 0
    verified_signer_bitmap_offset = None
    verified_signer_bitmap_size = 0
    if _has_define(args.compile_defines, "TFM_BL1_MAIN_IMAGE_BINDING"):
        binding_tag_offset, binding_tag_size = _field_offset_and_size_in_struct(
            image_struct, "binding_tag")
        (
            verified_signer_bitmap_offset,
            verified_signer_bitmap_size,
        ) = _field_offset_and_size_in_struct(
            image_struct,
            "verified_signer_bitmap",
        )

    signature_offset = _field_offset_and_size_in_struct(image_struct, "sigs")[
        0]
    protected_values_offset, protected_values_size = _field_offset_and_size_in_struct(
        image_struct, "protected_values")

    binding_encryption_enabled = _has_define(
        args.compile_defines, "TFM_BL1_MAIN_IMAGE_ENCRYPTION")
    ctr_iv_relative_offset = None
    if binding_encryption_enabled:
        ctr_iv_offset, _ = _field_offset_and_size_in_struct(
            image_struct, "ctr_iv")
        ctr_iv_relative_offset = ctr_iv_offset - protected_values_offset

    return Bl1ImageLayout(
        image_struct=image_struct,
        header_struct=copy.deepcopy(image_struct.header),
        signature_struct=signature_struct,
        signature_offset=signature_offset,
        signer_count=_get_define_int(
            args.compile_defines, "TFM_BL1_MAIN_SIGNER_AMOUNT", 1),
        binding_tag_offset=binding_tag_offset,
        binding_tag_size=binding_tag_size,
        verified_signer_bitmap_offset=verified_signer_bitmap_offset,
        verified_signer_bitmap_size=verified_signer_bitmap_size,
        protected_values_offset=protected_values_offset,
        protected_values_size=protected_values_size,
        binding_encryption_enabled=binding_encryption_enabled,
        ctr_iv_relative_offset=ctr_iv_relative_offset,
    )


def _clone_struct_from_bytes(template, value: bytes):
    struct_obj = copy.deepcopy(template)
    struct_obj.set_value_from_bytes(value)
    return struct_obj


@dataclass
class Bl1Image:
    header: object
    payload: bytearray
    _tfm_flash_offset: int
    _tfm_flash_size: int
    _tfm_bl1_layout: Bl1ImageLayout

    def __deepcopy__(self, memo):
        copied = Bl1Image(
            header=_clone_struct_from_bytes(
                self._tfm_bl1_layout.header_struct,
                self.header.to_bytes(),
            ),
            payload=bytearray(self.payload),
            _tfm_flash_offset=self._tfm_flash_offset,
            _tfm_flash_size=self._tfm_flash_size,
            _tfm_bl1_layout=self._tfm_bl1_layout,
        )
        memo[id(self)] = copied
        return copied


def _set_header_bytes(image: Bl1Image, header_bytes: bytes):
    image.header.set_value_from_bytes(header_bytes)


def _import_sign_data_module():
    from tfm_tools import sign_data as sign_data_module

    return sign_data_module


def _default_signer_settings(
    image,
) -> tuple[list[str], list[str], type[hashes.HashAlgorithm] | None]:
    from .. import framework

    args = framework.get_args()
    if args is None:
        raise RuntimeError("Framework arguments were not configured")

    cmake_cache = getattr(args, "provisioning_cmake_cache", None)
    if cmake_cache is None:
        raise RuntimeError("CMake cache was not configured for the test")

    build_keys = key_helpers.get_build_keys(cmake_cache)
    signer_paths = [build_keys.bl1_main_cm_signing_key_path]
    signer_algs = [cmake_cache["TFM_BL1_MAIN_CM_SIGNING_ALG"]]

    if image._tfm_bl1_layout.signer_count > 1:
        signer_paths.append(build_keys.bl1_main_dm_signing_key_path)
        signer_algs.append(cmake_cache["TFM_BL1_MAIN_DM_SIGNING_ALG"])

    measurement_hash_alg_name = cmake_cache.get(
        "TFM_BL1_MAIN_MEASUREMENT_HASH_ALG")
    measurement_hash_alg = (
        None if measurement_hash_alg_name is None
        else getattr(hashes, measurement_hash_alg_name)
    )

    return signer_paths, signer_algs, measurement_hash_alg


def extract_bl1_image(
    flash_state: bytes,
    flash_offset: int,
    image_size: int,
    layout: Bl1ImageLayout,
):
    flash_end = flash_offset + image_size
    if flash_end > len(flash_state):
        raise ValueError(
            "BL1 image extended beyond the end of the flash image")

    image_bytes = bytearray(flash_state[flash_offset:flash_end])
    header_size = layout.header_struct.get_size()
    if len(image_bytes) < header_size:
        raise ValueError("BL1 image was smaller than the parsed image layout")

    return Bl1Image(
        header=_clone_struct_from_bytes(
            layout.header_struct, image_bytes[:header_size]),
        payload=image_bytes[header_size:],
        _tfm_flash_offset=flash_offset,
        _tfm_flash_size=image_size,
        _tfm_bl1_layout=layout,
    )


def to_bytes(image) -> bytes:
    return image.header.to_bytes() + bytes(image.payload)


def zero_signature(image):
    layout = image._tfm_bl1_layout
    signature_size = layout.signature_struct.get_size()
    header_bytes = bytearray(image.header.to_bytes())
    for signer_index in range(layout.signer_count):
        signer_offset = layout.signature_offset + signer_index * signature_size
        signer_end = signer_offset + signature_size
        signer = copy.deepcopy(layout.signature_struct)
        signer.set_value_from_bytes(header_bytes[signer_offset:signer_end])
        signer.sig.set_value_from_bytes(bytes(signer.sig.get_size()))
        header_bytes[signer_offset:signer_end] = signer.to_bytes()

    _set_header_bytes(image, bytes(header_bytes))


def all_signatures_zero(image) -> bool:
    layout = image._tfm_bl1_layout
    signature_size = layout.signature_struct.get_size()
    header_bytes = image.header.to_bytes()
    for signer_index in range(layout.signer_count):
        signer_offset = layout.signature_offset + signer_index * signature_size
        signer_end = signer_offset + signature_size
        signer = copy.deepcopy(layout.signature_struct)
        signer.set_value_from_bytes(header_bytes[signer_offset:signer_end])
        if any(signer.sig.to_bytes()):
            return False

    return True


def get_binding_tag(image) -> bytes:
    layout = image._tfm_bl1_layout
    if layout.binding_tag_offset is None:
        raise ValueError("BL1 image binding was not enabled for this build")

    binding_tag_end = layout.binding_tag_offset + layout.binding_tag_size
    header_bytes = image.header.to_bytes()
    return header_bytes[layout.binding_tag_offset:binding_tag_end]


def set_binding_tag(image, tag: bytes):
    layout = image._tfm_bl1_layout
    if layout.binding_tag_offset is None:
        raise ValueError("BL1 image binding was not enabled for this build")
    if len(tag) != layout.binding_tag_size:
        raise ValueError("Binding tag size did not match the image layout")

    binding_tag_end = layout.binding_tag_offset + layout.binding_tag_size
    header_bytes = bytearray(image.header.to_bytes())
    header_bytes[layout.binding_tag_offset:binding_tag_end] = tag
    _set_header_bytes(image, bytes(header_bytes))


def set_verified_signer_bitmap(image, bitmap: int):
    layout = image._tfm_bl1_layout
    if layout.verified_signer_bitmap_offset is None:
        raise ValueError("BL1 image binding was not enabled for this build")

    bitmap_end = (
        layout.verified_signer_bitmap_offset
        + layout.verified_signer_bitmap_size
    )
    header_bytes = bytearray(image.header.to_bytes())
    header_bytes[layout.verified_signer_bitmap_offset:bitmap_end] = bitmap.to_bytes(
        layout.verified_signer_bitmap_size,
        "little",
    )
    _set_header_bytes(image, bytes(header_bytes))


def get_protected_values(image) -> bytes:
    protected_values_size = image._tfm_bl1_layout.protected_values_size
    return bytes(image.payload[:protected_values_size])


def set_protected_values(image, protected_values: bytes):
    layout = image._tfm_bl1_layout
    if len(protected_values) != layout.protected_values_size:
        raise ValueError(
            "Protected-values size did not match the image layout")

    image.payload[:layout.protected_values_size] = protected_values


def _default_ecdsa_hash_alg(curve: ec.EllipticCurve) -> type[hashes.HashAlgorithm]:
    hash_alg_defaults = {
        ec.SECP256R1: hashes.SHA256,
        ec.SECP384R1: hashes.SHA384,
    }
    return hash_alg_defaults[type(curve)]


def _ecdsa_raw_sig_to_asn1(signature: bytes, curve: ec.EllipticCurve) -> bytes:
    point_size = curve.key_size // 8
    if len(signature) != point_size * 2:
        raise ValueError("ECDSA signature size did not match the curve")

    r = int.from_bytes(signature[:point_size], "big")
    s = int.from_bytes(signature[point_size:], "big")
    return utils.encode_dss_signature(r, s)


def _signature_verifies(
    protected_values: bytes,
    signature: bytes,
    signing_key_path: str,
    signing_alg: str,
    measurement_hash_alg: type[hashes.HashAlgorithm] | None,
) -> bool:
    if not signature:
        return False

    if signing_alg == "LMS":
        import pyhsslms

        public_key = pyhsslms.HssLmsPublicKey(signing_key_path[:-4])
        return bool(public_key.verify(protected_values, b"\x00\x00\x00\x00" + signature))

    if signing_alg == "ECDSA":
        with open(signing_key_path, "rb") as signing_key_file:
            private_key = load_pem_private_key(
                signing_key_file.read(), password=None)

        public_key = private_key.public_key()
        hash_alg = _default_ecdsa_hash_alg(
            public_key.curve) if measurement_hash_alg is None else measurement_hash_alg
        digest = hashes.Hash(hash_alg())
        digest.update(protected_values)
        protected_values_hash = digest.finalize()
        try:
            public_key.verify(
                _ecdsa_raw_sig_to_asn1(signature, public_key.curve),
                protected_values_hash,
                ec.ECDSA(utils.Prehashed(hash_alg())),
            )
            return True
        except Exception:
            return False

    if signing_alg == "MLDSA":
        from dilithium_py.ml_dsa import ML_DSA_87

        with open(signing_key_path, "rb") as signing_key_file:
            public_key = signing_key_file.read()

        return bool(ML_DSA_87.verify(public_key, protected_values, signature, b""))

    raise ValueError(f"Unsupported BL1 signing algorithm '{signing_alg}'")


def resign(
    image,
    *,
    signing_key_paths: list[str] | None = None,
    signing_algs: list[str] | None = None,
    measurement_hash_alg: type[hashes.HashAlgorithm] | None = None,
):
    layout = image._tfm_bl1_layout
    if signing_key_paths is None or signing_algs is None or measurement_hash_alg is None:
        (
            default_signing_key_paths,
            default_signing_algs,
            default_measurement_hash_alg,
        ) = _default_signer_settings(image)
        if signing_key_paths is None:
            signing_key_paths = default_signing_key_paths
        if signing_algs is None:
            signing_algs = default_signing_algs
        if measurement_hash_alg is None:
            measurement_hash_alg = default_measurement_hash_alg

    if (
        len(signing_key_paths) != layout.signer_count
        or len(signing_algs) != layout.signer_count
    ):
        raise ValueError(
            "Signing inputs did not match the BL1 image signer count")

    sign_data_module = _import_sign_data_module()
    signature_size = layout.signature_struct.get_size()
    header_bytes = bytearray(image.header.to_bytes())
    protected_values = get_protected_values(image)

    all_signatures_valid = True
    for signer_index, (signing_key_path, signing_alg) in enumerate(
        zip(signing_key_paths, signing_algs)
    ):
        signer_offset = layout.signature_offset + signer_index * signature_size
        signer_end = signer_offset + signature_size
        signer = copy.deepcopy(layout.signature_struct)
        signer.set_value_from_bytes(header_bytes[signer_offset:signer_end])
        signature = signer.sig.to_bytes()[:signer.sig_len.get_value()]
        if not _signature_verifies(
            protected_values,
            signature,
            signing_key_path,
            signing_alg,
            measurement_hash_alg,
        ):
            all_signatures_valid = False
            break

    if all_signatures_valid:
        return

    for signer_index, (signing_key_path, signing_alg) in enumerate(
        zip(signing_key_paths, signing_algs)
    ):
        signer_offset = layout.signature_offset + signer_index * signature_size
        signer_end = signer_offset + signature_size
        signer = copy.deepcopy(layout.signature_struct)
        signer.set_value_from_bytes(header_bytes[signer_offset:signer_end])

        sign_kwargs = {
            "sign_key": signing_key_path,
            "sign_alg": signing_alg,
        }
        if measurement_hash_alg is not None:
            sign_kwargs["sign_hash_alg"] = measurement_hash_alg

        signature = sign_data_module.sign_data(protected_values, **sign_kwargs)
        signer.sig.set_value_from_bytes(signature)
        signer.sig_len.set_value(len(signature))

        pub_key = sign_data_module.get_pubkey(
            sign_key=signing_key_path, sign_alg=signing_alg)
        signer.rotpk.set_value_from_bytes(pub_key)
        signer.rotpk_len.set_value(len(pub_key))
        header_bytes[signer_offset:signer_end] = signer.to_bytes()

    _set_header_bytes(image, bytes(header_bytes))


def compute_binding_tag(image, binding_key: bytes) -> bytes:
    protected_values = get_protected_values(image)
    layout = image._tfm_bl1_layout

    if layout.binding_encryption_enabled:
        if layout.ctr_iv_relative_offset is None:
            raise ValueError(
                "BL1 image encryption is enabled but ctr_iv was not found")

        ctr_iv = protected_values[layout.ctr_iv_relative_offset:
                                  layout.ctr_iv_relative_offset + 16]
        nonce = ctr_iv[:12]
        ciphertext_and_tag = AESCCM(binding_key, tag_length=16).encrypt(
            nonce, protected_values, None)
        return ciphertext_and_tag[-16:]

    return key_helpers.aes_cmac(binding_key, hashlib.sha256(protected_values).digest())


def apply_binding(image, binding_key: bytes, verified_signer_bitmap: int | None = None):
    protected_values = get_protected_values(image)
    layout = image._tfm_bl1_layout

    if verified_signer_bitmap is not None:
        set_verified_signer_bitmap(image, verified_signer_bitmap)

    if layout.binding_encryption_enabled:
        if layout.ctr_iv_relative_offset is None:
            raise ValueError(
                "BL1 image encryption is enabled but ctr_iv was not found")

        ctr_iv = protected_values[layout.ctr_iv_relative_offset:
                                  layout.ctr_iv_relative_offset + 16]
        nonce = ctr_iv[:12]
        ciphertext_and_tag = AESCCM(binding_key, tag_length=16).encrypt(
            nonce, protected_values, None)
        set_protected_values(image, ciphertext_and_tag[:-16])
        set_binding_tag(image, ciphertext_and_tag[-16:])
        return

    set_binding_tag(image, compute_binding_tag(image, binding_key))
