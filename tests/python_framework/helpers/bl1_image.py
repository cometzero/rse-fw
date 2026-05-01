#!/usr/bin/python3

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

from __future__ import annotations

import copy
import hashlib
import os

from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESCCM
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
    return define_name in defines or _find_define(defines, define_name) is not None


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
                nested_offset, nested_size = _field_offset_and_size_in_struct(field, field_name)
                return offset + nested_offset, nested_size
            except KeyError:
                pass

        offset += field.get_size()

    raise KeyError(f"Field {field_name} was not found in {getattr(struct_obj, 'name', type(struct_obj).__name__)}")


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
    if _has_define(args.compile_defines, "TFM_BL1_MAIN_IMAGE_BINDING"):
        binding_tag_offset, binding_tag_size = _field_offset_and_size_in_struct(image_struct, "binding_tag")

    signature_offset = _field_offset_and_size_in_struct(image_struct, "sigs")[0]
    protected_values_offset, protected_values_size = _field_offset_and_size_in_struct(image_struct, "protected_values")

    binding_encryption_enabled = _has_define(args.compile_defines, "TFM_BL1_MAIN_IMAGE_ENCRYPTION")
    ctr_iv_relative_offset = None
    if binding_encryption_enabled:
        ctr_iv_offset, _ = _field_offset_and_size_in_struct(image_struct, "ctr_iv")
        ctr_iv_relative_offset = ctr_iv_offset - protected_values_offset

    return Bl1ImageLayout(
        image_struct=image_struct,
        header_struct=copy.deepcopy(image_struct.header),
        signature_struct=signature_struct,
        signature_offset=signature_offset,
        signer_count=_get_define_int(args.compile_defines, "TFM_BL1_MAIN_SIGNER_AMOUNT", 1),
        binding_tag_offset=binding_tag_offset,
        binding_tag_size=binding_tag_size,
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


def extract_bl1_image(flash_state: bytes, flash_offset: int, image_size: int, layout: Bl1ImageLayout):
    flash_end = flash_offset + image_size
    if flash_end > len(flash_state):
        raise ValueError("BL1 image extended beyond the end of the flash image")

    image_bytes = bytearray(flash_state[flash_offset:flash_end])
    header_size = layout.header_struct.get_size()
    if len(image_bytes) < header_size:
        raise ValueError("BL1 image was smaller than the parsed image layout")

    return Bl1Image(
        header=_clone_struct_from_bytes(layout.header_struct, image_bytes[:header_size]),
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


def get_protected_values(image) -> bytes:
    return bytes(image.payload)


def set_protected_values(image, protected_values: bytes):
    layout = image._tfm_bl1_layout
    if len(protected_values) != layout.protected_values_size:
        raise ValueError("Protected-values size did not match the image layout")

    image.payload[:] = protected_values


def compute_binding_tag(image, binding_key: bytes) -> bytes:
    protected_values = get_protected_values(image)
    layout = image._tfm_bl1_layout

    if layout.binding_encryption_enabled:
        if layout.ctr_iv_relative_offset is None:
            raise ValueError("BL1 image encryption is enabled but ctr_iv was not found")

        ctr_iv = protected_values[layout.ctr_iv_relative_offset:layout.ctr_iv_relative_offset + 16]
        nonce = ctr_iv[:12]
        ciphertext_and_tag = AESCCM(binding_key, tag_length=16).encrypt(nonce, protected_values, None)
        return ciphertext_and_tag[-16:]

    return key_helpers.aes_cmac(binding_key, hashlib.sha256(protected_values).digest())


def apply_binding(image, binding_key: bytes):
    protected_values = get_protected_values(image)
    layout = image._tfm_bl1_layout

    if layout.binding_encryption_enabled:
        if layout.ctr_iv_relative_offset is None:
            raise ValueError("BL1 image encryption is enabled but ctr_iv was not found")

        ctr_iv = protected_values[layout.ctr_iv_relative_offset:layout.ctr_iv_relative_offset + 16]
        nonce = ctr_iv[:12]
        ciphertext_and_tag = AESCCM(binding_key, tag_length=16).encrypt(nonce, protected_values, None)
        set_protected_values(image, ciphertext_and_tag[:-16])
        set_binding_tag(image, ciphertext_and_tag[-16:])
        return

    set_binding_tag(image, compute_binding_tag(image, binding_key))
