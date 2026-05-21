#!/usr/bin/python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

from __future__ import annotations

import copy
import os

from dataclasses import dataclass

from tfm_tools import c_struct


_MCUBOOT_SIGNATURE_TLV_TYPES = {
    0x20,  # IMAGE_TLV_RSA2048_PSS
    0x21,  # IMAGE_TLV_ECDSA224
    0x22,  # IMAGE_TLV_ECDSA_SIG
    0x23,  # IMAGE_TLV_RSA3072_PSS
    0x24,  # IMAGE_TLV_ED25519
    0x72,  # IMAGE_TLV_DECOMP_SIGNATURE
}

_MCUBOOT_PROTECTED_TLV_INFO_MAGIC = 0x6908
_MCUBOOT_TLV_INFO_MAGIC = 0x6907


def _first_existing_path(*candidates: str) -> str:
    for candidate in candidates:
        if os.path.exists(candidate):
            return candidate

    return candidates[0]


def _default_mcuboot_config_include() -> str:
    source_dir = os.path.realpath(os.environ.get("SOURCE_DIR", "/workspace"))
    build_dir = os.path.realpath(os.environ.get(
        "BUILD_DIR", os.path.join(source_dir, "build")))
    return _first_existing_path(
        os.path.join(build_dir, "build-spe", "bl2", "ext", "mcuboot"),
        os.path.join(build_dir, "bl2", "ext", "mcuboot"),
    )


def _with_extra_includes(args, *extra_includes: str) -> list[str]:
    includes = list(args.compile_includes)
    for include in extra_includes:
        if include not in includes:
            includes.append(include)

    return includes


@dataclass(frozen=True)
class MCUBootImageLayout:
    image_header: object
    image_tlv_info: object
    image_tlv: object


def create_layout(args) -> MCUBootImageLayout:
    mcuboot_include_dir = os.path.join(
        os.environ.get("SOURCE_DIR", "/workspace"),
        "lib",
        "ext",
        "mcuboot",
        "repo",
        "boot",
        "bootutil",
        "include",
    )
    image_h = os.path.join(mcuboot_include_dir, "bootutil", "image.h")
    includes = _with_extra_includes(
        args, mcuboot_include_dir, _default_mcuboot_config_include())

    return MCUBootImageLayout(
        image_header=c_struct.C_struct.from_h_file(
            image_h,
            "image_header",
            args.compile_compiler,
            includes,
            args.compile_defines,
        ),
        image_tlv_info=c_struct.C_struct.from_h_file(
            image_h,
            "image_tlv_info",
            args.compile_compiler,
            includes,
            args.compile_defines,
        ),
        image_tlv=c_struct.C_struct.from_h_file(
            image_h,
            "image_tlv",
            args.compile_compiler,
            includes,
            args.compile_defines,
        ),
    )


def _clone_struct_from_bytes(template, value: bytes):
    struct_obj = copy.deepcopy(template)
    struct_obj.set_value_from_bytes(value)
    return struct_obj


@dataclass
class MCUBootImage:
    header: object
    payload: bytearray
    _tfm_flash_offset: int
    _tfm_flash_size: int
    _tfm_mcuboot_layout: MCUBootImageLayout
    _tfm_protected_tlv_info: object | None
    _tfm_tlv_info: object
    _tfm_tlv_struct: object
    _tfm_signature_ranges: tuple[tuple[int, int], ...]

    def __getattr__(self, name):
        return getattr(self.header, name)

    def __deepcopy__(self, memo):
        copied = MCUBootImage(
            header=_clone_struct_from_bytes(
                self._tfm_mcuboot_layout.image_header,
                self.header.to_bytes(),
            ),
            payload=bytearray(self.payload),
            _tfm_flash_offset=self._tfm_flash_offset,
            _tfm_flash_size=self._tfm_flash_size,
            _tfm_mcuboot_layout=self._tfm_mcuboot_layout,
            _tfm_protected_tlv_info=(
                None if self._tfm_protected_tlv_info is None
                else _clone_struct_from_bytes(
                    self._tfm_mcuboot_layout.image_tlv_info,
                    self._tfm_protected_tlv_info.to_bytes(),
                )
            ),
            _tfm_tlv_info=_clone_struct_from_bytes(
                self._tfm_mcuboot_layout.image_tlv_info,
                self._tfm_tlv_info.to_bytes(),
            ),
            _tfm_tlv_struct=self._tfm_mcuboot_layout.image_tlv,
            _tfm_signature_ranges=tuple(self._tfm_signature_ranges),
        )
        memo[id(self)] = copied
        return copied


def extract_mcuboot_image(
    flash_state: bytes,
    flash_offset: int,
    image_size: int,
    layout: MCUBootImageLayout,
):
    flash_end = flash_offset + image_size
    if flash_end > len(flash_state):
        raise ValueError(
            "MCUboot image extended beyond the end of the flash image")

    image_bytes = bytearray(flash_state[flash_offset:flash_end])
    header_size = layout.image_header.get_size()
    if len(image_bytes) < header_size:
        raise ValueError("MCUboot image was smaller than the image header")

    header = _clone_struct_from_bytes(
        layout.image_header, image_bytes[:header_size])
    payload = image_bytes[header_size:]

    image_tlv_info = layout.image_tlv_info
    image_tlv = layout.image_tlv

    runtime_tlv_info_offset = header.ih_hdr_size.get_value(
    ) + header.ih_img_size.get_value() - header_size
    protected_tlv_info = None
    current_offset = runtime_tlv_info_offset

    if header.ih_protect_tlv_size.get_value() != 0:
        protected_tlv_info = copy.deepcopy(image_tlv_info)
        protected_tlv_info.set_value_from_bytes(
            payload[current_offset:current_offset +
                    protected_tlv_info.get_size()]
        )
        if protected_tlv_info.it_magic.get_value() != _MCUBOOT_PROTECTED_TLV_INFO_MAGIC:
            raise ValueError(
                "Protected TLV info magic was invalid in runtime image")
        current_offset += protected_tlv_info.it_tlv_tot.get_value()

    runtime_tlv_info = copy.deepcopy(image_tlv_info)
    runtime_tlv_info.set_value_from_bytes(
        payload[current_offset:current_offset + runtime_tlv_info.get_size()]
    )
    if runtime_tlv_info.it_magic.get_value() != _MCUBOOT_TLV_INFO_MAGIC:
        raise ValueError("Runtime TLV info magic was invalid in runtime image")

    signature_ranges = []
    tlv_offset = current_offset + runtime_tlv_info.get_size()
    tlv_end = current_offset + runtime_tlv_info.it_tlv_tot.get_value()
    tlv_header_size = image_tlv.get_size()

    while tlv_offset < tlv_end:
        tlv = copy.deepcopy(image_tlv)
        tlv.set_value_from_bytes(
            payload[tlv_offset:tlv_offset + tlv_header_size])
        tlv_value_offset = tlv_offset + tlv_header_size
        tlv_value_end = tlv_value_offset + tlv.it_len.get_value()
        if tlv_value_end > len(payload):
            raise ValueError(
                "Runtime TLV extended beyond the end of the runtime image")

        if tlv.it_type.get_value() in _MCUBOOT_SIGNATURE_TLV_TYPES:
            signature_ranges.append((tlv_value_offset, tlv.it_len.get_value()))

        tlv_offset = tlv_value_end

    if not signature_ranges:
        raise ValueError("Runtime image did not contain a signature TLV")

    return MCUBootImage(
        header=header,
        payload=payload,
        _tfm_flash_offset=flash_offset,
        _tfm_flash_size=image_size,
        _tfm_mcuboot_layout=layout,
        _tfm_protected_tlv_info=protected_tlv_info,
        _tfm_tlv_info=runtime_tlv_info,
        _tfm_tlv_struct=image_tlv,
        _tfm_signature_ranges=tuple(signature_ranges),
    )


def to_bytes(image) -> bytes:
    return image.header.to_bytes() + bytes(image.payload)


def zero_signature(image):
    for signature_offset, signature_size in image._tfm_signature_ranges:
        signature_end = signature_offset + signature_size
        image.payload[signature_offset:signature_end] = bytes(signature_size)
