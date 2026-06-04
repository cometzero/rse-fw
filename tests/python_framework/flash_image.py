#!/usr/bin/python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

from __future__ import annotations

import os
import re
import struct
import subprocess
import tempfile

from dataclasses import dataclass

from tfm_tools.c_macro import C_macro

from test_framework.helpers import bl1_image as bl1_image_helpers
from test_framework.helpers import mcuboot_image as mcuboot_image_helpers


_GPT_HEADER_SIGNATURE = b"EFI PART"
_GPT_LBA_SIZE = 512
_FIP_TOC_HEADER_NAME = 0xAA640001
_FIP_TOC_HEADER_STRUCT = struct.Struct("<IIQ")
_FIP_TOC_ENTRY_STRUCT = struct.Struct("<16sQQQ")
_RAW_FLASH_BL2_OFFSET = 0x0
_RAW_FLASH_RUNTIME_OFFSET = 0x40000


def _first_existing_path(*candidates: str) -> str:
    for candidate in candidates:
        if os.path.exists(candidate):
            return candidate

    return candidates[0]


def _read_file(path: str) -> bytes:
    with open(path, "rb") as input_file:
        return input_file.read()


def _default_package_script_path() -> str:
    source_dir = os.path.realpath(os.environ.get("SOURCE_DIR", "/workspace"))
    return os.path.join(source_dir, "scripts", "package_flash_image.sh")


def _default_flash_image_path() -> str:
    source_dir = os.path.realpath(os.environ.get("SOURCE_DIR", "/workspace"))
    build_dir = os.path.realpath(os.environ.get(
        "BUILD_DIR", os.path.join(source_dir, "build")))
    return _first_existing_path(
        os.path.join(build_dir, "bin", "flash.bin"),
        os.path.join(build_dir, "build-spe", "bin", "flash.bin"),
    )


def _parse_int(value) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def _find_header_in_includes(include_paths: list[str], header_name: str) -> str | None:
    for include_path in include_paths:
        candidate = os.path.join(include_path, header_name)
        if os.path.isfile(candidate):
            return candidate

    return None


def _parse_uuid_macro_bytes(uuid_macro_value: str) -> bytes:
    uuid_byte_values = [int(value, 0) for value in re.findall(
        r"0x[0-9A-Fa-f]+|\b\d+\b", uuid_macro_value)]
    if len(uuid_byte_values) != 16:
        raise ValueError(f"UUID macro did not expand to 16 bytes: {
                         uuid_macro_value}")

    return bytes(uuid_byte_values)


@dataclass(frozen=True)
class ImageLocation:
    offset: int
    size: int


@dataclass(frozen=True)
class FlashImageContext:
    region_defines_config: object
    bl1_image_layout: bl1_image_helpers.Bl1ImageLayout
    mcuboot_image_layout: mcuboot_image_helpers.MCUBootImageLayout
    bl2_uuid: bytes | None
    runtime_uuid: bytes | None
    ns_runtime_uuid: bytes | None


_package_script_path = _default_package_script_path()
_flash_image_context: FlashImageContext | None = None
show_package_output: bool = False


def set_package_script_path(path: str):
    global _package_script_path
    _package_script_path = os.path.realpath(path)


def set_show_package_output(enabled: bool):
    global show_package_output
    show_package_output = enabled


def configure_flash_images(args, region_defines_config):
    global _flash_image_context

    set_package_script_path(args.package_flash_image_script)

    uuid_header_path = _find_header_in_includes(
        args.compile_includes, "plat_def_fip_uuid.h")
    bl2_uuid = None
    runtime_uuid = None
    ns_runtime_uuid = None
    if uuid_header_path is not None:
        uuid_macros = C_macro.from_h_file(
            uuid_header_path, args.compile_includes, args.compile_defines)
        bl2_uuid = _parse_uuid_macro_bytes(uuid_macros.UUID_RSE_FIRMWARE_BL2)
        runtime_uuid = _parse_uuid_macro_bytes(uuid_macros.UUID_RSE_FIRMWARE_S)
        ns_runtime_uuid = _parse_uuid_macro_bytes(
            uuid_macros.UUID_RSE_FIRMWARE_NS)

    _flash_image_context = FlashImageContext(
        region_defines_config=region_defines_config,
        bl1_image_layout=bl1_image_helpers.create_layout(args),
        mcuboot_image_layout=mcuboot_image_helpers.create_layout(args),
        bl2_uuid=bl2_uuid,
        runtime_uuid=runtime_uuid,
        ns_runtime_uuid=ns_runtime_uuid,
    )


def _require_flash_image_context() -> FlashImageContext:
    if _flash_image_context is None:
        raise RuntimeError("Flash image helpers were not configured")

    return _flash_image_context


def _read_gpt_partition_location(
    flash_state: bytes,
    partition_name: str,
) -> ImageLocation | None:
    if len(flash_state) < (_GPT_LBA_SIZE * 2):
        return None

    header_offset = _GPT_LBA_SIZE
    if (
        flash_state[header_offset:header_offset + len(_GPT_HEADER_SIGNATURE)]
        != _GPT_HEADER_SIGNATURE
    ):
        return None

    list_lba, list_num, list_entry_size = struct.unpack_from(
        "<QII", flash_state, header_offset + 72)
    if list_entry_size < 128:
        raise ValueError(
            "GPT entry size was smaller than the GPT entry header")

    list_offset = list_lba * _GPT_LBA_SIZE
    for entry_index in range(list_num):
        entry_offset = list_offset + entry_index * list_entry_size
        entry_end = entry_offset + list_entry_size
        if entry_end > len(flash_state):
            raise ValueError(
                "GPT entry extended beyond the end of the flash image")

        entry = flash_state[entry_offset:entry_end]
        if not any(entry[:16]):
            continue

        name = entry[56:128].decode(
            "utf-16le", errors="ignore").split("\x00", 1)[0]
        if name != partition_name:
            continue

        first_lba = struct.unpack_from("<Q", entry, 32)[0]
        last_lba = struct.unpack_from("<Q", entry, 40)[0]
        if last_lba < first_lba:
            raise ValueError(f"GPT partition {
                             partition_name} had an invalid LBA range")

        return ImageLocation(
            offset=first_lba * _GPT_LBA_SIZE,
            size=(last_lba - first_lba + 1) * _GPT_LBA_SIZE,
        )

    return None


def _is_fip_image(flash_state: bytes, flash_offset: int) -> bool:
    if flash_offset + _FIP_TOC_HEADER_STRUCT.size > len(flash_state):
        return False

    toc_header_name = _FIP_TOC_HEADER_STRUCT.unpack_from(
        flash_state, flash_offset)[0]
    return toc_header_name == _FIP_TOC_HEADER_NAME


def _read_fip_entry_location(
    flash_state: bytes,
    fip_offset: int,
    image_uuid: bytes,
) -> ImageLocation:
    toc_offset = fip_offset + _FIP_TOC_HEADER_STRUCT.size
    null_uuid = bytes(16)

    while toc_offset + _FIP_TOC_ENTRY_STRUCT.size <= len(flash_state):
        entry_uuid, entry_offset, entry_size, _ = _FIP_TOC_ENTRY_STRUCT.unpack_from(
            flash_state, toc_offset)
        if entry_uuid == image_uuid:
            return ImageLocation(offset=fip_offset + entry_offset, size=entry_size)

        toc_offset += _FIP_TOC_ENTRY_STRUCT.size
        if entry_uuid == null_uuid:
            break

    raise ValueError(f"FIP image did not contain UUID {image_uuid.hex()}")


def _bl2_partition_size(context: FlashImageContext) -> int:
    return _parse_int(context.region_defines_config.FLASH_BL2_PARTITION_SIZE)


def _runtime_partition_size(context: FlashImageContext) -> int:
    return _parse_int(context.region_defines_config.FLASH_S_PARTITION_SIZE)


def _resolve_bl2_location(flash_state: bytes) -> ImageLocation:
    context = _require_flash_image_context()
    direct_location = _read_gpt_partition_location(flash_state, "RSE_BL2_A")
    if direct_location is not None:
        return direct_location

    gpt_fip_location = _read_gpt_partition_location(flash_state, "FIP_A")
    fip_offset = 0 if gpt_fip_location is None else gpt_fip_location.offset
    if context.bl2_uuid is not None and _is_fip_image(flash_state, fip_offset):
        return _read_fip_entry_location(flash_state, fip_offset, context.bl2_uuid)

    return ImageLocation(offset=_RAW_FLASH_BL2_OFFSET, size=_bl2_partition_size(context))


def _resolve_runtime_location(flash_state: bytes) -> ImageLocation:
    context = _require_flash_image_context()
    direct_location = _read_gpt_partition_location(flash_state, "TFM_S_A")
    if direct_location is not None:
        return direct_location

    gpt_fip_location = _read_gpt_partition_location(flash_state, "FIP_A")
    fip_offset = 0 if gpt_fip_location is None else gpt_fip_location.offset
    if context.runtime_uuid is not None and _is_fip_image(flash_state, fip_offset):
        return _read_fip_entry_location(flash_state, fip_offset, context.runtime_uuid)

    return ImageLocation(offset=_RAW_FLASH_RUNTIME_OFFSET, size=_runtime_partition_size(context))


def extract_bl2_image(flash_state: bytes):
    context = _require_flash_image_context()
    location = _resolve_bl2_location(flash_state)
    return bl1_image_helpers.extract_bl1_image(
        flash_state,
        location.offset,
        location.size,
        context.bl1_image_layout,
    )


def extract_rse_runtime_image(flash_state: bytes):
    context = _require_flash_image_context()
    location = _resolve_runtime_location(flash_state)
    return mcuboot_image_helpers.extract_mcuboot_image(
        flash_state,
        location.offset,
        location.size,
        context.mcuboot_image_layout,
    )


def materialize_flash_state(
    flash_state: bytes | None,
    bl2_image,
    rse_runtime_image,
) -> bytes:
    if flash_state is None:
        return bytes()

    if bl2_image is None and rse_runtime_image is None:
        return flash_state

    source_dir = os.path.realpath(os.environ.get("SOURCE_DIR", "/workspace"))

    with tempfile.TemporaryDirectory() as temp_dir:
        flash_path = os.path.join(temp_dir, "flash.bin")
        base_flash_path = os.path.join(temp_dir, "base_flash.bin")

        env = os.environ.copy()
        env["FLASH_IMAGE"] = flash_path
        with open(base_flash_path, "wb") as base_flash_file:
            base_flash_file.write(flash_state)
        env["BASE_FLASH_IMAGE"] = base_flash_path

        if bl2_image is not None:
            bl2_path = os.path.join(temp_dir, "bl2_signed.bin")
            with open(bl2_path, "wb") as bl2_file:
                bl2_file.write(bl1_image_helpers.to_bytes(bl2_image))
            env["BL2_SIGNED"] = bl2_path

        if rse_runtime_image is not None:
            runtime_path = os.path.join(temp_dir, "tfm_s_signed.bin")
            with open(runtime_path, "wb") as runtime_file:
                runtime_file.write(
                    mcuboot_image_helpers.to_bytes(rse_runtime_image))
            env["TFM_S_SIGNED"] = runtime_path

        subprocess.check_call(
            ["bash", _package_script_path],
            cwd=source_dir,
            env=env,
            stdout=None if show_package_output else subprocess.DEVNULL,
            stderr=None if show_package_output else subprocess.DEVNULL,
        )

        return _read_file(flash_path)


def load_flash_state(args) -> bytes:
    set_package_script_path(args.package_flash_image_script)
    return _read_file(args.flash_image)


def configure_flash_image_arguments(parser, default_build_dir: str):
    parser.add_argument(
        "--flash_image",
        required=False,
        default=_default_flash_image_path(),
        help="Combined flash.bin image used as the source for extracted BL1 and MCUboot images",
    )
    parser.add_argument(
        "--package_flash_image_script",
        required=False,
        default=_default_package_script_path(),
    )
