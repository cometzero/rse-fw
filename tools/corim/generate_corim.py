#!/usr/bin/env python3
# -------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
# -------------------------------------------------------------------------------

import argparse
import base64
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)
import hashlib
import importlib.util
import jinja2
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
import uuid

IMPLEMENTATION_ID_MACRO = "RSE_PLATFORM_IMPLEMENTATION_ID"
IMPLEMENTATION_ID_SIZE = 32

HASHLIB_ALGORITHMS = {
    "SHA256": hashlib.sha256,
    "SHA384": hashlib.sha384,
    "SHA512": hashlib.sha512,
}

HASH_ALGORITHM_IDS = {
    "SHA256": "sha-256",
    "SHA384": "sha-384",
    "SHA512": "sha-512",
}

HASH_DIGEST_SIZES = {
    "SHA256": 32,
    "SHA384": 48,
    "SHA512": 64,
}


@dataclass(frozen=True)
class SoftwareReferenceValue:
    """Reference value fields rendered into the CoMID template."""

    label: str
    version: str
    signer_id: str
    digest: str


def get_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def validate_hash_algorithm(hash_alg: str) -> None:
    if hash_alg not in HASH_ALGORITHM_IDS:
        supported_algorithms = ", ".join(HASH_ALGORITHM_IDS)
        raise ValueError(
            f"Unsupported hash algorithm '{hash_alg}'. "
            f"Expected one of: {supported_algorithms}."
        )


def make_zero_base64(hash_alg: str) -> str:
    validate_hash_algorithm(hash_alg)
    return base64.b64encode(bytes(HASH_DIGEST_SIZES[hash_alg])).decode()


def make_signer_id(key_bytes: bytes, hash_alg: str) -> str:
    validate_hash_algorithm(hash_alg)
    digest = HASHLIB_ALGORITHMS[hash_alg](key_bytes).digest()
    return base64.b64encode(digest).decode()


def load_python_module(module_name: str, module_path: Path) -> ModuleType:
    """Load helper scripts that are not packaged as importable modules."""

    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load {module_name} from {module_path}")

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_create_bl1_main_hash() -> ModuleType:
    module_path = (
        get_repo_root()
        / "bl1"
        / "bl1_main"
        / "scripts"
        / "create_bl1_main_hash.py"
    )
    return load_python_module("create_bl1_main_hash", module_path)


def load_sign_data() -> ModuleType:
    module_path = (
        get_repo_root()
        / "tools"
        / "modules"
        / "sign_data.py"
    )
    return load_python_module("sign_data", module_path)


def load_digest_from_file(digest_file: Path, hash_alg: str) -> str:
    validate_hash_algorithm(hash_alg)

    try:
        digest = digest_file.read_bytes()
    except FileNotFoundError as exc:
        raise ValueError(
            f"Input digest file not found: {digest_file}") from exc

    expected_length = HASH_DIGEST_SIZES[hash_alg]
    if len(digest) != expected_length:
        raise ValueError(
            f"Invalid digest length for {digest_file}: got {len(digest)} bytes, "
            f"expected {expected_length} bytes for {hash_alg}."
        )

    digest_base64 = base64.b64encode(digest).decode()
    return f"{HASH_ALGORITHM_IDS[hash_alg]}:{digest_base64}"


def load_template(template_file: Path) -> jinja2.Template:
    """Create a strict Jinja environment for a single template directory."""

    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(template_file.parent),
        undefined=jinja2.StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    return env.get_template(template_file.name)


def render_json_template(template_file: Path, **template_vars) -> dict:
    template = load_template(template_file)
    rendered = template.render(**template_vars)
    data = json.loads(rendered)
    if not isinstance(data, dict):
        raise ValueError(
            f"Template did not render a JSON object: {template_file}")
    return data


def generate_corim_json(input_corim_template_file: Path) -> dict:
    return render_json_template(
        input_corim_template_file,
        corim_id=str(uuid.uuid4()),
    )


def load_pem_public_key_bytes(key_file: Path) -> bytes:
    key_data = key_file.read_bytes()

    try:
        public_key = load_pem_public_key(key_data)
    except ValueError:
        private_key = load_pem_private_key(key_data, password=None)
        public_key = private_key.public_key()

    return public_key.public_bytes(
        Encoding.DER,
        PublicFormat.SubjectPublicKeyInfo,
    )


def get_signer_key_bytes(key_file: Path, sign_alg: str | None = None) -> bytes:
    suffix = key_file.suffix.lower()

    if suffix == ".pem":
        return load_pem_public_key_bytes(key_file)

    if suffix == ".pub":
        if sign_alg is None:
            raise ValueError(f"{key_file} requires sign_alg")

        sign_data = load_sign_data()
        return sign_data.get_pubkey(str(key_file), sign_alg)

    raise ValueError(f"Unsupported signer key extension: {key_file}")


def get_implementation_id(implementation_id_file: Path) -> str:
    """Resolve the platform implementation ID and encode it as fixed-width base64."""

    create_bl1_main_hash = load_create_bl1_main_hash()

    include_dirs = [
        implementation_id_file.parent,
        get_repo_root()
        / "platform"
        / "ext"
        / "target"
        / "arm"
        / "rse"
        / "common"
        / "subplatform_pal_default_config"
        / "default_base",
    ]

    implementation_id = create_bl1_main_hash.find_macro_value(
        implementation_id_file,
        IMPLEMENTATION_ID_MACRO,
        include_dirs,
    )
    if implementation_id is None:
        raise ValueError(
            f"Unable to resolve {IMPLEMENTATION_ID_MACRO} from "
            f"{implementation_id_file}"
        )

    byte_len = max(1, (implementation_id.bit_length() + 7) // 8)
    if byte_len > IMPLEMENTATION_ID_SIZE:
        raise ValueError(
            f"{IMPLEMENTATION_ID_MACRO} is {byte_len} bytes, expected at most "
            f"{IMPLEMENTATION_ID_SIZE} bytes."
        )

    implementation_id_bytes = implementation_id.to_bytes(
        byte_len, byteorder="big")
    implementation_id_bytes = implementation_id_bytes.rjust(
        IMPLEMENTATION_ID_SIZE,
        b"\x00",
    )

    return base64.b64encode(implementation_id_bytes).decode()


def generate_comid_json(
    input_comid_template_file: Path,
    implementation_id_file: Path,
    model: str,
    software_reference_values: list[SoftwareReferenceValue],
) -> dict:
    implementation_id = get_implementation_id(implementation_id_file)

    return render_json_template(
        input_comid_template_file,
        tag_identity_id=str(uuid.uuid4()),
        software_reference_values=software_reference_values,
        implementation_id=implementation_id,
        model=model,
    )


def write_json_file(data: dict, output_file: Path) -> None:
    try:
        with output_file.open("w", encoding="utf-8") as file:
            json.dump(data, file, indent=2)
            file.write("\n")
    except FileNotFoundError as exc:
        raise ValueError(
            f"Output directory does not exist for: {output_file}") from exc


def build_reference_value(
    label: str,
    hash_file: Path,
    version: str,
    hash_alg: str,
    signer_id: str,
) -> SoftwareReferenceValue:
    return SoftwareReferenceValue(
        label=label,
        version=version,
        signer_id=signer_id,
        digest=load_digest_from_file(hash_file, hash_alg),
    )


def build_bl1_reference_value(args: argparse.Namespace) -> SoftwareReferenceValue:
    create_bl1_main_hash = load_create_bl1_main_hash()
    hash_alg = create_bl1_main_hash.get_bl1_main_hash_alg(
        args.bl1_main_otp_config_file,
    )

    return build_reference_value(
        label="BL1M",
        hash_file=args.bl1_main_hash_file,
        version=args.bl1_version,
        hash_alg=hash_alg,
        signer_id=make_zero_base64(hash_alg),
    )


def build_bl2_reference_value(args: argparse.Namespace) -> SoftwareReferenceValue | None:
    if args.bl2_hash_file is None:
        return None

    if (
        args.bl2_version is None or
        args.bl2_hash_alg is None or
        args.bl2_sign_alg is None or
        args.bl2_sign_key is None
    ):
        raise ValueError(
            "--bl2_hash_file requires --bl2_version, --bl2_hash_alg, "
            "--bl2_sign_alg and --bl2_sign_key."
        )

    signer_key_bytes = get_signer_key_bytes(
        args.bl2_sign_key, args.bl2_sign_alg)

    return build_reference_value(
        label="BL2",
        hash_file=args.bl2_hash_file,
        version=args.bl2_version,
        hash_alg=args.bl2_hash_alg,
        signer_id=make_signer_id(signer_key_bytes, args.bl2_hash_alg),
    )


def build_tfm_s_reference_value(args: argparse.Namespace) -> SoftwareReferenceValue:
    signer_key_bytes = get_signer_key_bytes(
        args.tfm_s_sign_key, args.tfm_s_sign_alg)

    return build_reference_value(
        label="RT0",
        hash_file=args.tfm_s_hash_file,
        version=args.tfm_s_version,
        hash_alg=args.tfm_s_hash_alg,
        signer_id=make_signer_id(signer_key_bytes, args.tfm_s_hash_alg),
    )


def build_software_reference_values(args: argparse.Namespace) -> list[SoftwareReferenceValue]:
    """Build CoMID software measurements in manifest order."""

    software_reference_values = [build_bl1_reference_value(args)]

    bl2_reference_value = build_bl2_reference_value(args)
    if bl2_reference_value is not None:
        software_reference_values.append(bl2_reference_value)

    software_reference_values.append(build_tfm_s_reference_value(args))

    return software_reference_values


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        description="Generate CoRIM and CoMID JSON files from templates.",
    )

    parser.add_argument("--input_corim_file", type=Path, required=True)
    parser.add_argument("--output_corim_file", type=Path, required=True)
    parser.add_argument("--input_comid_file", type=Path, required=True)
    parser.add_argument("--output_comid_file", type=Path, required=True)

    parser.add_argument("--implementation_id_file", type=Path, required=True)
    parser.add_argument("--model", required=True)

    parser.add_argument("--bl1_version", required=True)
    parser.add_argument("--bl1_main_hash_file", type=Path, required=True)
    parser.add_argument("--bl1_main_otp_config_file", type=Path, required=True)

    parser.add_argument("--bl2_version")
    parser.add_argument("--bl2_hash_file", type=Path)
    parser.add_argument("--bl2_hash_alg", choices=sorted(HASH_ALGORITHM_IDS))
    parser.add_argument("--bl2_sign_alg")
    parser.add_argument("--bl2_sign_key", type=Path)

    parser.add_argument("--tfm_s_version", required=True)
    parser.add_argument("--tfm_s_hash_file", type=Path, required=True)
    parser.add_argument(
        "--tfm_s_hash_alg",
        choices=sorted(HASH_ALGORITHM_IDS),
        required=True,
    )
    parser.add_argument("--tfm_s_sign_alg")
    parser.add_argument("--tfm_s_sign_key", type=Path, required=True)

    return parser.parse_args()


def main() -> None:
    args = parse_args()

    corim_json = generate_corim_json(args.input_corim_file)

    software_reference_values = build_software_reference_values(args)
    comid_json = generate_comid_json(
        input_comid_template_file=args.input_comid_file,
        implementation_id_file=args.implementation_id_file,
        model=args.model,
        software_reference_values=software_reference_values,
    )

    write_json_file(corim_json, args.output_corim_file)
    write_json_file(comid_json, args.output_comid_file)


if __name__ == "__main__":
    main()
