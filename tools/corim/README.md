# CoRIM

This directory contains tooling to generate Concise Reference Integrity Manifest
(CoRIM) and Concise Module Identifier (CoMID) artifacts for RSE builds.

The flow renders the Jinja JSON templates in `templates/` with platform and
image data from the build, then uses `cocli` to convert the generated JSON files
into CBOR.

## Current Scope

Only CCA platform CoRIM and CoMID templates are currently available.

The generated CoMID contains CCA platform reference values for the build:

- BL1 main software measurement
- optional BL2 software measurement
- TF-M secure image software measurement

The generated CoRIM contains the CCA profile metadata and embeds the generated
CoMID when `cocli` creates the CBOR output.

## Build Flow

The build flow first uses `generate_corim.py` to render JSON files from the
templates and build inputs:

- `corim-cca-platform.json`
- `comid-cca-platform.json`

After the JSON files are generated, `cocli` converts them into CBOR outputs:

- `comid-cca-platform.cbor`
- `corim-cca-platform.cbor`

The generated CBOR outputs are also copied into the build `bin` directory.

## Current Limitations

- The `validity.not-before` and `validity.not-after` fields currently use fixed
  placeholder values.
- The CCA platform configuration reference value is not generated yet.

## References

The JSON templates are aligned with `cocli` version `v1.0.0-alpha0` and the
versioned Internet-Draft revisions listed below. These memos are work in
progress:

- [cocli v1.0.0-alpha0](https://github.com/veraison/cocli/tree/v1.0.0-alpha0)
- [Concise Reference Integrity Manifest, draft-ietf-rats-corim-07](https://datatracker.ietf.org/doc/draft-ietf-rats-corim/07/)
- [Arm's Confidential Computing Architecture (Arm CCA) Attestation Verifier Endorsements, draft-ydb-rats-cca-endorsements-01](https://datatracker.ietf.org/doc/draft-ydb-rats-cca-endorsements/01/)

---

SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors

SPDX-License-Identifier: BSD-3-Clause

---
