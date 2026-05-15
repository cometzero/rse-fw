# Key derivation and boot-state context

This page records the ROM key derivation inputs used by BL1 main. It focuses
on the labels, context bytes, input key sources, and KMU output slots visible
in the current source.

Read this page in two layers:

* the high-level map shows which key families exist and how material flows
  between roots, OTP, RNG, temporary buffers, and KMU slots,
* the later tables give the exact source-level labels, contexts, and output
  slots for each derivation.

## High-level key map

Most ROM key setup falls into one of four classes:

| Class | Meaning | Examples |
| --- | --- | --- |
| Derived key | Key bytes are derived with SP800-108 counter-mode CMAC from a hardware root, another KMU slot, or an explicit buffer. | IAK seed, DAK seed, RoT CDI, VHUK, binding key, provisioning key, session keys, authentication keys. |
| Directly loaded key | Key bytes are copied into a KMU slot from OTP or from the all-zero debug/insecure fallback key. | CM/DM image encryption keys. |
| Generated key | Key bytes come from PSA random output. | CC3XX PKA SRAM encryption key. |
| Temporary PSA key | Key bytes are derived or imported for one operation and not stored as a persistent KMU boot key. | Per-image BL2 payload decryption key. |

The main ROM key outputs are:

| Key output | How it is created | Main source and context | Main use |
| --- | --- | --- | --- |
| `RSE_KMU_SLOT_IAK_SEED` | Derived | HUK, caller-provided HUK buffer, or all-zero fallback; no context. | Initial attestation key seed. |
| `RSE_KMU_SLOT_DAK_SEED` | Derived when CCA boot keys are enabled | GUK or all-zero fallback; boot-state digest. | CCA delegated attestation key seed. |
| `RSE_KMU_SLOT_ROT_CDI` | Derived when DPE boot keys are enabled | HUK or all-zero fallback; boot-state digest. | DPE RoT CDI. |
| `RSE_KMU_SLOT_VHUK` | Derived through a temporary VHUK seed | HUK or all-zero fallback produces the seed; GUK or all-zero fallback plus boot-state context produces the KMU key. | VHUK exported through ROM key APIs. |
| `RSE_KMU_SLOT_SECURE_BINDING_KEY` and the next slot | Derived | HUK or all-zero fallback; verified-signer-derived context before image authentication, no context for the remaining binding key. | Image binding CMAC or AES-CCM operations. |
| `RSE_KMU_SLOT_CM_IMAGE_ENCRYPTION_KEY` and `RSE_KMU_SLOT_DM_IMAGE_ENCRYPTION_KEY` | Directly loaded | OTP image-encryption key or all-zero fallback. | Image payload decryption. |
| Temporary BL2 payload decryption key | Temporary PSA key | CM image-encryption key plus image security counter. | AES-CTR image payload decryption. |
| `RSE_KMU_SLOT_CM_OTP_AREA_AUTHENTICATION_KEY` and `RSE_KMU_SLOT_DM_OTP_AREA_AUTHENTICATION_KEY` | Derived | CM/DM authentication seed hardware slot, or generated provisioning seed buffer. | OTP area authentication. |
| `RSE_KMU_SLOT_CM_AUTHENTICATION_KEY` and `RSE_KMU_SLOT_DM_AUTHENTICATION_KEY` | Derived | CM/DM authentication seed hardware slot. | Final CM/DM authentication key use; derivation invalidates the seed slot. |
| `RSE_KMU_SLOT_MASTER_KEY`, `RSE_KMU_SLOT_PROVISIONING_KEY`, and `RSE_KMU_SLOT_EXPORT_KEY` | Derived chain | KRTL or provisioning all-zero fallback; CM batch ID, DM number, or SoC family ID as context. | Provisioning AEAD and chip-output-data export. |
| `RSE_KMU_SLOT_SESSION_KEY_MIN` through `RSE_KMU_SLOT_SESSION_KEY_MAX` | Derived and rederived | GUK for the first key, then the previous session key; caller-provided session seed. | SFCP session AEAD keys. |
| `RSE_KMU_SLOT_CC3XX_PKA_SRAM_ENCRYPTION_KEY` | Generated | PSA random output. | CC3XX PKA SRAM encryption. |

Any key used for AES-CCM is duplicated into the next KMU slot because of
CryptoCell AEAD key-slot constraints. The public API names only the first slot;
the setup helper populates the adjacent slot when required.

The all-zero fallback is not a general key source. The common code uses it only
when the relevant hardware key slot has already been invalidated, which
corresponds to allowed debug or insecure boot paths in the current source.

## Boot key derivations

| Derivation | Label input | Context input | Secret input | Output |
| --- | --- | --- | --- | --- |
| IAK seed setup | `"BL1_IAK_SEED_DERIVATION"` | none | HUK, or caller-provided HUK buffer, or zero key if the HUK slot was invalidated | `RSE_KMU_SLOT_IAK_SEED` |
| DAK seed setup when `RSE_BOOT_KEYS_CCA` is enabled | `"BL1_DAK_SEED_DERIVATION"` | boot-state digest: LCS, TP mode, BL1 main hash, reprovisioning bits, and DCU state when ADAC secure debug is enabled | GUK, or zero key if the GUK slot was invalidated | `RSE_KMU_SLOT_DAK_SEED` |
| RoT CDI setup when `RSE_BOOT_KEYS_DPE` is enabled | `"BL1_ROT_CDI_DERIVATION"` | same boot-state digest as DAK seed setup | HUK, or zero key if the HUK slot was invalidated | `RSE_KMU_SLOT_ROT_CDI` |
| VHUK seed derivation | `"VHUK_SEED_DERIVATION"` | none | HUK, or zero key if the HUK slot was invalidated | 32-byte temporary VHUK seed buffer |
| VHUK setup | VHUK seed bytes | boot-state digest: LCS, TP mode, BL1 main hash, reprovisioning bits | GUK, or zero key if the GUK slot was invalidated | `RSE_KMU_SLOT_VHUK` |
| SFCP session key setup | `"SFCP_SESSION_KEY_DERIVATION"` | caller-provided session seed | GUK | first available session key KMU slot and the next slot for AEAD use |
| SFCP session rekey | `"SFCP_SESSION_KEY_DERIVATION"` | caller-provided session seed | previous session key slot | next session key KMU slot pair |

## Image binding and decryption derivations

| Operation | Label input | Context input | Secret input | Output |
| --- | --- | --- | --- | --- |
| Pre-image binding key setup | `"BL1_MAIN_IMAGE_BINDING_KEY_DERIVATION"` | Binding context derived from the verified ROTPK signer bitmap | HUK, or zero key if the HUK slot was invalidated | `RSE_KMU_SLOT_SECURE_BINDING_KEY` and the next slot for AEAD use |
| Remaining binding key setup after successful image authentication | `"BL1_MAIN_IMAGE_BINDING_KEY_DERIVATION"` | none | HUK, or zero key if the HUK slot was invalidated | `RSE_KMU_SLOT_SECURE_BINDING_KEY` and the next slot for AEAD use |
| Image payload decryption when `TFM_BL1_MAIN_IMAGE_ENCRYPTION` is enabled | `"BL2_DECRYPTION_KEY"` | Image security counter from protected values | `RSE_KMU_SLOT_CM_IMAGE_ENCRYPTION_KEY` | Temporary 256-bit AES-CTR key imported into PSA |

The pre-image binding context is built by iterating over the
`verified_signer_bitmap`. For each signer whose signature successfully verified,
BL1 main hashes the previous binding context when one exists, the signer index,
and the signer's ROTPK hash. The final digest is used as the explicit context
for the binding-key derivation. When image binding is enabled, the bitmap is
stored in the image header and reused by later bound-boot paths.

## Provisioning derivations

Provisioning AES setup derives a master key first, then derives a provisioning
AEAD key from that master key when blob authentication or decryption needs it:

| Lifecycle/message case | Master-key label | Master-key context | Provisioning-key label |
| --- | --- | --- | --- |
| CM, or combined LCS provisioning message | `"KMASTER_CM"` | Provisioning header `batch_id` | `"KPROV_CM"` |
| DM | `"KMASTER_DM"` | Provisioning header `dm_number` | `"KPROV_DM"` |

The master-key derivation uses KRTL, or an all-zero key in TCI mode on LCM
version 0. It requires secure provisioning mode to be enabled and accepts only
TCI or PCI TP mode. The provisioning message code tracks whether this master
key is already set up. Blob authentication/decryption setup then derives the
AEAD provisioning key from `RSE_KMU_SLOT_MASTER_KEY`, duplicating it into the
next KMU slot.

Chip-output-data setup derives `KEXPORT_CM` from the master key with the SoC
family ID as explicit context. When COD support is enabled, the blob pre-run
hook ensures the master key exists before provisioning code runs, even if the
blob did not need a provisioning AEAD key for authentication or decryption.

CM and DM OTP-area authentication keys also use the common derivation helper:

| Key setup | Label input | Secret input | Output |
| --- | --- | --- | --- |
| CM OTP-area authentication key | `"CM_OTP_AREA_AUTHENTICATION_KEY_DERIVATION"` | `RSE_KMU_SLOT_CM_AUTHENTICATION_KEY_SEED` | `RSE_KMU_SLOT_CM_OTP_AREA_AUTHENTICATION_KEY` |
| DM OTP-area authentication key | `"DM_OTP_AREA_AUTHENTICATION_KEY_DERIVATION"` | `RSE_KMU_SLOT_DM_AUTHENTICATION_KEY_SEED` | `RSE_KMU_SLOT_DM_OTP_AREA_AUTHENTICATION_KEY` |
| CM authentication key | `"CM_AUTHENTICATION_KEY_DERIVATION"` | `RSE_KMU_SLOT_CM_AUTHENTICATION_KEY_SEED` | `RSE_KMU_SLOT_CM_AUTHENTICATION_KEY` |
| DM authentication key | `"DM_AUTHENTICATION_KEY_DERIVATION"` | `RSE_KMU_SLOT_DM_AUTHENTICATION_KEY_SEED` | `RSE_KMU_SLOT_DM_AUTHENTICATION_KEY` |

The CM/DM authentication-key derivations invalidate their seed slots after the
final authentication key is set up. The CM/DM OTP-area authentication-key
derivations keep the seed slots valid for the later authentication-key
derivations.

## Direct key loading

Not every ROM key is derived. These keys are loaded directly into KMU slots or
generated:

| Key setup | Source | Output |
| --- | --- | --- |
| CM image encryption key | CM image encryption key from OTP, or all-zero key when insecure/test policy allows it | `RSE_KMU_SLOT_CM_IMAGE_ENCRYPTION_KEY` |
| DM image encryption key | DM image encryption key from OTP, or all-zero key when insecure/test policy allows it | `RSE_KMU_SLOT_DM_IMAGE_ENCRYPTION_KEY` |
| CC3XX PKA SRAM encryption key | PSA random output | `RSE_KMU_SLOT_CC3XX_PKA_SRAM_ENCRYPTION_KEY` |
