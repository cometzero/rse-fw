# RSE insecure state

The RSE can be placed into an insecure state in multiple ways:

* The RSE debug being enabled; OR
* The Secure Boot Policy being set to untrusted keys, which allows for images to be loaded using insecure keys; OR
* A platform-specific alteration which affects RSE security

---

## Usecases for insecure state

Insecure state is primarily used for development of firmware for the RSE and other subsystems and firmware which interacts with the RSE. The flows for insecure state must support all normal flows which might reasonably be required to be tested as part of firmware development with no deviation where possible.

Insecure state is also used during SLT / Funcval.

---

## Threats and Risks

When the RSE is in an insecure state, any cryptographic assets on the device can be accessed by either:

* an actor with physical possession of the device (via the debug interface or flash programmer); OR
* a remote actor via the AP FWU interface; OR
* a remote actor via the BMC (e.g. BMC writes FW images to the BIOS flash signed with a zero-trust key)

Those actors may also be able to write to any non-volatile storage and affect security once the RSE leaves insecure state.

---

## Countermeasures and Mitigations

Countermeasures are required to protect the secrets held by the RSE when the RSE is in an insecure state.

The confidentiality issues are mitigated by the hardware key protection offered by the KMU, but this does not provide complete protection both because asymmetric keys (such as the attestation key) cannot be stored in the KMU and because KMU vulnerabilities could allow keys to be recovered. The only practical countermeasure is to ensure all assets are erased from device volatile memory and are made inaccessible in RSE non-volatile memory before the RSE is placed in an insecure state.

Any state which is security critical MUST be protected either by:

* Being immutable before the RSE is placed into insecure state; OR
* Being covered by a MAC tag (checked every boot) using a hardware key which is then invalidated during insecure state

Note that state which is hardware limited to only perform transitions which make the device more
secure (for example, the secure boot policy and debug disable vector) is not required to be
protected.

Note that if the RSE debug is opened by life-cycle state policy, the debug policy is applied before any software mitigations can be applied.

The system integrator and provisioning flow MUST ensure that no secrets are provisioned into the RSE in any life-cycle state where RSE debug is opened by default.

Provisioning blobs used to transition from life-cycle states where RSE debug is open by default to life-cycle states where it is not MUST ensure no security-critical state has been written into RSE non-volatile memory before this transition.

Note that the SBE bit being enabled does not immediately place the RSE into an insecure state, the RSE only enters the insecure state once code signed by a zero-security ROTPK is run.

The RSE MUST NOT be able to be placed into an insecure state while in secure provisioning mode. In this mode, the secure boot policy MUST be treated as trusted keys, and RSE debug MUST NOT be opened.

---

## Debug

The RSE debug flow is split between runtime and boot:

* A host debugger communicates with the ADAC runtime partition via the Secure
  Debug Channel.
* ADAC authenticates the debugger request against the secure debug root public
  key provisioned in OTP and determines the requested certified debug vector.
* If the request targets domains which must be handled through reset, runtime
  stages that vector in the persistent BL1 SRAM area and resets the system.
* On the next boot, `BL1_loader` uses that pending request when forming the
  effective debug state, merges in any sub-platform default debug override,
  and decides whether the resulting DCU state would place the RSE into
  insecure state.
* Later in boot, `BL1_main` also participates in the runtime debug flow:
  `rse_bl1_main_post_load()` calls `handle_debug_request_from_runtime()` to
  consume the staged request, apply the resulting DCU state, and clear the
  persistent handoff state before handoff to the next image.

In `BL1_loader`, one of the first actions performed is to check for and apply:

* An RSE debug request which was placed into the persistent SRAM area by the RSE runtime; OR
* A sub-platform-specific OTP-backed debug state override/default vector

The effective debug vector is formed by merging any pending runtime request with
any sub-platform override and then OR-ing that result into the current LCM DCU
baseline before it is applied.

If this effective debug vector would enable RSE debug, the RSE MUST trigger the
insecure state transition before applying the updated DCU values.

If high-value DCU authentication is enabled, sub-platform overrides MUST NOT
open high-value debug. Such a configuration is invalid and the boot MUST fail.

This means the sub-platform override support affects the insecure state
decision directly: the override is part of the effective post-merge debug
state evaluated early in boot, before the later `BL1_main` runtime-request
handler completes the handoff.

---

## Secure Boot Policy

If the secure boot policy is set to untrusted keys, then the RSE ROTPK logic will load a fixed set of zero-security (freely available) keys from the ROM into the in-use ROTPK array buffer instead of a set of secure production ROTPKs from OTP.

Performing this load does not trigger the insecure state. Instead, the insecure state is triggered once the bootloader successfully validates an image using a zero-security ROTPK.

The insecure state transition must occur before image decryption.

The secure boot policy also applies to blob verification. If a blob is verified using zero-security ROTPK, the RSE must enter insecure state after verification but before decryption.

The RSE MUST enter insecure state before running any code or acting on any data validated using a zero-security key.

---

## Image insecure bit

Images may contain a "development image" bit indicating the image is not secure.

If an image with this bit set is loaded, the RSE must enter insecure state after verification but before decryption.

It is not valid for the "development image" bit to be set if the image is not bound. If an image is received with the "development image" bit set and no binding applied, it MUST NOT be loaded.

---

## Transitioning into insecure state

To transition into insecure state:

* Erase all volatile secrets; AND
* Prevent long-term secrets from being loaded

Then:

* Invalidate all HW keyslots; AND
* Replace all HW-derived keys with derivations from the all-zero key; AND
* Replace all encrypted OTP-loaded keys with the all-zero key

---

## Leaving insecure state

The RSE may leave insecure state only via a cold or power-on reset.

---

# RSE insecure state flow

## BL1_loader

If RSE debug would be opened:

* Enter insecure state
* Invalidate all HW keys

If both:

* RSE debug would be opened; AND
* high-value debug would be opened

Fail, but only when high-value DCU authentication is enabled

The boot may also fail if any required early debug-handling step fails, for
example key invalidation, DCU locking/programming, or other helper checks.

---

## BL1_main:init

If high-value debug would be opened:

* Derive authentication key
* Validate MAC tag

If secure_boot_policy = insecure:

* Load zero-security ROTPKs

Else:

* Load production ROTPKs

---

## BL1_main:load image (no binding)

Validate image using in-use ROTPKs

If encryption enabled:

* Derive encryption key (real or zero-derived)
* Decrypt image

Invalidate encryption key

If Secure Bit = 0:

* Invalidate all HW keys
* Invalidate authentication keys

---

## BL1_main:load image (with binding)

Derive binding key from:

* HUK (or zero key if invalidated); AND
* ROTPK context

Attempt binding validation:

* If fails → validate using ROTPK

If validated using ROTPK:

* Perform binding

Invalidate binding key

If encryption enabled:

* Derive encryption key
* Decrypt image

Invalidate encryption key

If Secure Bit = 0:

* Invalidate all HW keys
* Invalidate authentication keys

---

# Combinatorial state analysis

For the tables below, `RSE debug` and `high-value debug` refer to the effective
post-merge DCU state after combining any pending runtime debug request with any
sub-platform OTP-backed debug override/default vector.

## States which boot successfully, with production HW keys intact

| secure_boot_policy | high-value debug | RSE debug | Secure Bit | Image Signed With | Image Encryption | Image Binding Key | Image Binding KDF Context | Result |
|---|---:|---:|---:|---|---|---|---|---|
| secure | any | 0 | 1 | Production | off or production | off or production | N/A or Production | Boots, HW keys intact |

---

## States which boot successfully, with HW keys rotated

| secure_boot_policy | high-value debug | RSE debug | Secure Bit | Image Signed With | Image Encryption | Image Binding Key | Image Binding KDF Context | Result | Comment |
|---|---:|---:|---:|---|---|---|---|---|---|
| secure | any | 0 | 0 | Production | off or production | off or production | N/A or Production | Boots, HW keys not intact | Insecure image path invalidates HW keys |
| secure | 0 | 1 | any | Production | off or zero-key-derived | off or zero-key-derived | N/A or Production | Boots, HW keys not intact | RSE debug invalidates HW keys early |
| insecure | any | 0 | any | Zero-Security | off or zero-key-derived | off or zero-key-derived | N/A or Zero-Security | Boots, HW keys not intact | Insecure policy causes key invalidation |
| insecure | 0 | 1 | any | Zero-Security | off or zero-key-derived | off or zero-key-derived | N/A or Zero-Security | Boots, HW keys not intact | Multiple invalidation paths |

---

## States which fail to boot

| secure_boot_policy | high-value debug | RSE debug | Secure Bit | Image Signed With | Image Encryption | Image Binding Key | Image Binding KDF Context | Result | Comment |
|---|---:|---:|---:|---|---|---|---|---|---|
| any | 1 | 1 | any | any | any | any | any | Fail | Illegal debug configuration when high-value DCU authentication is enabled |
| secure | any | 0 | any | Zero-Security | any | any | any | Fail | Signature mismatch |
| secure | any | 0 | any | Production | zero-key-derived | any | any | Fail | Encryption mismatch |
| secure | any | 0 | any | Production | any | zero-key-derived | any | Fail | Binding key mismatch |
| secure | any | 0 | any | Production | any | production | Zero-Security | Fail | Binding context mismatch |
| insecure | any | 0 | any | Production | any | any | any | Fail | Signature mismatch |
| insecure | any | 0 | any | Zero-Security | production | any | any | Fail | Encryption mismatch |
| insecure | any | 0 | any | Zero-Security | any | production | any | Fail | Binding key mismatch |
| insecure | any | 0 | any | Zero-Security | any | zero-key-derived | Production | Fail | Binding context mismatch |

---

## Provisioning notes

Platforms which enable sub-platform debug state overrides MUST provision the
`platform_debug_state_override` OTP field.

This field contains four 32-bit words, one per LCM DCU word. Platform-specific
PAL code defines the interpretation of those words.
