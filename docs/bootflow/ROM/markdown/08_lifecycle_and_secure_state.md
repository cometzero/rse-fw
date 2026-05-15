# Lifecycle and secure state

The ROM uses lifecycle state, TP mode, secure-provisioning state, debug state,
and software insecure-state transitions in several independent decisions. This
page describes those decisions as implemented by the current common RSE code.

## Lifecycle inputs

BL1 loader initializes LCM and reads:

* TP mode,
* lifecycle state,
* secure-provisioning enable state.

BL1 loader rejects invalid TP mode and invalid lifecycle state before preparing
BL1 main.

BL1 main initializes the OTP abstraction. That path initializes LCM again,
reads lifecycle state, caches OTP area information, checks selected OTP areas
for tampering, sets up active ROTPK information, and sets up NV counter
mappings.

## TP mode

TP mode is the LCM Test or Production Mode. It is orthogonal to lifecycle
state: lifecycle state describes where the device is in manufacturing or field
deployment, while TP mode describes whether the device is configured as a test
chip or a production chip.

| TP mode | Meaning | ROM-facing behavior |
| --- | --- | --- |
| `VIRGIN` | Initial unselected TP mode. | BL1 loader treats this as a valid TP mode, but secure provisioning and lifecycle progression require transition to `TCI` or `PCI`. An authenticated provisioning message can request that transition. |
| `TCI` | Test Chip Indicator. | Allows test provisioning flows to use the same software path as production, with test or non-secret-equivalent key material where the LCM version requires it. The common secure-state predicate does not treat `TCI` as secure. |
| `PCI` | Production Chip Indicator. | Production TP mode. The common secure-state predicate requires `PCI`, in addition to lifecycle, debug, and software insecure-state checks. |
| `INVALID` | Invalid TP mode indication. | BL1 loader rejects this before preparing BL1 main. |

In the ROM boot flow, TP mode is used as:

* an early BL1 loader validity check,
* a provisioning policy input and possible one-way transition from `VIRGIN` to
  `TCI` or `PCI`,
* part of the common secure-state calculation,
* part of selected boot-state key-derivation contexts,
* a guard for KRTL-derived provisioning-key setup.

## Secure-state decision model

The following decision tree summarizes the common secure-state predicate.
Adjacent policies such as test ROTPK selection, insecure-state transitions,
debug handling, and KRTL-derived keys are described in the sections below.

![Lifecycle and secure-state decision model](../diagrams/lifecycle_secure_state_machine.png){ height=90% }

## BL1 loader lifecycle behavior

BL1 loader changes behavior on lifecycle state in these places:

| Decision | CM behavior | Non-CM behavior |
| --- | --- | --- |
| BL1 main hash source | Use the ROM-embedded BL1 main hash. | Read the expected BL1 main hash from the OTP BL1 patch area. |
| BL1 main patching | Do not apply OTP BL1 patches. | Check the BL1 patch zero-count region, apply OTP patches, then verify the patched image. |
| BL1 main patch version | Record patch version 0 in persistent data. | Record the OTP patch version in persistent data. |

BL1 loader also chooses the SAM initialization mode from lifecycle and
secure-provisioning state:

* if lifecycle is SE or secure provisioning is enabled, initialize SAM handlers
  only,
* otherwise perform full SAM response setup.

## Secure-state predicate usage

The common secure-state predicate is used by ROM and platform error paths. The
decision order is shown above.

On success, `secure_state` is true only when RSE debug is closed, software has
not entered insecure state during the current boot, TP mode is `PCI`, and either
lifecycle state is `SE` or secure provisioning is enabled. If an LCM or DCU read
fails, the function returns that error instead of producing a secure-state
answer.

BL1 loader uses this predicate to decide whether bringup helpers may run. When
`RSE_ENABLE_BRINGUP_HELPERS` is enabled and the predicate succeeds with
`secure_state` false, BL1 loader runs requested bringup helpers.

## Test ROTPK selection

The test ROTPK policy decides whether image verification should use
zero-security/test ROTPKs. This is not identical to the broader secure-state
predicate.

RSE 1.6 selects the Secure Boot mode through the `SB_PROP` field in the OTP
Header Area. The default mode is Non-Trusted Secure Boot. The DCSU
`SET_SB_TRUSTED` command irreversibly changes `SB_PROP` to Trusted Secure Boot
mode.

The implemented policy is:

| Condition | Result |
| --- | --- |
| Secure provisioning is enabled. | Do not use test ROTPKs. |
| Secure provisioning is not enabled and `SB_PROP` selects Non-Trusted Secure Boot mode. | Use test ROTPKs. |
| Secure provisioning is not enabled and `SB_PROP` selects Trusted Secure Boot mode. | Do not use test ROTPKs. |
| The LCM read fails. | Return the error instead of selecting a ROTPK source. |

OTP setup uses this decision while setting up active CM and DM ROTPK areas.
When test ROTPKs are selected, the active ROTPK data copied into persistent
data comes from the test ROTPK stubs rather than OTP.

## Software insecure-state transition

The software insecure-state transition records that the current boot has left
the secure software state. The transition:

* reads secure-provisioning enable state,
* rejects the transition if secure provisioning is enabled,
* invalidates hardware-backed KMU keys,
* records the in-memory insecure-state flag.

Image boot enters this state during remaining-key setup when the selected image
requires insecure state, either because it uses the insecure zero-key image flag
or because test ROTPK policy requires it. Provisioning authentication paths also
enter this state after accepting a zero-security ROTPK. Images marked with
`TFM_BL1_MAIN_IMAGE_FLAG_INSECURE_ZERO_KEY` are additionally required to be
SoC-UID-bound when SoC UID OTP support is built in.

## Debug state

Debug state affects ROM behavior in three main ways:

| Area | Behavior |
| --- | --- |
| Secure-state calculation | Any enabled RSE debug bit in the DCU state makes the secure-state predicate return false. |
| Early debug request handling | BL1 loader can apply pending RSE debug requests from persistent data when `PLATFORM_PSA_ADAC_SECURE_DEBUG` is enabled. |
| Runtime debug request handling | BL1 main post-load handling can apply pending runtime-originated debug requests before hardware keys are invalidated for handoff. |

Pending debug requests are skipped in CM, RMA, and secure-provisioning mode.
The code comments describe CM and RMA as states where debug is already open, and
secure provisioning as a state where debug should remain closed.

When early RSE debug is opened from a pending request, the common code
invalidates hardware keys before setting the DCU vector. If the request opens
new RSE debug compared with the default debug vector, the ROM records
`RSE_DEBUG_HAS_BEEN_OPENED_AT_LEAST_ONCE` in the OTP `device_status` code field.

## Secure provisioning state

Secure provisioning state affects:

* secure-state calculation,
* test ROTPK selection,
* SAM initialization mode,
* debug request handling,
* KRTL-derived key setup,
* SoC UID generation after reset.

KRTL-derived key setup requires secure provisioning to be enabled. It also
requires TP mode to be TCI or PCI. On LCM version 0, TCI mode uses an all-zero
input key for this derivation; on LCM version 1, the code expects a dummy RTL
key that can be used like the PCI key.

SoC UID generation after reset is accepted only when secure provisioning is
enabled. If a deferred SoC UID generation request is present and secure
provisioning is not enabled, BL1 main reports a provisioning invalid SP mode
error.
