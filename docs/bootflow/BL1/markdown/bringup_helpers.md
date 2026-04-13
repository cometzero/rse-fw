# RSE Alternate boot paths

## Introduction

The RSE ROM allows the enablement of an alternate boot paths feature.
This feature allows the RSE to boot from either

-   A flash image copied into RSE SRAM using quad-mode reads

-   The RSE SRAM

-   A flash image copied into RSE SRAM using single-SPI reads

The RSE runs this alternate boot path very early on in the RSE boot, it
is the first action performed (after pre-main and startup code).

The alternate boot paths are triggered by a pair of GPIO inputs to RSE.
The procedure for entering one of these alternate boot paths is to
assert one or both of these GPIOs, and then reset the RSE

## GPIO mapping table

  -----------------------------------------------------------------------
  GPIO value                          Effect
  ----------------------------------- -----------------------------------
  0b00                                No effect, continue boot as normal

  0b01                                Boot from VM0

  0b10                                Read image from flash in quad mode into VM0 and boot it

  0b11                                Read image from flash in single mode into VM0 and boot it
  -----------------------------------------------------------------------

## Diagram

![Bringup helper flow diagram](../diagrams/bringup_helpers.png){width="6.260415573053368in" height="4.84375in"}

## Security guidance

The RSE alternate boot paths do not contain any cryptographic validation
of code or other security checks, and so MUST only be available when the
RSE is in a zero-security state.

The RSE is in a zero-security state IF AND ONLY IF a non-authenticated
actor can run code on the RSE (without using the alternate boot paths).
For example:

1.  If it is possible to connect to the RSE via the DAP (RSE debug is
    enabled)

2.  The RSE has been specifically placed in a mode where it does not
    verify the signatures on code images

3.  The RSE is in RMA LCS

4.  The RSE is in TCI mode

In the generic RSE firmware, the check is implemented such that the
bringup helpers are available if:

1.  All RSE DCUs are enabled

It MAY be customised by a platform IF AND ONLY IF the platform contains
a zero-security state which is not covered by the check in the generic
firmware.
