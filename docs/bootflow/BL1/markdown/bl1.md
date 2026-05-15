BL1
===

BL1 is a split ROM bootloader, which allows secure patching of any code which is not used by the
patch authentication flow.

The two stages are called "BL1 loader" and "BL1 main"

Terminology note: older design material and some existing documentation use
`BL1_1` for the first BL1 stage and `BL1_2` for the second BL1 stage. In the
current split ROM source, those stages are named `BL1 loader` and `BL1 main`
respectively. Sections below that explicitly compare against the previous
`BL1_1` and `BL1_2` design are historical comparison text. For the
source-traced current ROM behavior, see
[RSE ROM design and implementation](../../ROM/markdown/00_overview.md).

Note that there is no code-sharing between bl1 loader and bl1 main, to reduce complexity. It is for
this reason that the provisioning code is moved into bl1 main, because having multiple copies of it
would increase ROM size unreasonably.

We are targeting a 24KiB BL1 loader and therefore a 104KiB (max) BL1 main. A rough estimate based on
the current BL1\_1 with parts removed has this at ~20KiB.

BL1 loader
----------

The first stage is the BL1 loader, which is a very small bootloader stage which performs patching on
the main stage. The responsibilities of the BL1 loader are:

* Perform TRAM and ECC initialization
* Perform minimal system setup:
    * Configure the SAM
    * Initialize the LCM, checking the LCS and TP mode are valid
    * Apply the debug enablement vector from the persistent area and invalidating HW keys if
      required
    * If RSE debug is enabled, run the alternate boot paths if the GPIOs are asserted
    * UART initialization
    * Check if the OTP permanent disable bits are set
* If the LCS is CM:
    * Copy BL1 main from the ROM into VM0
    * Hash BL1 main after the copy
    * Compare the hash to the hash stored in the ROM
    * Record the hash into the shared measurement area
* If the LCS is not CM
    * Copy BL1 main from the ROM into VM0
    * Check the zero count of the BL1 patches area of OTP is valid
    * If it is, then for each patch apply the given bytes to BL1 main at the given offset
    * Hash BL1 main after the patching
    * Compare the hash to the hash stored in the OTP
    * Record the hash into the shared measurement area
* Jump to BL1 main

No part of the BL1 loader is patchable.

The BL1 loader contains very limited functionality which varies on a per-RSE basis. The only
variance is in the GPIO pin pair offset for the alternate boot mode selection and in the SAM alarm
default configuration.

The functions defined in the RSE Bringup Helpers Integration guide MUST be implemented

The SAM alarm default configuration MAY be customized to match the security posture of the device.
^[FIXME note the HAL function here when we have one.]

BL1 main
--------

BL1 main is entirely patchable, except when run in CM LCS. Practically, this means that the parts of
BL1 main which are used to authenticate and run the provisioning blob, and any code to set up the
platform for that, cannot be patched. There is no practical difference in patchability from the old
`BL1_1` / `BL1_2` setup, the code is just being logically partitioned differently.

Code can be conditionally excluded from the non-patchable path by gating it behind and LCS != CM
check. This is useful for (for example) the PLL setup, which can be avoided when running in CM LCS
but then performed before the provisioning in DM LCS to speed up the blob verification.

BL1 main performs the following functions:

* The rest of the platform setup:
    * DRBG seeding
    * KMU init and LFSR seeding
    * In !CM LCS:
        * Full OTP zero-count checks
        * Flash driver setup and ATU configuration
        * PLL setup and RSE clock configuration
        * Initializing Caliptra
        * Performing required key derviations and invalidating HW keys
* The main loop:
    * If the LCS is not CM, Checking to see if the flash is available
        * If the flash is available, checking the FWU metadata and loading the flash image into VM0
        * If the ROTPK policies are set, validating the flash image
        * Recording the image measurement into the shared data area
        * If the image validates, running the image
    * Else, checking to see if there is either a provisioning blob loaded, or a DCSU message
      waiting, and handling those

This means that the unpatchable path is (in LCS == CM) is:

* The rest of the platform setup:
    * UART
    * DRBG seeding
    * KMU init and LFSR seeding
* The main loop:
    * Checking to see if there is either a provisioning blob loaded, or a DCSU message
      waiting, and handling those

Which is the same as is done in the unpatchable `BL1_1`

The integrator MUST implement the locking of the RSE PLL. ^[FIXME note the HAL function here when we
have one.]. The HW integration SHOULD provide a pre-configured ATU window to access the PLL
configuration registers. The integrator MAY attempt to lock the RSE PLL in CM LCS, provided
sufficient error-handling and/or validation is performed.

In RSE HW versions greater than or equal to 1.6, the RSE flash controller is standardized, and the
integrator does not need to implement a driver corresponding to the CMSIS flash driver interface.

In RSE HW versions greater than or equal to 1.6, the RSE UART controller is standardized, and the
integrator does not  need to implement a driver corresponding to the CMSIS UART driver interface.

If the integrator replaces the default cryptographic accelerator, the functions and interface Crypto
Integration guide MUST be implemented.

Advantages over the previous `BL1_1` and `BL1_2`
------------------------------------------------

The previous implementation has several major issues:

1. The patching implementation requires stub code in OTP
2. The patchable code is run from two separate memories, so had to be relocatable
3. The patching process does not protect against fault injection during the copy from ROM to SRAM
4. Because of the code sharing it is hard to distinguish which code was patchable and which is
   unpatchable

The most problematic issue if the set is 1, Because the process of moving code from the stub into
the ROM is manual, the stub is larger than was expected, often ending up being multiple kilobytes
even when no patching is required. This costs large amounts of tester time, and increases the cost
of manufacturing.

2 has caused us issues porting the RSE to other toolchains, because the relocatable code options are
toolchain-specific, which is a particular issue for auto where a FUSA-certified compiler might be
required. The options which control code relocation are also very fragile, with at least one
compiler bug being found in the implementation which has had to be worked around, which is highly
undesirable in a ROM. The relocatable code also increases ROM code size significantly.

3 is a security issue, though not a large one due to the DCLS and SAM alarms, which was introduced
when adding the support for relocatable code patching. It is the only place where RSE code is not
validated by a signature after copy or immutable.

4 is primarily an issue with validation, for determining code coverage of immutable code. Removing
the code-sharing improves this, but having some of BL1 main be unpatchable makes it problematic
still. It may be possible to solve this by defining a macro
`#define lcm_get_lcs(_, p) *p = LCM_LCS_CM` when the coverage checker is running.

Disadvantages compared to the previous `BL1_1` and `BL1_2`
----------------------------------------------------------

Because the code-sharing is disabled, some code is now duplicated, which will lead to an increase in
the size of the ROM code. The size of the BL1 loader is small, so we expect a minimum duplication.
If BL1 loader is kept within our recommended 16KiB bound, then the maximum duplication would be
16KiB,

BL1 loader now performs unconditional copying from ROM into SRAM, compared to BL1\_2 only copying
when patching was required. This could be mitigated by performing the copying procedure as part of
the SRAM ECC initialization (using the BL1 main copy to initialize the ECC tags), which would lead
to it having a minimal performance cost.
