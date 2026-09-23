######
RSE-FW
######

This repository contains an implementation of the RSE firmware stack,
based on the TF-M project.

###########
Quick Links
###########

.. note::
   The upstream firmware on which this repository is based is hosted on
   `git.trustedfirmware.org`_, with a read-only mirror available on
   `GitHub`_.

Official reference material is available in the
`Trusted Firmware-M documentation`_.

* `ARMv7-M and Armv8-M`_
* `ARMv8-M Architecture`_
* `Platform Security Architecture`_
* `PSA certified`_
* `Documentation home`_
* `Release notes`_
* `TF-M getting started`_
* `Build instructions`_
* `Run TF-M examples on Arm platforms`_
* `Contribution guidelines`_
* `trustedfirmware.org`_

.. _License: https://trustedfirmware-m.readthedocs.io/en/latest/contributing/lic.html
.. _Contribution guidelines: https://trustedfirmware-m.readthedocs.io/en/latest/contributing/contributing_process.html
.. _Build instructions: https://trustedfirmware-m.readthedocs.io/en/latest/building/tfm_build_instruction.html
.. _TF-M getting started: https://trustedfirmware-m.readthedocs.io/en/latest/getting_started/tfm_getting_started.html
.. _Run TF-M examples on Arm platforms: https://trustedfirmware-m.readthedocs.io/en/latest/building/run_tfm_examples_on_arm_platforms.html
.. _ARMv7-M and Armv8-M: https://developer.arm.com/architectures/cpu-architecture/m-profile
.. _ARMv8-M Architecture: https://developer.arm.com/docs/100688/latest/an-introduction-to-the-armv8-m-architecture
.. _Platform Security Architecture: https://www.arm.com/why-arm/architecture/platform-security-architecture
.. _PSA certified: https://www.psacertified.org/
.. _Trusted Firmware-M documentation: https://trustedfirmware-m.readthedocs.io/en/latest/index.html
.. _Documentation home: https://trustedfirmware-m.readthedocs.io/en/latest/index.html
.. _trustedfirmware.org: https://www.trustedfirmware.org
.. _Release notes: https://trustedfirmware-m.readthedocs.io/en/latest/releases/index.html
.. _git.trustedfirmware.org: https://git.trustedfirmware.org/TF-M/trusted-firmware-m.git
.. _GitHub: https://github.com/TrustedFirmware-M

##########
Toolchains
##########

GNU Arm Embedded (GNUARM) is the default toolchain.

`Arm Toolchain for Embedded (ATfE)`_ version 22.1.0 or later, including
the ``llvmlibc.cfg`` configuration, is supported for Cortex-M55 targets.
The ATfE ``bin`` directory must be available through ``PATH`` when
building directly in a prepared build environment.

Select ATfE by setting the ``TOOLCHAIN`` environment variable. This
selects ``toolchain_ATFE.cmake``:

.. code-block:: bash

   TOOLCHAIN=ATFE scripts/build.sh \
       -DTFM_PLATFORM=tc4 \
       -DTEST_BL1_MAIN=ON \
       -DBL2=ON

For builds launched from the host, use:

.. code-block:: bash

   TOOLCHAIN=ATFE scripts/build_in_docker.sh \
       -DTFM_PLATFORM=tc4 \
       -DTEST_BL1_MAIN=ON \
       -DBL2=ON

ATfE builds use the LLVM libc configuration provided by
``llvmlibc.cfg``.

.. _Arm Toolchain for Embedded (ATfE):
   https://github.com/arm/arm-toolchain/releases

*Copyright (c) 2017-2026, Arm Limited. All rights reserved.*
