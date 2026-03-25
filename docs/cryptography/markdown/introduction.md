Introduction
============

This document provides details of the cryptography performed by the Runtime
Security Engine (RSE).

Its primary use is as a guide to a software developer who is porting the
reference RSE software to an RSE platform which does not use the reference Arm
Cryptocell cryptographic accelerator. To facilitate this, it contains:

* A list of algorithms required to be supported at each stage of RSE boot
* A list of APIs which must be reimplemented if the cryptographic accelerator is
  replaced, and the required semantics of those implementations.
* A list of functions which must be replaced if the cryptographic accelerator is
  replaced, and the required semantics of those replacements.
* A guide to the required level of side-channel protection a replacement
  cryptographic accelerator and driver must provide in order to maintain RSE
  security.
* Some basic information about how different cryptographic accelerators are
  integrated into the RSE hardware, to aid in the software integration
