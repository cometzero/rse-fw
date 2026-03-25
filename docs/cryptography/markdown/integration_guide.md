Replacing the CryptoCell cryptographic accelerator
==================================================

An RSE integrator who wishes to replace the CryptoCell cryptographic accelerator
in the reference RSE implementation must also perform the following steps,
complying with the [requirements](#rfc2119) strictly. Not complying with the
requirements MAY invalidate any security claims that are made in the RSE threat
model.

Software Integration
--------------------

### BL1

!include`startLine=113, endLine=132, incrementSection=1` BL1.md

### BL2

!include`startLine=36, endLine=54, incrementSection=1` BL2.md

### Runtime Crypto partition

!include`startLine=57, endLine=116, incrementSection=1` runtime_crypto_partition.md

Hardware integration
--------------------

### Accelerator requirements

!include`startLine=12, endLine=54` crypto_hardware.md

### Accelerator integration

!include`startLine=91, endLine=97` crypto_hardware.md

Side-channel countermeasures
----------------------------

!include`startLine=4, endLine=131, incrementSection=1` side_channel_countermeasures.md
