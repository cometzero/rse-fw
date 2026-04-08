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

!include`snippetStart="<!-- docs_anchor:bl1_cc3xx_usage_section:start -->", snippetEnd="<!-- docs_anchor:bl1_cc3xx_usage_section:end -->", incrementSection=1` BL1.md

### BL2

!include`snippetStart="<!-- docs_anchor:bl2_psa_driver_usage_section:start -->", snippetEnd="<!-- docs_anchor:bl2_psa_driver_usage_section:end -->", incrementSection=1` BL2.md

### Runtime Crypto partition

!include`snippetStart="<!-- docs_anchor:runtime_crypto_partition_psa_driver_usage_section:start -->", snippetEnd="<!-- docs_anchor:runtime_crypto_partition_psa_driver_usage_section:end -->", incrementSection=1` runtime_crypto_partition.md

Hardware integration
--------------------

### Accelerator requirements

!include`snippetStart="<!-- docs_anchor:crypto_hardware_accelerator_section:start -->", snippetEnd="<!-- docs_anchor:crypto_hardware_accelerator_section:end -->"` crypto_hardware.md

### Accelerator integration

!include`snippetStart="<!-- docs_anchor:crypto_hardware_kmu_export_section:start -->", snippetEnd="<!-- docs_anchor:crypto_hardware_kmu_export_section:end -->"` crypto_hardware.md

Side-channel countermeasures
----------------------------

!include`snippetStart="<!-- docs_anchor:side_channel_countermeasures_section:start -->", snippetEnd="<!-- docs_anchor:side_channel_countermeasures_section:end -->", incrementSection=1` side_channel_countermeasures.md
