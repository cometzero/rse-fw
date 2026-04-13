# Integration

An RSE integrator MUST implement the following functions, complying with the
[requirements](#rfc2119) strictly. Not complying with the requirements MAY invalidate any
security claims that are made in the RSE threat model.

## Software

Software integration of this feature requires implementing the functions in
``rse_bringup_helpers_hal.h``.

The bringup helpers interpret the selected GPIO mode as follows:

* `0`: Continue with the normal boot flow
* `1`: Boot from VM0
* `2`: Read from flash in quad mode into VM0, then boot from VM0
* `3`: Read from flash in single mode into VM0, then boot from VM0

###  ``rse_bringup_helpers_hal_get_pins_offset``

```
!include`snippetStart="/* docs_anchor:rse_bringup_helpers_hal_get_pins_offset_decl:start */", snippetEnd="/* docs_anchor:rse_bringup_helpers_hal_get_pins_offset_decl:end */"` platform/ext/target/arm/rse/common/bringup_helpers/rse_bringup_helpers_hal.h
```

This function MUST return the index of the GPIO pin pair which is to be
used to trigger the bringup helpers. It MUST return the lower of the two
indices of the pins.

###  ``rse_bringup_helpers_hal_get_gpio_device``

```
!include`snippetStart="/* docs_anchor:rse_bringup_helpers_hal_get_gpio_device_decl:start */", snippetEnd="/* docs_anchor:rse_bringup_helpers_hal_get_gpio_device_decl:end */"` platform/ext/target/arm/rse/common/bringup_helpers/rse_bringup_helpers_hal.h
```

This function MUST return the PL061 device which exposes the GPIO pair
used to select the bringup helper mode.

###  ``rse_bringup_helpers_hal_get_vm0_exec_address``

```
!include`snippetStart="/* docs_anchor:rse_bringup_helpers_hal_get_vm0_exec_address_decl:start */", snippetEnd="/* docs_anchor:rse_bringup_helpers_hal_get_vm0_exec_address_decl:end */"` platform/ext/target/arm/rse/common/bringup_helpers/rse_bringup_helpers_hal.h
```

This function MUST perform any setup required, and then return the
pointer to where the code will be executed from. This pointer MUST be
the base address of VM0.

###  ``rse_bringup_helpers_hal_get_qspi_exec_size``

```
!include`snippetStart="/* docs_anchor:rse_bringup_helpers_hal_get_qspi_exec_size_decl:start */", snippetEnd="/* docs_anchor:rse_bringup_helpers_hal_get_qspi_exec_size_decl:end */"` platform/ext/target/arm/rse/common/bringup_helpers/rse_bringup_helpers_hal.h
```

This function MUST return the number of bytes that the bringup helper
will read from the flash image into VM0 before booting it.

###  ``rse_bringup_helpers_hal_flash_read``

```
!include`snippetStart="/* docs_anchor:rse_bringup_helpers_hal_flash_read_decl:start */", snippetEnd="/* docs_anchor:rse_bringup_helpers_hal_flash_read_decl:end */"` platform/ext/target/arm/rse/common/bringup_helpers/rse_bringup_helpers_hal.h
```

This function MUST perform the complete platform-specific flash read
transaction for the bringup helpers, including any flash-arbitration,
pad configuration, controller initialization and cleanup required before
execution transfers to the copied image in VM0.

When `single_mode` is `false`, this function MUST use the explicit
quad-read path. When `single_mode` is `true`, this function MUST use the
explicit single-read path.

## Hardware

In order to support this feature, the integration of RSE into the
system:

* MUST have two GPIOs connected directly from the PL061 GPIO
  controller in the RSE subsystem to outside the system.

* This pair of GPIOs MUST be allocated contiguously, but can otherwise
  be allocated to any of the RSE GPIOs

* These GPIOs MAY be connected to jumpers (or similar) on development
  boards so they can be physically triggered by users of the feature.

### Hardware integration guidance for multi-RSE systems

Systems with multiple RSEs may not wish to route GPIOs from each of the
RSEs outside of the system, due to limitations on pads etc. Doing this
may also make it cumbersome for users of the bringup helpers to change
modes.

Hardware integrators MAY wire the external pins so that a single
external GPIO pair is delivered to all RSEs in the system. This is the
simplest integration, and works well provided that all RSEs in the
system are homogeneous.
