# Integration

An RSE integrator MUST implement the following functions, complying with the
[requirements](#rfc2119) strictly. Not complying with the requirements MAY invalidate any
security claims that are made in the RSE threat model.

## Software

Software integration of this feature requires implementing the functions in
``rse_bringup_helpers_hal.h``

```
!include`snippetStart="/* docs_anchor:rse_bringup_helpers_hal_get_pins_offset_decl:start */", snippetEnd="/* docs_anchor:rse_bringup_helpers_hal_get_pins_offset_decl:end */"` platform/ext/target/arm/rse/common/bringup_helpers/rse_bringup_helpers_hal.h
```

###  ``rse_bringup_helpers_hal_get_pins_offset``

This function MUST return the index of the GPIO pin pair which is to be
used to trigger the bringup helpers. It MUST return the lower of the two
indices of the pins.

###  ``rse_bringup_helpers_hal_get_vm0_exec_address``

This function MUST perform any setup required, and then return the
pointer to where the code will be executed from. This pointer MUST be
the base address of VM0.

###  ``rse_bringup_helpers_hal_get_qspi_exec_address``

This function MUST set up the QSPI, copy data from the QSPI into VM0 or
VM1, and then return the pointer to where the code will be executed
from. This pointer SHOULD be the base address of VM0.

It is also valid to execute directly from QSPI in XIP mode. In this
case, this function MUST configure the QSPI for XIP mode and then return
a pointer to the correct address in the QSPI.

###  ``rse_bringup_helpers_hal_get_side_band_exec_address``

This function must first perform discovery by sending a doorbell message to
every interface to which it has access. It must then check if the QSPI is
attached to this current RSE. This check might happen before the OTP is
provisioned if the bringup helpers are used in Virgin TP mode, and so if the RSE
is relying on the OTP to determine which RSE is connected to the flash (instead
of a hardware signal) the QSPI device must be probed in order to determine if it
responds.

If a device has a QSPI attached, it must first copy data from the base
of QSPI into VM0 or VM1. It must then wait in implementation-defined
amount of cycles, and afterwards poll every side-band interface which it
has access to. On every interface on which it has received a doorbell
message, it must respond with the data which it copied into VM0 or VM1.
Once it has copied this data, it must return a pointer to the data
copied into VM0. This pointer SHOULD be the base address of VM0.

If a system does not have access to the system flash, it should listen
on all interfaces for a response to discovery messages sent. If any
interface sends a message, it should receive the data from that message
into VM0/VM1, and then return a pointer to that data. This pointer
SHOULD be the base address of VM0.

On systems which have a side-band signal for QSPI readiness, the RSE
might either not be attached to the QSPI or might just be waiting for
the QSPI to become available. In this case the RSE should alternate
polling the QSPI ready signal and all interfaces. If it receives a QSPI
ready signal, it should then perform the procedure for a device with
QSPI attached.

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
