This repository implements the firmware for the Arm RSE Root of Trust.
Building
--------

To build the FW, use `scripts/build.sh`. It is mandatory to select a platform using
`scripts/build.sh -DTFM_PLATFORM=`. A good default is `-DTFM_PLATFORM=tc4`. Any other arguments to
`build.sh` are passed to cmake. If the source directory is not `/workspace`, you are not in a docker
container and you should use `scripts/build_in_docker.sh`

Passing the CLEAN=1 environment variable to build makes it a clean build. (e.g. `env CLEAN=1
scripts/build.sh`). This is usually a good idea.

Running
-------

To run the firmware after building, use `scripts/run.sh`. If the source directory is not
`/workspace`, you are not in a docker container and you should use `scripts/run_in_docker.sh`. If
the script exits cleanly then that has passed, do not worry about failures in AP and SCP firmware.
If the run does not produce output for more than 10 seconds it's likely stuck and failed.

Debugging
---------

To debug the firmware, use `scripts/gdb.sh`. The axf to debug can be set using the `AXF` environment
variable (e.g. `env AXF=bl2`).

For a non-interactive debug setup that leaves the FVP paused while you attach a debugger, use
`env EXTERNAL_GDB=1 AXF=bl2 scripts/gdb.sh -DTFM_PLATFORM=tc4`. This starts the model with the GDB
plugin enabled, prints the GDB port, and waits for an external `gdb-multiarch` session.

A working sequence is:
`env EXTERNAL_GDB=1 AXF=bl2 scripts/gdb.sh -DTFM_PLATFORM=tc4`
then in another shell:
`gdb-multiarch -q /build/bin/bl2.axf`
then in gdb:
`set architecture armv8.1-m.main`
`target remote 127.0.0.1:<printed-port>`
`hbreak main`
`continue`
`info registers`

This stops at BL2 `main` and shows the register state at entry. After the debugger disconnects, press
Enter in the `scripts/gdb.sh` terminal to stop the paused FVP cleanly.

