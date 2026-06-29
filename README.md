# JRSKD24 / JRSUKD25 driver-pair PoC assembly

## What is this

A user-mode harness that exercises the documented mechanisms of the two
companion control devices `\\.\JRSKD24` (PS/2-side) and `\\.\JRSUKD25`
(USB-side) end-to-end. Each subdirectory is a self-contained component
that proves one specific behaviour of the driver pair; the top-level
glue scripts (`build_all.bat`, `run_demo.bat`) build and chain them in
the order the kernel-side state machine expects.

Driver object is created without IoCreateDeviceSecure so anyone can access it, regression of a previous vulnerability after bypassing authentication method. Allows writing of an arbitrary-ish 0 DWORD, can be used for LPE or DOS.


