# kernel_module_inspect

Read-only diagnostic probe for the USB-side control device `\\.\JRSUKD25`
exposed by the TouchEn nxKey USB filter (`jrsukd25`, RaonSecure).  Built
as a SOC research artifact for `RESEARCH.txt` section [15] (disclosure
surface notes) and to support fleet baselining.

## What it does

The driver hands user mode an **indexed read primitive** through the
documented IOCTL chain:

| IOCTL      | Purpose                                                      |
|------------|--------------------------------------------------------------|
| `0x22E0CC` | open / map / arm (allocates per-session rings, maps the scratch page into the caller, clears the armed flag) |
| `0x22204C` | install a 16-byte session AES key (sets the armed flag, resets the driver-side CTR counter to 4) |
| `0x222050` | indexed read: read `qword_140009DB0 + 4*idx` as a DWORD, AES-CTR-wrap with the installed key and current counter, return 277 bytes |

This tool drives that chain to:

1. Confirm an unprivileged process holding a valid handle can issue
   indexed reads at all (the IRP_MJ_CREATE companion-module check is
   satisfied via `device_session_open`, which preloads
   `poc/shim_dll/CKApp.dll`).
2. Mirror the driver's AES-CTR state machine in user mode (counter
   seeded to 4 right after `0x22204C`, incremented in lock-step) so the
   decrypted DWORDs can be inspected.
3. Linearly sweep an index window, decrypt each DWORD, and apply a
   shape heuristic that flags pairs of DWORDs that look like a 64-bit
   kernel pointer.  Around each candidate the tool prints the trailing
   portion of the ring as a putative `FullPathName` string; when that
   string contains `ntoskrnl`/`Ntoskrnl`/`ntkrnl` the tool annotates the
   pointer as a candidate `ntoskrnl.exe` base.

The kernel object being walked is the driver's own
`SystemModuleInformation` cache: a NonPagedPool buffer (~320 KiB, tag
`'CKKy'`) populated at `DriverEntry` time, made up of 296-byte
`SYSTEM_MODULE_INFORMATION_ENTRY` records.  ImageBase sits at +24,
ImageSize at +32, FullPathName at +48 (within the record), which is
exactly the shape the heuristic looks for as DWORD positions slide past
in the ring.

## Usage

```
kernel_module_inspect.exe [--start N] [--count K] [--stride S]

  --start  N   starting idx                       (default 0)
  --count  K   number of indices to sweep         (default 0x1000)
  --stride S   step between successive indices    (default 1)
```

Hex (`0x...`) and decimal accepted for every numeric argument.

## Exit codes

| Code | Meaning                                                |
|------|--------------------------------------------------------|
| 0    | sweep completed                                        |
| 2    | could not open `\\.\JRSUKD25` (or arm/map IOCTL failed)|
| 3    | session-key install (`0x22204C`) failed                |
| 4    | one or more indexed reads (`0x222050`) failed          |

## Sample output

```
kernel_module_inspect: read-only diagnostic probe
  --start 0x00000000  --count 0x4000  --stride 0x1
opened \\.\JRSUKD25
IOCTL 0x22E0CC open_and_map OK (uva=0x000001D4F0AB0000, bytes=8)
IOCTL 0x22204C session_key OK (session armed, ctr=4)
idx=0x000001C8  candidate kernel pointer = 0xFFFFF8053C800000 (low=idx 0x000001C7)
  surrounding name window: "\SystemRoot\system32\ntoskrnl.exe"
  candidate ntoskrnl.exe base = 0xFFFFF8053C800000
idx=0x000002E0  candidate kernel pointer = 0xFFFFF8053D200000 (low=idx 0x000002DF)
  surrounding name window: "\SystemRoot\system32\hal.dll"
...

24576 reads completed, 312 candidate kernel pointers seen
```

The exact addresses, of course, vary every reboot - that's the entire
point of the diagnostic: ASLR moves these bases, and the kernel-side
cache exposes them.

## Defender-side framing

- This is a measurement tool, not a state-changing tool.  It exists so
  a SOC researcher can quantify the disclosure surface the driver pair
  presents: which kernel addresses bleed out via the documented IOCTL
  surface, in what shape, at what cost (one IOCTL round-trip per
  DWORD), and how stable the layout is across boots and patch levels.
- The output is meant to be folded into `RESEARCH.txt` section [15] and
  used to argue for or against keeping the driver pair in the fleet
  baseline image.
- The companion-DLL preload (`CKApp.dll`) and the AES-CTR mirror are
  copied from / shared with `poc/index_accessor`; nothing here is a new
  primitive, only a new way to *look at* the existing one.

## Scope

This tool is read-only. The underlying driver pair does not expose an
arbitrary kernel-write IOCTL; combining this read primitive with a
write primitive (which would be required for, e.g., process-token state
changes) is therefore out of scope for this artifact.

## Build

From a developer prompt (or any shell - `build.bat` will source
`vcvars64` if `cl.exe` isn't on PATH):

```
> ..\device_session\build.bat      :: produces device_session.lib
> .\build.bat                      :: produces out\kernel_module_inspect.exe
```

The build is `cl /W4 /O2 /MT`, statically linked against the C runtime,
and depends only on `kernel32` / `advapi32` (transitively through
`device_session.lib`, which carries the `LoadLibraryExW` companion
preload and the `DeviceIoControl` plumbing).
