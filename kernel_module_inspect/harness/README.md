# kernel_module_inspect harness

Scripts that wrap the `kernel_module_inspect` POC so it can be exercised against the suspect TouchEn drivers (`jrsukd25.sys`, `KslD.sys`, `jrskd24.sys`) without trashing a working host.

## WARNING

The POC drives kernel pool through a production driver that the BSOD RCA already implicated. **Running on metal can recur the BSOD and may corrupt the page file or NTFS journal.** Move to a VM, take a snapshot, and run there. `safe_run.ps1` will refuse to launch on a metal host unless you pass `-ForceOnMetal`.

## Scripts

| Script | Purpose | Elevation | Reboot |
| --- | --- | --- | --- |
| `verifier_arm.ps1` | Arm Driver Verifier (standard flags: Special Pool, Pool Tracking, Force IRQL, IRP Logging, Misc Checks) on `jrsukd25.sys` and `KslD.sys` so the next crash names the right module. | Yes | Yes |
| `verifier_clear.ps1` | `verifier /reset` to disarm Driver Verifier when testing is done. | Yes | Yes |
| `disable_touchen.ps1` | `sc config ... start= disabled` for `jrsukd25` and `jrskd24`, so the drivers do not auto-start on the next boot. Use this if a crash loop blocks you from logging in cleanly. | Yes | Yes |
| `enable_touchen.ps1` | Restore both services to demand-start. | Yes | Yes |
| `safe_run.ps1` | Guarded POC runner. Detects VM via WMI; refuses on metal without `-ForceOnMetal`; warns if Verifier is not covering the suspects; captures an ETW trace (WPR `GeneralProfile + DiskIO + FileIO`) around the run. | No (but ETW capture needs elevation) | No |

## Recommended order

1. **Move the disk image / repo into a VM.** Do not run the POC on the host you are reading this on.
2. **Snapshot the VM.** Label it `pre-verifier`.
3. **Elevated:** `harness\verifier_arm.ps1`.
4. **Reboot.** Verifier only takes effect after a reboot.
5. **Elevated PowerShell:** `harness\safe_run.ps1 -Start 0 -Count 4096 -Stride 1`. Adjust `-Start`/`-Count`/`-Stride` to sweep. The script will start a WPR trace, run the POC, and stop the trace into `harness\trace_<epoch>.etl`.
6. **If it bugchecks:** the VM should produce a minidump under `C:\Windows\Minidump\`. Open it in WinDbg (`!analyze -v`); with Verifier armed the failing module should be attributed.
7. **When done:** `harness\verifier_clear.ps1` (elevated) and reboot to disarm Verifier. Optionally `harness\disable_touchen.ps1` to keep the drivers off-line while you work.
8. **Revert the snapshot** when you are done with the VM.

## If you are crashing on metal already

Boot into Safe Mode, run `harness\disable_touchen.ps1` from an elevated prompt, reboot. That stops both `jrsukd25` and `jrskd24` from auto-starting and should break the loop. Run `harness\enable_touchen.ps1` to restore once a fix is in.
