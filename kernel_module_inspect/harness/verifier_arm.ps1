#Requires -RunAsAdministrator
# Arm Driver Verifier on the suspect drivers identified by the BSOD RCA.
# Standard flags = Special Pool + Pool Tracking + Force IRQL + IRP Logging + Misc Checks.
# REQUIRES REBOOT to take effect.
& verifier.exe /standard /driver jrsukd25.sys KslD.sys
Write-Host "Driver Verifier armed. Reboot now (shutdown /r /t 0) for it to take effect." -ForegroundColor Yellow
Write-Host "When done testing, clear with verifier_clear.ps1 and reboot again." -ForegroundColor Yellow
