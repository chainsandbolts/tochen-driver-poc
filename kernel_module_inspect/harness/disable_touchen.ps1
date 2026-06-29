#Requires -RunAsAdministrator
foreach ($svc in 'jrsukd25','jrskd24') {
  Write-Host ("Disabling " + $svc) -ForegroundColor Yellow
  & sc.exe config $svc start= disabled
}
Write-Host "Reboot to take effect. Restore with enable_touchen.ps1." -ForegroundColor Yellow
