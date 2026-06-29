#Requires -RunAsAdministrator
foreach ($svc in 'jrsukd25','jrskd24') {
  Write-Host ("Restoring " + $svc + " to demand-start") -ForegroundColor Green
  & sc.exe config $svc start= demand
}
Write-Host "Reboot to take effect." -ForegroundColor Green
