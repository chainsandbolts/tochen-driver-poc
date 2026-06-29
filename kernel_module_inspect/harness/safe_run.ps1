[CmdletBinding()]
param(
  [int]$Start  = 0,
  [int]$Count  = 4096,    # 0x1000 — documented default
  [int]$Stride = 1,
  [switch]$ForceOnMetal,
  [switch]$NoTrace,
  [string]$TraceOut = "C:\Users\stacy\_touchen_extract\drivers\poc\kernel_module_inspect\harness\trace_$([int][double]::Parse((Get-Date -UFormat %s))).etl"
)

# Detect VM. If on metal and not forced, refuse.
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$isVm = $false
foreach ($m in @($cs.Model, $cs.Manufacturer, $bios.Manufacturer)) {
  if ($m -match 'Virtual|VMware|VBOX|Hyper-V|KVM|QEMU|Xen|Parallels') { $isVm = $true }
}
if (-not $isVm -and -not $ForceOnMetal) {
  Write-Host "REFUSING: this looks like a metal box (Model=$($cs.Model), BIOS=$($bios.Manufacturer))." -ForegroundColor Red
  Write-Host "The POC drives kernel pool through a production driver. Re-run inside a VM." -ForegroundColor Red
  Write-Host "Override with -ForceOnMetal if you accept the risk." -ForegroundColor Red
  exit 2
}
if (-not $isVm) {
  Write-Host "WARNING: running on metal with -ForceOnMetal. You asked for it." -ForegroundColor Yellow
}

# Sanity-check Verifier is on for the suspects.
$vq = & verifier.exe /query 2>&1 | Out-String
if ($vq -notmatch 'jrsukd25' -and $vq -notmatch 'KslD') {
  Write-Host "WARNING: Driver Verifier does not appear to cover jrsukd25 or KslD." -ForegroundColor Yellow
  Write-Host "Run harness\verifier_arm.ps1 (elevated) and reboot first for module attribution." -ForegroundColor Yellow
}

# Start ETW capture.
if (-not $NoTrace) {
  Write-Host "Starting WPR capture..." -ForegroundColor Cyan
  & wpr.exe -start GeneralProfile -start DiskIO -start FileIO 2>&1 | Out-Null
}

try {
  $exe = "C:\Users\stacy\_touchen_extract\drivers\poc\kernel_module_inspect\out\kernel_module_inspect.exe"
  if (-not (Test-Path $exe)) {
    Write-Host "Build artifact missing: $exe" -ForegroundColor Red
    exit 3
  }
  Write-Host ("Running: $exe --start $Start --count $Count --stride $Stride") -ForegroundColor Cyan
  & $exe --start $Start --count $Count --stride $Stride
  $rc = $LASTEXITCODE
  Write-Host ("POC exited rc=$rc") -ForegroundColor Cyan
} finally {
  if (-not $NoTrace) {
    Write-Host ("Stopping WPR capture -> $TraceOut") -ForegroundColor Cyan
    & wpr.exe -stop $TraceOut 2>&1 | Out-Null
  }
}
