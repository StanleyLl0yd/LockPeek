$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'pe-hardening.ps1')
$headers = "        C160 DLL characteristics`r`n            Control Flow Guard"
$config = "        000000014001A368 Guard CF function table`r`n        3A Guard CF function count`r`n        00000500 Guard Flags`r`n            CF instrumented`r`n            FID table present"
Assert-CfgEvidence -Headers $headers -LoadConfig $config
foreach ($case in @(
  @{ Headers = 'Guarded'; LoadConfig = $config },
  @{ Headers = ($headers -replace 'C160', '8160'); LoadConfig = $config },
  @{ Headers = ''; LoadConfig = $config },
  @{ Headers = $headers; LoadConfig = ($config -replace '00000500', '00000100') },
  @{ Headers = $headers; LoadConfig = ($config -replace '00000500', '00000400') },
  @{ Headers = $headers; LoadConfig = ($config -replace '000000014001A368', '0') },
  @{ Headers = $headers; LoadConfig = ($config -replace '3A Guard CF function count', '0 Guard CF function count') },
  @{ Headers = $headers; LoadConfig = ($config + "`r`n00000500 Guard Flags") },
  @{ Headers = $headers; LoadConfig = '' }
)) {
  $rejected = $false
  try { Assert-CfgEvidence @case } catch { $rejected = $true }
  if (!$rejected) { throw "Invalid CFG fixture accepted: $($case | ConvertTo-Json -Compress)" }
}
Write-Host 'CFG evidence fixtures: 10/10 PASS'
