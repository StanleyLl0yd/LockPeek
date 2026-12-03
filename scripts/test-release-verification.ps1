$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'pe-hardening.ps1')
$headers = "            Dynamic base`r`n            Guard`r`n            NX compatible"
$config = "            CF Instrumented`r`n            FID table present"
Assert-CfgEvidence -Headers $headers -LoadConfig $config
foreach ($case in @(
  @{ Headers = 'Guarded'; LoadConfig = $config },
  @{ Headers = 'Guard flags'; LoadConfig = $config },
  @{ Headers = ''; LoadConfig = $config },
  @{ Headers = $headers; LoadConfig = 'CF Instrumented' },
  @{ Headers = $headers; LoadConfig = 'FID table present' },
  @{ Headers = $headers; LoadConfig = 'Not CF Instrumented' },
  @{ Headers = $headers; LoadConfig = '' }
)) {
  $rejected = $false
  try { Assert-CfgEvidence @case } catch { $rejected = $true }
  if (!$rejected) { throw "Invalid CFG fixture accepted: $($case | ConvertTo-Json -Compress)" }
}
Write-Host 'CFG evidence fixtures: 8/8 PASS'
