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

. (Join-Path $PSScriptRoot 'msvc-toolchain.ps1')
$compiler = 'C:\Program Files\VS\VC\Tools\MSVC\14.52.37029\bin\Hostx64\x64\cl.exe'
$valid = "  `"$compiler`" /c /std:c++23 main.cpp`r`n2>  `"$compiler`" /c /std:c++23 test_main.cpp"
Assert-CompilerBuildLog -Log $valid -Compiler $compiler -Standard 'c++23'
foreach ($bad in @(
  ($valid -replace '14.52.37029','14.51.00000'),
  ($valid -replace 'Hostx64','Hostx86'),
  ($valid -replace 'test_main.cpp','main.cpp'),
  ($valid -replace '(?<!test_)main.cpp','test_main.cpp'),
  ($valid -replace '/std:c\+\+23','/std:c++23preview'),
  ($valid -replace '/std:c\+\+23','/std:c++23 /std:c++20'),
  'compiler version banner only',
  "  `"$compiler`" /c /std:c++23 main.cpp"
)) {
  $rejected = $false
  try { Assert-CompilerBuildLog -Log $bad -Compiler $compiler -Standard 'c++23' } catch { $rejected = $true }
  if (!$rejected) { throw 'Invalid compiler provenance fixture accepted' }
}
Write-Host 'Compiler provenance fixtures: 9/9 PASS'
