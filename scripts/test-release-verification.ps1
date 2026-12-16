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

# A refused client preflight must not inherit evidence from an earlier run.
# No executable is present or started; this is not client OS acceptance.
$fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('LockPeek-client-evidence-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $fixtureRoot
$oldReport = Join-Path $fixtureRoot 'Windows-10-preflight.json'
$oldEvidence = 'historical report fixture'
try {
  [IO.File]::WriteAllText($oldReport, $oldEvidence)
  $clientScript = Join-Path $PSScriptRoot 'qa-client.ps1'
  $missing = Join-Path $fixtureRoot 'not-present.exe'
  $shell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  for ($attempt = 1; $attempt -le 2; ++$attempt) {
    $arguments = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
      '-File', ('"' + $clientScript + '"'), '-Exe', ('"' + $missing + '"'),
      '-ExpectedSha256', ('0' * 64), '-ReportDirectory', ('"' + $fixtureRoot + '"'))
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $shell
    $start.Arguments = $arguments -join ' '
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $child = [Diagnostics.Process]::new()
    $child.StartInfo = $start
    $started = $false
    try {
      $started = $child.Start()
      if (!$started) { throw 'Client preflight fixture did not start' }
      if (!$child.WaitForExit(30000)) { throw 'Client preflight fixture exceeded deadline' }
      $code = $child.ExitCode
      if ($null -eq $code -or $code -eq 0) { throw 'Refused client preflight lacks nonzero exit evidence' }
    } finally {
      try {
        if ($started -and !$child.HasExited) {
          $child.Kill()
          if (!$child.WaitForExit(5000)) { throw 'Owned client preflight fixture did not exit' }
        }
      } finally { $child.Dispose() }
    }
    $runs = @(Get-ChildItem -LiteralPath $fixtureRoot -Directory -Force)
    if ($runs.Count -ne $attempt -or
        @($runs | Where-Object { @(Get-ChildItem -LiteralPath $_.FullName -Force).Count -ne 0 }).Count -ne 0 -or
        [IO.File]::ReadAllText($oldReport) -cne $oldEvidence) {
      throw 'Failed client invocation reused or changed prior evidence'
    }
  }
  Write-Host 'Client QA refused-invocation evidence isolation: 2/2 PASS (not client acceptance)'
} finally {
  if ([IO.File]::Exists($oldReport)) { [IO.File]::Delete($oldReport) }
  foreach ($directory in @(Get-ChildItem -LiteralPath $fixtureRoot -Directory -Force)) {
    if (($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $directory.Name -notmatch '^\d{8}T\d{9}Z-[a-f0-9]{32}$') {
      throw 'Refuse unexpected fixture directory cleanup'
    }
    [IO.Directory]::Delete($directory.FullName, $false)
  }
  [IO.Directory]::Delete($fixtureRoot, $false)
}

