function Get-MsvcToolchain {
  param([Parameter(Mandatory=$true)][string]$VcVars)
  if (!(Test-Path -LiteralPath $VcVars -PathType Leaf)) { throw 'Missing selected vcvars64.bat' }
  $paths = @(cmd /d /s /c "call `"$VcVars`" >nul && where cl.exe")
  if ($LASTEXITCODE -ne 0 -or $paths.Count -eq 0) { throw "Cannot identify selected cl.exe: $LASTEXITCODE" }
  $compiler = ([string]$paths[0]).Trim()
  if (!(Test-Path -LiteralPath $compiler -PathType Leaf)) { throw 'Selected cl.exe not found' }
  $toolset = [regex]::Match($compiler, '(?i)\\VC\\Tools\\MSVC\\([0-9.]+)\\bin\\Hostx64\\x64\\cl\.exe$')
  if (!$toolset.Success) { throw "Unexpected x64 compiler path: $compiler" }
  $banner = (cmd /d /s /c "call `"$VcVars`" >nul && cl 2>&1" 2>&1) -join "`n"
  $version = [regex]::Match($banner, 'Version 19\.(\d+)\.\d+ for x64')
  if (!$version.Success) { throw "Unable to identify selected compiler version: $banner" }
  return [pscustomobject]@{
    Path = $compiler
    ToolsetVersion = $toolset.Groups[1].Value
    VersionLine = $version.Value
    Minor = [int]$version.Groups[1].Value
  }
}

function Assert-CompilerBuildLog {
  param([string]$Log, [string]$Compiler, [string]$Standard)
  $commands = [regex]::Matches($Log, '(?im)^[ \t]*(?:\d+>)?[ \t]*"?([A-Z]:\\[^"\r\n]*?\\cl\.exe)"?[ \t]+([^\r\n]+)\r?$')
  if ($commands.Count -lt 2) { throw 'Missing actual compiler commands for application and tests' }
  $applicationSeen = $false
  $testsSeen = $false
  foreach ($command in $commands) {
    if ($command.Groups[1].Value -ne $Compiler) {
      throw "Actual compiler differs from selected compiler: $($command.Groups[1].Value)"
    }
    $modes = [regex]::Matches($command.Groups[2].Value, '(?i)(?:^|\s)/std:([^\s"]+)')
    if ($modes.Count -ne 1 -or $modes[0].Groups[1].Value -ne $Standard) {
      throw "Actual compiler language mode differs from expected $Standard"
    }
    $arguments = $command.Groups[2].Value
    if ($arguments -match '(?i)(?:^|\s)"?(?:src\\)?main\.cpp"?(?=\s|$)') { $applicationSeen = $true }
    if ($arguments -match '(?i)(?:^|\s)"?(?:tests\\)?test_main\.cpp"?(?=\s|$)') { $testsSeen = $true }
  }
  if (!$applicationSeen -or !$testsSeen) { throw 'Missing compiler source evidence for application or tests' }
  Write-Host "Compiler evidence: $($commands.Count) actual commands using $Compiler /std:$Standard"
}
