param(
    [Parameter(Mandatory=$true)][string]$VcVars,
    [Parameter(Mandatory=$true)][string]$MSBuild,
    [Parameter(Mandatory=$true)][string]$Toolset
)
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    . ./scripts/msvc-toolchain.ps1
    $selected = Get-MsvcToolchain -VcVars $VcVars
    if ($selected.Minor -lt 52 -or $selected.ToolsetVersion -ne $Toolset) {
        throw 'Assurance requires the same stable C++23 toolset as qualification'
    }
    if (!(Test-Path -LiteralPath $MSBuild -PathType Leaf)) { throw 'MSBuild missing' }
    $normal = @('x64/Release/LockPeek.exe','x64/Release/LockPeekTests.exe')
    $hashes = @($normal | ForEach-Object { (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash })
    New-Item -ItemType Directory -Force '.artifacts' | Out-Null
    $failures = [System.Collections.Generic.List[string]]::new()
    function Invoke-AssuranceBuild([string]$Project, [string]$Mode, [string]$Flag, [string]$Log) {
        cmd /d /s /c "call `"$VcVars`" >nul && `"$MSBuild`" $Project /m /t:Rebuild /p:Configuration=Release /p:Platform=x64 /p:PreferredToolArchitecture=x64 /p:UsePreviewCxx23=false /p:VCToolsVersion=$Toolset /p:LockPeekAssurance=$Mode /v:normal" |
            Tee-Object -FilePath $Log | Write-Host
        if ($LASTEXITCODE -ne 0) { throw "$Mode build failed: $LASTEXITCODE" }
        $logText = Get-Content -LiteralPath $Log -Raw
        $commands = [regex]::Matches($logText, '(?im)^[ \t]*(?:\d+>)?[ \t]*"?([A-Z]:\\[^"\r\n]*?\\cl\.exe)"?[ \t]+([^\r\n]+)\r?$')
        if (!$commands.Count) { throw "$Mode actual compiler commands missing" }
        $covered = @($commands | Where-Object {
            $_.Groups[1].Value -eq $selected.Path -and
            $_.Groups[2].Value -match '(?i)(?:^|\s)/std:c\+\+23(?=\s|$)' -and
            $_.Groups[2].Value -match $Flag
        })
        if (!$covered.Count) { throw "$Mode actual compiler flag missing" }
        if ($Mode -eq 'Analyze') {
            if ($covered.Count -ne $commands.Count) { throw 'Static analysis omitted a compiler command' }
            foreach ($command in $covered) {
                if ($command.Groups[2].Value -notmatch '(?i)(?:^|\s)/WX(?=\s|$)' -or
                    $command.Groups[2].Value -notmatch '(?i)(?:^|\s)/analyze:WX-(?=\s|$)') {
                    throw 'Analyze requires ordinary compiler /WX and full analysis warning collection'
                }
            }
            if ($logText -match '(?im)\bwarning\s+(?:C|D|LNK|MSB)\d{4,5}\b') {
                throw 'Compiler/analysis warnings require disposition'
            }
        } else {
            $testCommands = @($commands | Where-Object {
                $_.Groups[2].Value -notmatch '(?i)(?:^|[\\\s"])mapping_fixture\.cpp(?=[\s"]|$)'
            })
            if (!$testCommands.Count -or $testCommands.Count -ne $covered.Count) {
                throw 'AddressSanitizer omitted a QA compiler command'
            }
            foreach ($source in @('test_main.cpp','ipc_mutation_tests.cpp','scanner.cpp','mapping_scan.cpp','mapping_coverage.cpp')) {
                if (!($covered | Where-Object { $_.Groups[2].Value -match [regex]::Escape($source) })) {
                    throw "AddressSanitizer compiler evidence missing for $source"
                }
            }
        }
        Write-Host "$Mode actual stable compiler flag verification PASS"
    }
    try {
        Invoke-AssuranceBuild 'LockPeek.sln' 'Analyze' '(?i)(?:^|\s)/analyze(?=\s|$)' '.artifacts/assurance-analyze.txt'
    } catch { $failures.Add($_.Exception.Message); Write-Warning $_ }
    try {
        Invoke-AssuranceBuild 'LockPeekTests.vcxproj' 'Address' '(?i)(?:^|\s)/fsanitize=address(?=\s|$)' '.artifacts/assurance-address-build.txt'
        $runner = (Resolve-Path 'x64/Assurance/Address/LockPeekTests.exe').Path
        $prior = $env:ASAN_OPTIONS
        try {
            $env:ASAN_OPTIONS = 'halt_on_error=1'
            cmd /d /s /c "call `"$VcVars`" >nul && `"$runner`" --ipc-mutations 2>&1" |
                Tee-Object -FilePath '.artifacts/assurance-address-tests.txt' | Write-Host
            if ($LASTEXITCODE -ne 0) { throw "AddressSanitizer mutation test failed: $LASTEXITCODE" }
            $log = Get-Content -LiteralPath '.artifacts/assurance-address-tests.txt' -Raw
            if ($log -notmatch '(?m)^IPC MUTATION FAILURES: 0\r?$' -or
                $log -match 'ERROR: AddressSanitizer|AddressSanitizer:DEADLYSIGNAL') {
                throw 'AddressSanitizer mutation evidence missing or failed'
            }
        } finally { $env:ASAN_OPTIONS = $prior }
    } catch { $failures.Add($_.Exception.Message); Write-Warning $_ }
    for ($i=0; $i -lt $normal.Count; $i++) {
        if ((Get-FileHash -LiteralPath $normal[$i] -Algorithm SHA256).Hash -ne $hashes[$i]) {
            $failures.Add("Normal qualification binary changed: $($normal[$i])")
        }
    }
    if ($failures.Count) { throw ($failures -join '; ') }
    Write-Host 'Stable static analysis and isolated AddressSanitizer IPC mutations PASS; normal binaries unchanged'
} finally { Pop-Location }
