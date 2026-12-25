# Run the real owned-target D3/D4/C1 tests in a standard local user logon on
# the disposable hosted Windows machine. This is not a Win10/11 client matrix.
param([Parameter(Mandatory=$true)][string]$Runner,
      [Parameter(Mandatory=$true)][string]$Report,
      [string]$App)
$ErrorActionPreference = 'Stop'
$Runner = (Resolve-Path -LiteralPath $Runner).Path
$Report = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Report)
$unique = [guid]::NewGuid().ToString('N').Substring(0,12)
$name = "lpqa$unique"
$root = Join-Path $env:SystemDrive "LockPeekQA-$unique"
$account = $null
$process = $null
$profile = $null
$madeRoot = $false
try {
    New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
    $madeRoot = $true
    # The password is never printed, persisted to files, or passed as a CLI argument.
    $password = ConvertTo-SecureString ("Lp!" + [guid]::NewGuid().ToString('N') + "a9") -AsPlainText -Force
    $account = New-LocalUser -Name $name -Password $password -Description 'Disposable LockPeek native CI test account' -AccountNeverExpires
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    if (!(Get-LocalGroupMember -Group $users | Where-Object SID -eq $account.SID)) {
        Add-LocalGroupMember -Group $users -Member $account
    }
    $admins = Get-LocalGroup -SID 'S-1-5-32-544'
    if (Get-LocalGroupMember -Group $admins | Where-Object SID -eq $account.SID) {
        throw 'Test account must not be a local administrator'
    }
    # Grant this SID read/execute on the private runner directory, not access
    # to the checkout or CI credentials. The account writes only to its own profile.
    $sid = $account.SID.Value
    & icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*${sid}:(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot restrict fixture directory ACL' }
    $exe = Join-Path $root 'LockPeekTests.exe'
    Copy-Item -LiteralPath $Runner -Destination $exe
    # Start-Process with alternate credentials can inherit the elevated
    # runner's inaccessible TEMP/TMP, even when LoadUserProfile is used.
    # The disposable user gets Modify only on its own fixture subdirectory.
    $temp = Join-Path $root 'temp'
    New-Item -ItemType Directory -Path $temp | Out-Null
    & icacls.exe $temp /grant:r "*${sid}:(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot grant owned fixture temp access' }
    $credential = [pscredential]::new("$env:COMPUTERNAME\$name", $password)
    # Start-Process uses a separate interactive logon, no elevated or debug
    # fallback. The native tests themselves must observe the required token.
    $stdout = Join-Path $root 'stdout.txt'
    $stderr = Join-Path $root 'stderr.txt'
    $process = Start-Process -FilePath $exe -ArgumentList '--m4c-ci' -WorkingDirectory $root -Credential $credential -LoadUserProfile -Environment @{ TEMP = $temp; TMP = $temp } -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    if (!$process.WaitForExit(360000)) {
        $process.Kill()
        [void]$process.WaitForExit(5000)
        throw 'Ordinary native tests exceeded the deadline'
    }
    $exitCode = $process.ExitCode
    $output = Get-Content -LiteralPath $stdout
    $errors = Get-Content -LiteralPath $stderr
    @($output; $errors) | Set-Content -LiteralPath $Report -Encoding utf8
    $output | Write-Host
    $errors | Write-Host
    if ($exitCode -ne 0) { throw "Ordinary native tests failed: $exitCode" }
    if ($output -match 'C1 NOT RUN|D3 EXECUTION NOT RUN|D4 OWNED EXECUTION NOT RUN|D3 HOSTED UI NOT RUN|D4 HOSTED UI NOT RUN|^FAIL:') { throw 'Required ordinary execution was skipped or failed' }
    foreach ($marker in @(
        'M4-C C1 context=ordinary-observed; no privilege adjustment',
        'PASS: D3 final file check refuses replaced pathname after successful holder/rights review',
        'PASS: D3 single owned process termination observed on retained reference',
        'PASS: D3 rescan of exact owned file no longer observes terminated instance',
        'PASS: M4-C C1 owned scoped fixture: actual D3 executor refuses denied termination right with holder alive',
        'PASS: D3 native No leaves exact owned holder alive',
        'PASS: D3 native Yes and acknowledgment automatically rescan exact owned file',
        'D3 HOSTED FAILURES: 0',
        'D4 HOSTED FAILURES: 0',
        'PASS: D4 native No fresh scan confirms exact owned holder remains',
        'PASS: D4 native result reports one expected-object closure and owned process remains alive',
        'PASS: D4 native Yes and acknowledgment rescan same File ID with owned process alive and no holder',
        'D4 HOSTED UI FAILURES: 0'
    )) {
        if ($output -notcontains $marker) { throw "Missing required ordinary result: $marker" }
    }
    Write-Host 'Ordinary owned-target D3/D4 backend and native UI PASS (hosted Windows Server; clean Win10/11 client matrix not tested)'
    $process.Dispose()
    $process = $null
    $mappingResourceOut = Join-Path $root 'mapping-resource.txt'
    $mappingResourceErr = Join-Path $root 'mapping-resource-errors.txt'
    $process = Start-Process -FilePath $exe -ArgumentList '--mapping-resource-smoke' -WorkingDirectory $root -Credential $credential -LoadUserProfile -Environment @{ TEMP = $temp; TMP = $temp } -RedirectStandardOutput $mappingResourceOut -RedirectStandardError $mappingResourceErr -PassThru
    if (!$process.WaitForExit(140000)) {
        $process.Kill()
        [void]$process.WaitForExit(5000)
        throw 'Ordinary mapped-view resource smoke exceeded deadline'
    }
    $mappingResourceResults = @(Get-Content -LiteralPath $mappingResourceOut)
    $mappingResourceResults | Write-Host
    $mappingResourceErrors = @(Get-Content -LiteralPath $mappingResourceErr)
    $mappingResourceErrors | Write-Host
    @($mappingResourceResults; $mappingResourceErrors) | Set-Content -LiteralPath ($Report + '.mapping-resource.txt') -Encoding utf8
    if ($process.ExitCode -ne 0 -or $mappingResourceResults -notcontains 'MAPPING RESOURCE FAILURES: 0' -or
        @($mappingResourceResults | Where-Object { $_ -match '^MAPPING RESOURCE sample=\d+ ' }).Count -ne 16 -or
        @($mappingResourceResults | Where-Object { $_ -match '^MAPPING RESOURCE summary iterations=16 ' }).Count -ne 1) {
        throw 'Ordinary mapping resource smoke failed or missing complete evidence'
    }
    $process.Dispose()
    $process = $null
    $d4Out = Join-Path $root 'd4-owned.txt'
    $d4Err = Join-Path $root 'd4-owned-errors.txt'
    $process = Start-Process -FilePath $exe -ArgumentList '--m4d-owned-baseline' -WorkingDirectory $root -Credential $credential -LoadUserProfile -Environment @{ TEMP = $temp; TMP = $temp } -RedirectStandardOutput $d4Out -RedirectStandardError $d4Err -PassThru
    if (!$process.WaitForExit(100000)) {
        $process.Kill()
        [void]$process.WaitForExit(5000)
        throw 'D4 owned baseline exceeded deadline'
    }
    $d4Results = @(Get-Content -LiteralPath $d4Out)
    $d4Results | Write-Host
    Get-Content -LiteralPath $d4Err | Write-Host
    $d4Results | Set-Content -LiteralPath ($Report + '.d4-owned.txt') -Encoding utf8
    $d4Passed = $process.ExitCode -eq 0 -and $d4Results -contains 'D4 OWNED BASELINE FAILURES: 0'
    if (!$d4Passed) { Write-Host 'D4 owned baseline failed; retain failure while running independent diagnostics' }
    if ($App) {
        $appExe = Join-Path $root 'LockPeek.exe'
        Copy-Item -LiteralPath (Resolve-Path -LiteralPath $App).Path -Destination $appExe
        $folder = Join-Path $temp 'folder fixture'
        New-Item -ItemType Directory -Path $folder | Out-Null
        $first = Join-Path $folder 'first file.txt'
        $second = Join-Path $folder 'второй файл.txt'
        $alias = Join-Path $folder 'alias file.txt'
        $missing = Join-Path $folder 'missing file.txt'
        $subfolder = Join-Path $folder 'nested'
        New-Item -ItemType Directory -Path $subfolder | Out-Null
        Set-Content -LiteralPath (Join-Path $subfolder 'excluded.txt') -Value 'not in direct scope'
        Set-Content -LiteralPath $first -Value 'first disposable CLI fixture' -Encoding utf8
        Set-Content -LiteralPath $second -Value 'second disposable CLI fixture' -Encoding utf8
        New-Item -ItemType HardLink -Path $alias -Target $first | Out-Null
        $firstHash = (Get-FileHash -LiteralPath $first).Hash
        $secondHash = (Get-FileHash -LiteralPath $second).Hash
        $cliOut = Join-Path $root 'cli.jsonl'
        $cliErr = Join-Path $root 'cli-errors.txt'
        $process.Dispose()
        $process = $null
        $mappingOut = Join-Path $root 'mapping-cli.jsonl'
        $mappingErr = Join-Path $root 'mapping-cli-errors.txt'
        $arguments = @('--cli-mapping-fixture', ('"' + $appExe + '"'), ('"' + $first + '"'))
        $process = Start-Process -FilePath $exe -ArgumentList $arguments -WorkingDirectory $root -Credential $credential -LoadUserProfile -Environment @{ TEMP = $temp; TMP = $temp } -RedirectStandardOutput $mappingOut -RedirectStandardError $mappingErr -PassThru
        if (!$process.WaitForExit(90000)) {
            $process.Kill()
            [void]$process.WaitForExit(5000)
            throw 'Ordinary mapped-file diagnostic CLI fixture exceeded deadline'
        }
        $mappingLines = @(Get-Content -LiteralPath $mappingOut -Encoding utf8)
        $mappingLines | Write-Host
        $mappingLines | Set-Content -LiteralPath ($Report + '.mapping.jsonl') -Encoding utf8
        Get-Content -LiteralPath $mappingErr | Write-Host
        if ($mappingLines.Count -ne 1 -or $process.ExitCode -notin @(0,1)) {
            throw 'Actual product mapping CLI did not emit one observation'
        }
        $mappingRow = ConvertFrom-Json -InputObject $mappingLines[0]
        $mapping = $mappingRow.mapping_observation
        $mappedOwner = @($mapping.observations | Where-Object { $_.pid -eq $process.Id -and $_.creation -and $_.data_regions -gt 0 -and $_.image_regions -eq 0 -and $_.process_basename -ceq 'LockPeekTests.exe' })
        if ($mappingRow.schema -ne 1 -or $mappingRow.path -cne $first -or
            !$mappingRow.target_identity_known -or $mappingRow.lock_release_guaranteed -ne $false -or
            !$mapping -or $mapping.match -cne 'exact_native_path_heuristic' -or
            $mapping.action_authority -ne $false -or $mapping.win32_error -ne 0 -or
            $mappedOwner.Count -ne 1 -or
            @($mappingRow.holders | Where-Object { $_.pid -eq $process.Id }).Count -ne 0 -or
            (($process.ExitCode -eq 1) -ne [bool]$mappingRow.incomplete) -or
            (Get-FileHash -LiteralPath $first).Hash -cne $firstHash) {
            throw 'Actual ordinary mapped-file CLI evidence, separation or content check failed'
        }
        Write-Host 'PASS: actual ordinary product mapping CLI reports retained data view separately from holders'
        $process.Dispose()
        $process = $null
        $arguments = @('--cli-owned-fixture', ('"' + $appExe + '"'), ('"' + $first + '"'),
            ('"' + $second + '"'), ('"' + $alias + '"'), ('"' + $missing + '"'))
        $process = Start-Process -FilePath $exe -ArgumentList $arguments -WorkingDirectory $root -Credential $credential -LoadUserProfile -Environment @{ TEMP = $temp; TMP = $temp } -RedirectStandardOutput $cliOut -RedirectStandardError $cliErr -PassThru
        if (!$process.WaitForExit(240000)) {
            $process.Kill()
            [void]$process.WaitForExit(5000)
            throw 'Ordinary diagnostic CLI fixture exceeded deadline'
        }
        $routing = @(Get-Content -LiteralPath $cliErr)
        $routing | Write-Host
        $routing | Set-Content -LiteralPath ($Report + '.group-routing.txt') -Encoding utf8
        if ($process.ExitCode -ne 1) { throw "Expected incomplete diagnostic CLI exit 1, got $($process.ExitCode)" }
        $holderLine = @($routing | Where-Object { $_ -match '^GROUP_SECOND_HOLDER=\d+$' })
        if ($holderLine.Count -ne 1 -or $routing -notcontains 'GROUP_MIXED_FALLBACK=PASS' -or
            $routing -notcontains 'GROUP_PROGRESS_INTERRUPTION=PASS') {
            throw 'Grouped diagnostic owned-holder/fallback fixture failed'
        }
        $secondPid = [uint32]($holderLine[0].Split('=')[1])
        $rows = @(Get-Content -LiteralPath $cliOut -Encoding utf8 | ForEach-Object { ConvertFrom-Json -InputObject $_ })
        if ($rows.Count -ne 4) { throw 'Diagnostic CLI did not report every requested file' }
        $expectedPaths = @($first,$second,$alias,$missing)
        for ($i=0; $i -lt 4; $i++) {
            if ($rows[$i].schema -ne 1 -or $rows[$i].index -ne $i -or
                $rows[$i].path -cne $expectedPaths[$i] -or $rows[$i].lock_release_guaranteed -ne $false) {
                throw "Diagnostic CLI invalid schema/path/uncertainty at index $i"
            }
        }
        for ($i=0; $i -lt 3; $i++) {
            if (!$rows[$i].target_identity_known -or !$rows[$i].file_id -or
                !(@($rows[$i].holders | Where-Object { $_.pid -eq $process.Id -and $_.match -eq 'file_id' }).Count)) {
                throw "Diagnostic CLI missing actual owned holder at index $i"
            }
        }
        for ($i=0; $i -lt 3; $i++) {
            if (!$rows[$i].shared_snapshot -or $rows[$i].group_target_count -ne 3 -or
                $rows[$i].group_snapshot_count -ne 2) {
                throw "Expected one shared inspection/confirmation pair for three files at index $i"
            }
        }
        if (@($rows[0].holders | Where-Object { $_.pid -eq $secondPid }).Count -or
            @($rows[2].holders | Where-Object { $_.pid -eq $secondPid }).Count -or
            !(@($rows[1].holders | Where-Object { $_.pid -eq $secondPid -and $_.match -eq 'file_id' }).Count)) {
            throw 'Shared scan attributed the distinct owned holder to an unrelated file'
        }
        if ($rows[3].shared_snapshot -or $rows[3].group_target_count -ne 0) {
            throw 'Individual missing-file observation falsely claims grouped evidence'
        }
        if ($rows[0].file_id -eq $rows[1].file_id -or $rows[0].volume -ne $rows[2].volume -or
            $rows[0].file_id -ne $rows[2].file_id -or $null -eq $rows[2].duplicate_of -or $rows[2].duplicate_of -ne 0) {
            throw 'Diagnostic CLI file identity/alias distinction failed'
        }
        if ($rows[3].status -ne 'error' -or !$rows[3].incomplete -or $rows[3].target_identity_known) {
            throw 'Diagnostic CLI missing-file result failed closed'
        }
        if ((Get-FileHash -LiteralPath $first).Hash -ne $firstHash -or
            (Get-FileHash -LiteralPath $second).Hash -ne $secondHash -or (Test-Path -LiteralPath $missing)) {
            throw 'Diagnostic CLI changed fixture files'
        }
        Write-Host 'PASS: actual ordinary diagnostic CLI shares snapshots without cross-file holder attribution; mixed fallback, alias and missing file are correct without mutation'
        $rows | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath ($Report + '.cli.json') -Encoding utf8
        # The production command parser must refuse option-like inputs before
        # creating a worker, emitting results or opening any GUI.
        $process.Dispose()
        $process = $null
        $invalidOut = Join-Path $root 'cli-invalid.txt'
        $invalidErr = Join-Path $root 'cli-invalid-errors.txt'
        $process = Start-Process -FilePath $appExe -ArgumentList @('--diagnose','--force') -WorkingDirectory $root -Credential $credential -LoadUserProfile -Environment @{ TEMP = $temp; TMP = $temp } -RedirectStandardOutput $invalidOut -RedirectStandardError $invalidErr -PassThru
        if (!$process.WaitForExit(10000)) {
            $process.Kill()
            [void]$process.WaitForExit(5000)
            throw 'Invalid diagnostic command did not exit promptly'
        }
        if ($process.ExitCode -ne 2 -or (Get-Item -LiteralPath $invalidOut).Length -ne 0) {
            throw 'Diagnostic CLI did not reject option-like path'
        }
        Write-Host 'PASS: actual ordinary diagnostic CLI rejects action-like argument without observations'
        $process.Dispose()
        $process = $null
        $waitOut = Join-Path $root 'wait.jsonl'
        $waitErr = Join-Path $root 'wait-errors.txt'
        $arguments = @('--cli-wait-fixture', ('"' + $appExe + '"'), ('"' + $first + '"'),
            ('"' + $second + '"'), '30')
        $process = Start-Process -FilePath $exe -ArgumentList $arguments -WorkingDirectory $root -Credential $credential -LoadUserProfile -Environment @{ TEMP = $temp; TMP = $temp } -RedirectStandardOutput $waitOut -RedirectStandardError $waitErr -PassThru
        if (!$process.WaitForExit(50000)) {
            $process.Kill()
            [void]$process.WaitForExit(5000)
            throw 'Ordinary wait CLI fixture exceeded teardown deadline'
        }
        $waitRows = @(Get-Content -LiteralPath $waitOut -Encoding utf8 | ForEach-Object { ConvertFrom-Json -InputObject $_ })
        if ($process.ExitCode -ne 1 -or $waitRows.Count -ne 1 -or $waitRows[0].schema -ne 1 -or
            $waitRows[0].kind -ne 'wait' -or $waitRows[0].path -cne $first -or
            $waitRows[0].wait_status -ne 'deadline' -or $waitRows[0].wait_limit_ms -ne 30000 -or
            $waitRows[0].wait_elapsed_ms -lt 30000 -or !$waitRows[0].timed_out -or
            !$waitRows[0].previous_matches_observed -or $waitRows[0].scan_attempts -lt 2 -or
            !$waitRows[0].pinned_file_id -or $null -eq $waitRows[0].pinned_volume -or
            !$waitRows[0].incomplete -or $waitRows[0].lock_release_guaranteed -ne $false -or
            !$waitRows[0].holders_omitted_due_to_interruption -or @($waitRows[0].holders).Count -ne 0 -or
            (Get-FileHash -LiteralPath $first).Hash -ne $firstHash -or
            (Get-FileHash -LiteralPath $second).Hash -ne $secondHash) {
            throw 'Ordinary wait CLI deadline/uncertainty/nonmutation fixture failed'
        }
        Write-Host 'PASS: actual ordinary wait CLI honors explicit deadline with a retained owned file holder and unchanged files'
        $waitRows | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath ($Report + '.wait.json') -Encoding utf8
        $process.Dispose()
        $process = $null
        $folderOut = Join-Path $root 'folder.jsonl'
        $folderErr = Join-Path $root 'folder-errors.txt'
        $arguments = @('--cli-folder-fixture', ('"' + $appExe + '"'), ('"' + $first + '"'),
            ('"' + $second + '"'), ('"' + $folder + '"'))
        $process = Start-Process -FilePath $exe -ArgumentList $arguments -WorkingDirectory $root -Credential $credential -LoadUserProfile -Environment @{ TEMP = $temp; TMP = $temp } -RedirectStandardOutput $folderOut -RedirectStandardError $folderErr -PassThru
        if (!$process.WaitForExit(170000)) {
            $process.Kill()
            [void]$process.WaitForExit(5000)
            throw 'Ordinary folder diagnostic CLI fixture exceeded deadline'
        }
        if ($process.ExitCode -notin @(0,1)) { throw "Folder diagnostic CLI failed: $($process.ExitCode)" }
        $folderRows = @(Get-Content -LiteralPath $folderOut -Encoding utf8 | ForEach-Object { ConvertFrom-Json -InputObject $_ })
        if ($folderRows.Count -ne 4 -or $folderRows[0].kind -ne 'folder' -or
            $folderRows[0].path -cne $folder -or $folderRows[0].enumeration_incomplete -ne $false -or
            $folderRows[0].files_selected -ne 3 -or $folderRows[0].subdirectories_excluded -ne 1 -or
            $folderRows[0].recursive -ne $false -or $folderRows[0].directory_handles_inspected -ne $false) {
            throw 'Folder diagnostic scope/summary invalid'
        }
        $children = @($folderRows | Select-Object -Skip 1)
        foreach ($expected in @($first,$second,$alias)) {
            $entry = @($children | Where-Object { $_.path -ceq $expected })
            if ($entry.Count -ne 1 -or !$entry[0].target_identity_known -or
                !(@($entry[0].holders | Where-Object { $_.pid -eq $process.Id -and $_.match -eq 'file_id' }).Count)) {
                throw "Folder diagnostic missing enumerated owned file: $expected"
            }
        }
        $duplicates = @($children | Where-Object { $null -ne $_.duplicate_of })
        if ($duplicates.Count -ne 1 -or (Get-FileHash -LiteralPath $first).Hash -ne $firstHash -or
            (Get-FileHash -LiteralPath $second).Hash -ne $secondHash) {
            throw 'Folder diagnostic identity alias or nonmutation failed'
        }
        Write-Host 'PASS: actual ordinary folder CLI enumerates direct children, excludes nested scope and identifies held files/alias'
        $folderRows | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath ($Report + '.folder.json') -Encoding utf8
        $limitedFolder = Join-Path $temp 'bounded enumeration'
        $emptyFolder = Join-Path $temp 'empty enumeration'
        $missingFolder = Join-Path $temp 'missing enumeration'
        New-Item -ItemType Directory -Path $limitedFolder,$emptyFolder | Out-Null
        for ($i=0; $i -lt 15; $i++) {
            Set-Content -LiteralPath (Join-Path $limitedFolder "file-$i.txt") -Value 'owned bound fixture'
        }
        $process.Dispose()
        $process = $null
        $enumerationOut = Join-Path $root 'enumeration.txt'
        $enumerationErr = Join-Path $root 'enumeration-errors.txt'
        $arguments = @('--folder-enumeration-fixture', ('"' + $limitedFolder + '"'),
            ('"' + $emptyFolder + '"'), ('"' + $missingFolder + '"'))
        $process = Start-Process -FilePath $exe -ArgumentList $arguments -WorkingDirectory $root -Credential $credential -LoadUserProfile -Environment @{ TEMP = $temp; TMP = $temp } -RedirectStandardOutput $enumerationOut -RedirectStandardError $enumerationErr -PassThru
        if (!$process.WaitForExit(45000)) {
            $process.Kill()
            [void]$process.WaitForExit(5000)
            throw 'Folder enumeration boundary fixture exceeded deadline'
        }
        $enumeration = Get-Content -LiteralPath $enumerationOut
        $enumeration | Write-Host
        if ($process.ExitCode -ne 0 -or $enumeration -notcontains 'FOLDER ENUMERATION FAILURES: 0') {
            throw 'Actual ordinary folder enumeration boundary fixture failed'
        }
        $process.Dispose()
        $process = $null
        $batchOut = Join-Path $root 'batch-gui.txt'
        $batchErr = Join-Path $root 'batch-gui-errors.txt'
        $arguments = @('--batch-gui-fixture', ('"' + $appExe + '"'), ('"' + $first + '"'), ('"' + $second + '"'))
        $process = Start-Process -FilePath $exe -ArgumentList $arguments -WorkingDirectory $root -Credential $credential -LoadUserProfile -Environment @{ TEMP = $temp; TMP = $temp } -RedirectStandardOutput $batchOut -RedirectStandardError $batchErr -PassThru
        if (!$process.WaitForExit(210000)) {
            $process.Kill()
            [void]$process.WaitForExit(5000)
            throw 'Ordinary batch GUI fixture exceeded deadline'
        }
        $batch = Get-Content -LiteralPath $batchOut
        $batch | Write-Host
        if ($process.ExitCode -ne 0 -or $batch -notcontains 'BATCH GUI FAILURES: 0' -or
            (Get-FileHash -LiteralPath $first).Hash -ne $firstHash -or
            (Get-FileHash -LiteralPath $second).Hash -ne $secondHash) {
            throw 'Actual ordinary batch GUI fixture failed or changed files'
        }
        $process.Dispose()
        $process = $null
        $folderGuiOut = Join-Path $root 'folder-gui.txt'
        $folderGuiErr = Join-Path $root 'folder-gui-errors.txt'
        $arguments = @('--folder-gui-fixture', ('"' + $appExe + '"'), ('"' + $first + '"'),
            ('"' + $second + '"'), ('"' + $alias + '"'), ('"' + $folder + '"'))
        $process = Start-Process -FilePath $exe -ArgumentList $arguments -WorkingDirectory $root -Credential $credential -LoadUserProfile -Environment @{ TEMP = $temp; TMP = $temp } -RedirectStandardOutput $folderGuiOut -RedirectStandardError $folderGuiErr -PassThru
        if (!$process.WaitForExit(170000)) {
            $process.Kill()
            [void]$process.WaitForExit(5000)
            throw 'Ordinary folder GUI fixture exceeded deadline'
        }
        $folderGui = Get-Content -LiteralPath $folderGuiOut
        $folderGui | Write-Host
        if ($process.ExitCode -ne 0 -or $folderGui -notcontains 'FOLDER GUI FAILURES: 0' -or
            (Get-FileHash -LiteralPath $first).Hash -ne $firstHash -or
            (Get-FileHash -LiteralPath $second).Hash -ne $secondHash) {
            throw 'Actual ordinary folder GUI fixture failed or changed files'
        }
        $process.Dispose()
        $process = $null
        $menuOut = Join-Path $root 'menu-stdout.txt'
        $menuErr = Join-Path $root 'menu-stderr.txt'
        $arguments = @('--explorer-menu-fixture', ('"' + $appExe + '"'))
        $process = Start-Process -FilePath $exe -ArgumentList $arguments -WorkingDirectory $root -Credential $credential -LoadUserProfile -Environment @{ TEMP = $temp; TMP = $temp } -RedirectStandardOutput $menuOut -RedirectStandardError $menuErr -PassThru
        if (!$process.WaitForExit(90000)) {
            $process.Kill()
            [void]$process.WaitForExit(5000)
            throw 'Ordinary Explorer menu fixture exceeded deadline'
        }
        $menuResults = @(Get-Content -LiteralPath $menuOut)
        $menuResults | Write-Host
        Get-Content -LiteralPath $menuErr | Write-Host
        $menuResults | Set-Content -LiteralPath ($Report + '.menu.txt') -Encoding utf8
        $menuPassed = $process.ExitCode -eq 0 -and $menuResults -contains 'EXPLORER MENU FAILURES: 0'
        if (!$menuPassed) { Write-Host 'Explorer menu fixture failed; retain failure while running independent benchmark' }
        # Exercise the optional benchmark on the exact built application,
        # in the existing disposable ordinary account. No performance gate.
        $process.Dispose()
        $process = $null
        $benchmarkScript = Join-Path $root 'benchmark-diagnostics.ps1'
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'benchmark-diagnostics.ps1') -Destination $benchmarkScript
        $benchmarkReport = Join-Path $temp 'benchmark-smoke.json'
        $benchmarkOut = Join-Path $root 'benchmark-stdout.txt'
        $benchmarkErr = Join-Path $root 'benchmark-stderr.txt'
        $appHash = (Get-FileHash -LiteralPath $appExe -Algorithm SHA256).Hash
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $arguments = @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',
            ('"' + $benchmarkScript + '"'),'-Exe',('"' + $appExe + '"'),'-ExpectedSha256',$appHash,
            '-Rounds','1','-FileCounts','3','-ReportPath',('"' + $benchmarkReport + '"'))
        # The parent runs pwsh; its inherited module search path is not a
        # usable Windows PowerShell 5.1 module path for the alternate user.
        # Restrict this fixture to the inbox modules of the chosen host.
        $systemModules = Join-Path (Split-Path -Parent $powershell) 'Modules'
        if (!(Test-Path -LiteralPath (Join-Path $systemModules 'Microsoft.PowerShell.Utility'))) {
            throw 'Windows PowerShell system modules unavailable'
        }
        $process = Start-Process -FilePath $powershell -ArgumentList $arguments -WorkingDirectory $root -Credential $credential -LoadUserProfile -Environment @{ TEMP = $temp; TMP = $temp; PSModulePath = $systemModules } -RedirectStandardOutput $benchmarkOut -RedirectStandardError $benchmarkErr -PassThru
        if (!$process.WaitForExit(180000)) {
            $process.Kill()
            [void]$process.WaitForExit(5000)
            throw 'Ordinary benchmark smoke exceeded fixture deadline'
        }
        Get-Content -LiteralPath $benchmarkOut | Write-Host
        Get-Content -LiteralPath $benchmarkErr | Write-Host
        if ($process.ExitCode -ne 0 -or !(Test-Path -LiteralPath $benchmarkReport)) {
            throw 'Ordinary benchmark smoke failed'
        }
        $benchmark = Get-Content -LiteralPath $benchmarkReport -Raw -Encoding utf8 | ConvertFrom-Json
        if ($benchmark.exe_sha256 -ine $appHash -or $benchmark.host_kind -ne 'server' -or
            $benchmark.rounds -ne 1 -or @($benchmark.summary).Count -ne 1 -or
            $benchmark.summary[0].file_count -ne 3 -or $benchmark.summary[0].reported_shared_snapshots -ne 2 -or
            $benchmark.summary[0].comparison_scope -cne 'End-to-end workflows; single-file mapping coverage may differ from handle-only grouped/folder coverage' -or
            @($benchmark.samples).Count -ne 2) {
            throw 'Ordinary benchmark smoke report provenance or scope mismatch'
        }
        Copy-Item -LiteralPath $benchmarkReport -Destination ($Report + '.benchmark.json')
        Write-Host 'PASS: actual ordinary benchmark records same-binary three-file comparison'
        if (!$menuPassed) { throw 'Actual ordinary Explorer menu fixture failed' }
        $process.Dispose()
        $process = $null
        $waitScript = Join-Path $root 'test-wait-transitions.ps1'
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'test-wait-transitions.ps1') -Destination $waitScript
        $transitionOut = Join-Path $root 'wait-transitions.txt'
        $transitionErr = Join-Path $root 'wait-transitions-errors.txt'
        $arguments = @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',
            ('"' + $waitScript + '"'),'-Exe',('"' + $appExe + '"'),'-ExpectedSha256',$appHash)
        $process = Start-Process -FilePath $powershell -ArgumentList $arguments -WorkingDirectory $root -Credential $credential -LoadUserProfile -Environment @{ TEMP = $temp; TMP = $temp; PSModulePath = $systemModules } -RedirectStandardOutput $transitionOut -RedirectStandardError $transitionErr -PassThru
        if (!$process.WaitForExit(100000)) {
            $process.Kill()
            [void]$process.WaitForExit(5000)
            throw 'Ordinary wait transition fixture exceeded deadline'
        }
        $transitionResults = @(Get-Content -LiteralPath $transitionOut -Encoding utf8)
        $transitionResults | Write-Host
        Get-Content -LiteralPath $transitionErr | Write-Host
        $transitionResults | Set-Content -LiteralPath ($Report + '.wait-transitions.txt') -Encoding utf8
        if ($process.ExitCode -ne 0 -or $transitionResults -notcontains 'WAIT TRANSITION FAILURES: 0') {
            throw 'Actual ordinary wait transition fixture failed'
        }
    }
    if (!$d4Passed) { throw 'D4 owned baseline did not qualify' }
} finally {
    if ($process) {
        if (!$process.HasExited) { $process.Kill(); [void]$process.WaitForExit(5000) }
        $process.Dispose()
    }
    if ($account) {
        $profile = Get-CimInstance Win32_UserProfile -Filter "SID='$($account.SID.Value)'" -ErrorAction SilentlyContinue
        Remove-LocalUser -SID $account.SID
        if ($profile -and !$profile.Loaded) { $profile | Remove-CimInstance -ErrorAction SilentlyContinue }
    }
    if ($madeRoot) { Remove-Item -LiteralPath $root -Recurse -Force }
}
