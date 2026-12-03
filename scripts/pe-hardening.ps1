function Get-UniqueHexField {
  param([string]$Text, [string]$Label, [int]$MaxDigits)
  $pattern = '(?im)^[ \t]*([0-9a-f]{1,' + $MaxDigits + '})[ \t]+' +
    [regex]::Escape($Label) + '[ \t]*\r?$'
  $matchesFound = [regex]::Matches($Text, $pattern)
  if ($matchesFound.Count -ne 1) { throw "Missing or ambiguous PE field: $Label" }
  return [Convert]::ToUInt64($matchesFound[0].Groups[1].Value, 16)
}

function Assert-CfgEvidence {
  param(
    [Parameter(Mandatory=$true)][AllowEmptyString()][string]$Headers,
    [Parameter(Mandatory=$true)][AllowEmptyString()][string]$LoadConfig
  )
  $dll = Get-UniqueHexField -Text $Headers -Label 'DLL characteristics' -MaxDigits 4
  if (($dll -band 0x4000) -ne 0x4000) { throw 'Missing IMAGE_DLLCHARACTERISTICS_GUARD_CF' }
  $guard = Get-UniqueHexField -Text $LoadConfig -Label 'Guard Flags' -MaxDigits 8
  if (($guard -band 0x500) -ne 0x500) { throw 'Missing CF instrumented or function-table-present flag' }
  $table = Get-UniqueHexField -Text $LoadConfig -Label 'Guard CF function table' -MaxDigits 16
  $count = Get-UniqueHexField -Text $LoadConfig -Label 'Guard CF function count' -MaxDigits 16
  if (!$table -or !$count) { throw 'Empty CFG function table or count' }
  Write-Host ('CFG evidence: DLL characteristics=0x{0:X}; Guard Flags=0x{1:X}; function count={2}' -f $dll, $guard, $count)
}
