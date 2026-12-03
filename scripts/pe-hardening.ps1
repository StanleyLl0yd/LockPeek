function Assert-CfgEvidence {
  param(
    [Parameter(Mandatory=$true)][AllowEmptyString()][string]$Headers,
    [Parameter(Mandatory=$true)][AllowEmptyString()][string]$LoadConfig
  )
  if ($Headers -notmatch '(?m)^[ \t]*Guard[ \t]*\r?$') {
    throw 'Missing CFG characteristic in PE headers'
  }
  foreach ($flag in @('CF Instrumented', 'FID table present')) {
    if ($LoadConfig -notmatch ('(?m)^[ \t]*' + [regex]::Escape($flag) + '[ \t]*\r?$')) {
      throw "Missing CFG load-config flag: $flag"
    }
  }
}
