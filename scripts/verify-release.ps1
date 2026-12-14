param(
  [Parameter(Mandatory=$true)][string]$Exe,
  [Parameter(Mandatory=$true)][string]$ReportDirectory,
  [Parameter(Mandatory=$true)][string]$VcVars,
  [Parameter(Mandatory=$true)][string]$BuildLog,
  [switch]$AllowProvisionalToolchain
)
$ErrorActionPreference='Stop'
New-Item -Force -ItemType Directory $ReportDirectory | Out-Null
if (!(Test-Path -LiteralPath $Exe)) { throw "Missing EXE: $Exe" }
$File=Get-Item -LiteralPath $Exe
$Bytes=$File.Length
$Hash=(Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash
$LicensePath=Join-Path (Split-Path -Parent $PSScriptRoot) 'LICENSE'
$ManifestPath=Join-Path (Split-Path -Parent $PSScriptRoot) 'src/app.manifest'
if (!('LockPeekLicenseResourceVerifier' -as [type])) {
  Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
public static class LockPeekLicenseResourceVerifier {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    private static extern IntPtr LoadLibraryExW(string path, IntPtr reserved, uint flags);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool FreeLibrary(IntPtr module);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    private static extern IntPtr FindResourceW(IntPtr module, IntPtr name, IntPtr type);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern uint SizeofResource(IntPtr module, IntPtr resource);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern IntPtr LoadResource(IntPtr module, IntPtr resource);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LockResource(IntPtr loaded);
    public static void Verify(string executable, string source, int id, int type, string label) {
        byte[] expected = File.ReadAllBytes(source);
        if (expected.Length == 0 || expected.Length > 65536)
            throw new InvalidDataException("Invalid " + label + " length");
        IntPtr module = LoadLibraryExW(executable, IntPtr.Zero, 0x22);
        if (module == IntPtr.Zero) throw new InvalidDataException("Cannot map EXE as data");
        try {
            IntPtr resource = FindResourceW(module, new IntPtr(id), new IntPtr(type));
            if (resource == IntPtr.Zero || SizeofResource(module, resource) != expected.Length)
                throw new InvalidDataException(label + " resource missing or incorrect length");
            IntPtr loaded = LoadResource(module, resource);
            IntPtr data = loaded == IntPtr.Zero ? IntPtr.Zero : LockResource(loaded);
            if (data == IntPtr.Zero) throw new InvalidDataException("Cannot read " + label + " resource");
            byte[] actual = new byte[expected.Length];
            Marshal.Copy(data, actual, 0, actual.Length);
            for (int i = 0; i < actual.Length; ++i)
                if (actual[i] != expected[i]) throw new InvalidDataException(label + " resource mismatch");
        } finally { FreeLibrary(module); }
    }
}
'@
}
[LockPeekLicenseResourceVerifier]::Verify($File.FullName, $LicensePath, 401, 10, 'License')
Write-Host 'PASS: embedded license equals exact source LICENSE bytes'
[LockPeekLicenseResourceVerifier]::Verify($File.FullName, $ManifestPath, 1, 24, 'Manifest')
Write-Host 'PASS: embedded application manifest equals exact source bytes'
. (Join-Path $PSScriptRoot 'msvc-toolchain.ps1')
$Selected=Get-MsvcToolchain -VcVars $VcVars
$Minor=$Selected.Minor
$Provisional=$Minor -eq 51 -and $AllowProvisionalToolchain
if ($Minor -lt 52 -and !$Provisional) { throw "Stable MSVC 14.52+ is required for release, got 19.$Minor" }
if ($Provisional) { Write-Warning 'PROVISIONAL: compiler uses C++23 preview; this is not a release-qualified build.' }
$Standard=if ($Provisional) { 'c++23preview' } else { 'c++23' }
Assert-CompilerBuildLog -Log (Get-Content -LiteralPath $BuildLog -Raw) -Compiler $Selected.Path -Standard $Standard
$Dependencies=(cmd /d /s /c "call `"$VcVars`" >nul && dumpbin /dependents `"$Exe`"") -join "`n"
if ($LASTEXITCODE -ne 0) { throw "dumpbin /dependents failed: $LASTEXITCODE" }
$Headers=(cmd /d /s /c "call `"$VcVars`" >nul && dumpbin /headers `"$Exe`"") -join "`n"
if ($LASTEXITCODE -ne 0) { throw "dumpbin /headers failed: $LASTEXITCODE" }
$LoadConfig=(cmd /d /s /c "call `"$VcVars`" >nul && dumpbin /loadconfig `"$Exe`"") -join "`n"
if ($LASTEXITCODE -ne 0) { throw "dumpbin /loadconfig failed: $LASTEXITCODE" }
$Dependencies | Out-File -Encoding utf8 (Join-Path $ReportDirectory 'dependents.txt')
$Headers | Out-File -Encoding utf8 (Join-Path $ReportDirectory 'headers.txt')
$LoadConfig | Out-File -Encoding utf8 (Join-Path $ReportDirectory 'loadconfig.txt')
foreach ($name in @('vcruntime140.dll','vcruntime140_1.dll','msvcp140.dll','ucrtbase.dll','hostfxr.dll','hostpolicy.dll','coreclr.dll')) {
  if ($Dependencies -match [regex]::Escape($name)) { throw "Dynamic runtime dependency: $name" }
}
$Allowed=@('KERNEL32.DLL','USER32.DLL','GDI32.DLL','COMCTL32.DLL','COMDLG32.DLL','SHELL32.DLL','ADVAPI32.DLL','OLE32.DLL','OLEAUT32.DLL','SHLWAPI.DLL','NTDLL.DLL','IMM32.DLL','API-MS-WIN-CORE-SYNCH-L1-2-0.DLL')
$ImportLines=[regex]::Matches($Dependencies, '(?im)^\s*([A-Za-z0-9_.-]+\.dll)\s*$')
foreach ($entry in $ImportLines) {
  $name=$entry.Groups[1].Value.ToUpperInvariant()
  if ($Allowed -notcontains $name) { throw "Unexpected imported DLL: $name" }
}
if ($ImportLines.Count -eq 0) { throw 'No PE import entries parsed' }
foreach ($flag in @('Dynamic base','NX compatible','High Entropy Virtual Addresses')) {
  if ($Headers -notmatch [regex]::Escape($flag)) { throw "Missing PE hardening flag: $flag" }
}
if ($Headers -notmatch 'machine \(x64\)') { throw 'PE architecture is not x64' }
. (Join-Path $PSScriptRoot 'pe-hardening.ps1')
try {
  Assert-CfgEvidence -Headers $Headers -LoadConfig $LoadConfig
} catch {
  Write-Host $Headers
  Write-Host $LoadConfig
  throw
}
$CompilerLine=$Selected.VersionLine
$Metadata=@(
  'LockPeek.exe',
  "Size: $Bytes bytes",
  'Architecture: x64',
  "Compiler: $CompilerLine",
  "Compiler path: $($Selected.Path)",
  "MSVC toolset: $($Selected.ToolsetVersion)",
  ($(if ($Provisional) { 'Language: C++23 preview (/std:c++23preview), NOT RELEASE-QUALIFIED' } else { 'Language: C++23 (/std:c++23)' })),
  'CRT: static (/MT; dynamically imported VC++ CRT blocked)',
  "SHA256: $Hash"
)
$Metadata | Out-File -Encoding utf8 (Join-Path $ReportDirectory 'build-info.txt')
Write-Host ($Metadata -join "`n")
if ($Bytes -gt 512000) { Write-Warning 'EXE exceeds the preliminary 500 KiB goal; investigate sections and imports.' }
