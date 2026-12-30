<#
.SYNOPSIS
    Look for AppLocker bypasses on a machine that received the Applocker-Enabled GPO.

.DESCRIPTION
    Read-only. Run in an elevated PowerShell on a reference workstation or PAW, after gpupdate.
      1. Every risky Microsoft binary found on disk must be denied to Everyone.
      2. Every folder of Windows / Program Files that standard users can write to must be
         excluded from the Exe and Dll rules.
    No output in a section means nothing was found by this check. It does not cover alternate
    data streams, writable files, or what an allowed program can do once started.

.EXAMPLE
    .\Tests\Find-AppLockerBypass.ps1
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param()

$policy = Get-AppLockerPolicy -Effective
$xml    = [xml](Get-AppLockerPolicy -Effective -Xml)
$roots  = @($env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }

# Names taken from the publisher exceptions of the effective policy
$names = @($xml.SelectNodes("//RuleCollection[@Type='Exe']//Exceptions/FilePublisherCondition") |
           ForEach-Object { $_.BinaryName } | Sort-Object -Unique)
if (-not $names) { throw 'No binary exception in the effective Exe rules: is the GPO applied?' }

Write-Host "`n=== Risky binaries still allowed to Everyone ===" -ForegroundColor Cyan
$files = @(Get-ChildItem -Path $roots -Recurse -File -Include $names -Force -ErrorAction SilentlyContinue)
Write-Host "$($files.Count) file(s) tested"
foreach ($file in $files) {
    $r = Test-AppLockerPolicy -PolicyObject $policy -Path $file.FullName -User Everyone -ErrorAction SilentlyContinue
    if ($r.PolicyDecision -eq 'Allowed') { Write-Host "  ALLOWED  $($file.FullName)  ($($r.MatchingRule))" -ForegroundColor Red }
}

# Everyone, Authenticated Users, Users, Interactive
$userSids = 'S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4'
$canCreate = [System.Security.AccessControl.FileSystemRights]'CreateFiles, CreateDirectories'

function Test-UserWritable([string]$Path) {
    try { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop } catch { return $false }
    foreach ($ace in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -in $userSids -and
            -not ($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -and
            ($ace.FileSystemRights -band $canCreate)) { return $true }
    }
    return $false
}

$dirs = @(Get-ChildItem -Path $roots -Recurse -Directory -Force -ErrorAction SilentlyContinue |
          Where-Object { Test-UserWritable $_.FullName })

foreach ($type in 'Exe', 'Dll') {
    $excluded = foreach ($c in $xml.SelectNodes("//RuleCollection[@Type='$type']//Exceptions/FilePathCondition")) {
        $p = $c.Path -replace '%WINDIR%', $env:windir
        if ($p -like '%SYSTEM32%*') { $p -replace '%SYSTEM32%', "$env:windir\System32"; $p -replace '%SYSTEM32%', "$env:windir\SysWOW64" }
        else { $p }
    }
    Write-Host "`n=== User-writable folders not excluded from the $type rules ===" -ForegroundColor Cyan
    foreach ($dir in $dirs) {
        $probe = Join-Path $dir.FullName 'x'
        if (-not ($excluded | Where-Object { $probe -like $_ })) { Write-Host "  $($dir.FullName)" -ForegroundColor Red }
    }
}
