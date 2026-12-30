<#
.SYNOPSIS
    Rollback tool for Sec_AD changes.

.DESCRIPTION
    Every run of adhardened.ps1 that modifies AD writes ONE rollback journal,
    backups\journal\rollback_<timestamp>.json. This script replays it in reverse order
    (newest change undone first). Always supports -WhatIf.

    Exit codes: 0 = success, 1 = nothing to do, 2 = at least one entry could not be restored.

.PARAMETER List
    List the available journals and exit.

.PARAMETER JournalFile
    Path to the rollback_*.json journal to restore.

.PARAMETER LastJournal
    Restore the journal of the most recent run.

.PARAMETER ShowJournal
    Display the content of the journal selected by -JournalFile / -LastJournal and exit.

.PARAMETER Force
    Replay entries even if they are already marked as restored.

.PARAMETER BackupDirectory
    Folder containing the 'journal' sub-folder. Default: .\backups

.EXAMPLE
    .\restore.ps1 -List

.EXAMPLE
    .\restore.ps1 -LastJournal -WhatIf
    Preview the undo of the last run.

.EXAMPLE
    .\restore.ps1 -JournalFile .\backups\journal\rollback_20260510_213601.json
    Undo that run, newest change first.

.NOTES
    AD operations are not transactional. This is a best-effort tool intended for staged
    deployments and lab environments. Always have a separate full system-state backup
    of every Domain Controller.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter()] [switch]$List,
    [Parameter()] [string]$JournalFile,
    [Parameter()] [switch]$LastJournal,
    [Parameter()] [switch]$ShowJournal,
    [Parameter()] [switch]$Force,
    [Parameter()] [string]$BackupDirectory
)

$scriptPath = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $BackupDirectory) {
    $BackupDirectory = Join-Path $scriptPath 'backups'
}

# Load required modules
Import-Module ActiveDirectory -ErrorAction Stop
Import-Module GroupPolicy     -ErrorAction Stop

$customModules = @('Logging.psm1', 'Journal.psm1')
foreach ($m in $customModules) {
    $path = Join-Path $scriptPath "Modules\$m"
    if (-not (Test-Path $path)) {
        Write-Error "Module missing: $path"
        exit 1
    }
    if (Get-Module -Name ([System.IO.Path]::GetFileNameWithoutExtension($m))) {
        Remove-Module ([System.IO.Path]::GetFileNameWithoutExtension($m)) -Force -WhatIf:$false -Confirm:$false
    }
    Import-Module $path -Force
}

# Init logging
$logDir = Join-Path $scriptPath 'logs'
Initialize-Logging -LogDirectory $logDir -Prefix 'restore' | Out-Null
Write-Log 'Sec_AD restore started' -Level INFO -Color Cyan

# --- List mode ---
$journalDir = Join-Path $BackupDirectory 'journal'

if ($List) {
    $journals = @(Get-RunJournalFiles -JournalDirectory $journalDir)
    Write-Host "`n=== Rollback journals in $journalDir ===" -ForegroundColor Cyan
    Write-Host "`nRun journals ($($journals.Count)) - restore with -JournalFile <path> or -LastJournal:" -ForegroundColor Yellow
    foreach ($f in $journals) {
        Write-Host ("  {0}  ({1:yyyy-MM-dd HH:mm})" -f $f.Name, $f.LastWriteTime)
    }
    Write-Host ''
    return
}

# --- Restore actions ---
if ($LastJournal -and -not $JournalFile) {
    $latest = Get-LatestRunJournal -JournalDirectory $journalDir
    if (-not $latest) { Write-Host "No journal found in $journalDir" -ForegroundColor Red; exit 1 }
    $JournalFile = $latest.FullName
}

if (-not $JournalFile) {
    Write-Host "`nNo action specified. Use -List to see the journals." -ForegroundColor Yellow
    Write-Host "Examples:" -ForegroundColor Gray
    Write-Host "  .\restore.ps1 -List" -ForegroundColor Gray
    Write-Host "  .\restore.ps1 -LastJournal -WhatIf" -ForegroundColor Gray
    Write-Host "  .\restore.ps1 -JournalFile <path>" -ForegroundColor Gray
    exit 1
}

Show-RunJournal -JournalFile $JournalFile
if ($ShowJournal) { exit 0 }

$params = @{ JournalFile = $JournalFile }
if ($Force)            { $params.Force = $true }
if ($WhatIfPreference) { $params.WhatIf = $true }
if ($PSBoundParameters.ContainsKey('Confirm')) { $params.Confirm = $PSBoundParameters['Confirm'] }
$summary = Restore-RunJournal @params

if ($summary -and $summary.Failed -gt 0) {
    Write-Log "Some entries could not be restored (see above). Log: $(Get-LogFilePath)" -Level WARN
    exit 2
}
Write-Log "Restore finished. Log: $(Get-LogFilePath)" -Level SUCCESS
exit 0
