<#
.SYNOPSIS
    Deploy a tiered Active Directory administration model with hardening GPOs.

.DESCRIPTION
    Orchestrates the Sec_AD project:
      1. Loads core and custom PowerShell modules
      2. Initializes file logging
      3. Runs preflight checks (modules, privileges, connectivity, config)
      4. Opens the rollback journal
      5. Executes enabled functions from the configuration

    Exit codes: 0 = success, 1 = aborted (preflight, configuration or fatal error),
    2 = finished but at least one operation failed (see the log).

.PARAMETER ConfigPath
    Path to Global_config.json. Default: .\Config\Global_config.json

.PARAMETER GpoConfigPath
    Path to GPO_config.json. Default: .\Config\GPO_config.json

.PARAMETER LogLevel
    Minimum log level written to file and console (DEBUG/INFO/WARN/ERROR). Default: INFO.

.PARAMETER DryRun
    List the enabled functions without running them (preflight only). For a preview of each
    change, use -WhatIf.

.PARAMETER SkipPreflight
    Skip preflight checks. NOT RECOMMENDED. For automation scenarios where checks are external.

.PARAMETER SkipBackup
    Do not open the rollback journal for this run (nothing can be restored afterwards).
    NOT RECOMMENDED for production runs.

.PARAMETER ReportOnly
    Evaluate the current hardening level (AD hardening, PSO, GPO import and linking) and write
    an HTML + CSV + JSON report with a compliance score to .\reports. Read-only: nothing is changed and
    no rollback journal is created.

.PARAMETER PsoConfigPath
    Path to PSO_config.json. Default: .\Config\PSO_config.json

.EXAMPLE
    .\adhardened.ps1 -ReportOnly
    Produce the hardening report and score without any modification.

.EXAMPLE
    .\adhardened.ps1 -DryRun
    Validate environment and show planned changes without modifying AD.

.EXAMPLE
    .\adhardened.ps1 -LogLevel DEBUG
    Run with verbose logging.

.EXAMPLE
    .\adhardened.ps1 -WhatIf
    Preview every change without applying it.

.NOTES
    Run as Domain Administrator. Always test in a lab before production.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter()] [string]$ConfigPath,
    [Parameter()] [string]$GpoConfigPath,
    [Parameter()] [string]$PsoConfigPath,

    [Parameter()]
    [ValidateSet('DEBUG', 'INFO', 'WARN', 'ERROR')]
    [string]$LogLevel = 'INFO',

    [Parameter()] [switch]$DryRun,
    [Parameter()] [switch]$SkipPreflight,
    [Parameter()] [switch]$SkipBackup,
    [Parameter()] [switch]$ReportOnly
)


$scriptPath = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $ConfigPath)    { $ConfigPath    = Join-Path $scriptPath 'Config\Global_config.json' }
if (-not $GpoConfigPath) { $GpoConfigPath = Join-Path $scriptPath 'Config\GPO_config.json' }
if (-not $PsoConfigPath) { $PsoConfigPath = Join-Path $scriptPath 'Config\PSO_config.json' }
$logDir     = Join-Path $scriptPath 'logs'
$backupDir  = Join-Path $scriptPath 'backups'
$journalDir = Join-Path $backupDir 'journal'
$reportDir  = Join-Path $scriptPath 'reports'


function Import-CoreModules {
    # Temporarily disable WhatIf for module loading (Import-Module does not support -WhatIf)
    $savedWhatIf = $WhatIfPreference
    $WhatIfPreference = $false
    try {
        $modulesToImport = @('ActiveDirectory', 'GroupPolicy', 'LAPS')
        foreach ($module in $modulesToImport) {
            try {
                Import-Module $module -ErrorAction Stop
            } catch {
                # LAPS is optional; warn but don't abort
                if ($module -eq 'LAPS') {
                    Write-Warning "LAPS module not available (optional): $($_.Exception.Message)"
                } else {
                    Write-Error "Failed to load $module module: $($_.Exception.Message)"
                    exit 1
                }
            }
        }
    } finally {
        $WhatIfPreference = $savedWhatIf
    }
}

function Import-CustomModules {
    param([string]$ScriptPath, [array]$CustomModules)
    # Same: Import-Module / Remove-Module don't both support -WhatIf consistently
    $savedWhatIf = $WhatIfPreference
    $WhatIfPreference = $false
    try {
        foreach ($module in $CustomModules) {
            $moduleName = [System.IO.Path]::GetFileNameWithoutExtension($module)
            $modulePath = Join-Path $ScriptPath "Modules\$module"
            if (-not (Test-Path $modulePath)) {
                Write-Error "Module not found: $modulePath"
                exit 1
            }
            if (Get-Module -Name $moduleName) {
                Remove-Module -Name $moduleName -Force
            }
            try {
                Import-Module $modulePath -Force -DisableNameChecking -ErrorAction Stop
            } catch {
                Write-Error "Failed to load ${moduleName}: $($_.Exception.Message)"
                exit 1
            }
        }
    } finally {
        $WhatIfPreference = $savedWhatIf
    }
}


function Test-FunctionalLevel {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string]$TargetDomain)
    try {
        Write-Log "`n=== Checking Forest and Domain Functional Levels ===" -Level INFO -Color Cyan
        $forest = Get-ADForest -Identity $TargetDomain
        $domain = Get-ADDomain -Identity $TargetDomain
        Write-Log "Forest Functional Level: $($forest.ForestMode)" -Level INFO
        Write-Log "Domain Functional Level: $($domain.DomainMode)" -Level INFO
        $forestLevel = ConvertTo-FunctionalLevel -Mode "$($forest.ForestMode)"
        $domainLevel = ConvertTo-FunctionalLevel -Mode "$($domain.DomainMode)"
        return @{ ForestLevel = $forestLevel; DomainLevel = $domainLevel }
    } catch {
        Write-Log "Failed to check functional levels: $_" -Level ERROR
        throw
    }
}


function Invoke-Functions {
    param(
        [System.Collections.Specialized.OrderedDictionary]$FunctionMappings,
        [switch]$DryRun
    )
    $failedSteps = @()
    Write-Log "`n=== Main Execution ===" -Level INFO -Color Cyan

    $initializeADStructure = $script:Config.Functions.InitializeADStructure

    foreach ($key in $FunctionMappings.Keys) {
        if (-not $script:Config.Functions.$key) {
            Write-Log "[!] Skipping $key (disabled in config)" -Level WARN
            continue
        }

        if ($key -eq 'ApplyGPOsToTiers' -and -not $initializeADStructure) {
            Write-Log "[!] Skipping $key (InitializeADStructure is disabled)" -Level WARN
            continue
        }

        if ($DryRun) {
            Write-Log "[DRY-RUN] Would execute: $key" -Level INFO -Color Magenta
            continue
        }

        Write-Log "-> Executing $key..." -Level INFO -Color Yellow
        $errorsBefore = Get-LogErrorCount
        try {
            & $FunctionMappings[$key] | Out-Host   # keep step output out of the returned list
            if ((Get-LogErrorCount) -gt $errorsBefore) {
                $failedSteps += $key
                Write-Log "[!] $key completed with errors" -Level WARN
            } else {
                Write-Log "[OK] $key completed" -Level SUCCESS
            }
        } catch {
            Write-Log "Execution failed for ${key}: $($_.Exception.Message)" -Level ERROR
            throw
        }
    }
    return $failedSteps
}


# 1. Import modules
$customModules = @(
    'Logging.psm1',
    'Journal.psm1',
    'Validation.psm1',
    'GPO.psm1',
    'ADStructure.psm1',
    'ADHardening.psm1',
    'RiskAudit.psm1',
    'ADCSAudit.psm1',
    'Reporting.psm1'
)

Write-Host "`n=== Loading Modules ===" -ForegroundColor Cyan
Import-CoreModules
Import-CustomModules -ScriptPath $scriptPath -CustomModules $customModules

# 2. Init logging
Initialize-Logging -LogDirectory $logDir -Level $LogLevel | Out-Null
Write-Log "Sec_AD started" -Level INFO -Color Cyan
if ($DryRun)     { Write-Log "Mode: DRY-RUN (no changes will be applied)" -Level WARN }
if ($ReportOnly) { Write-Log "Mode: REPORT-ONLY (read-only evaluation, no changes)" -Level WARN }

# 3. Load configuration
if (-not (Test-Path $ConfigPath)) {
    Write-Log "Config file missing: $ConfigPath" -Level ERROR
    exit 1
}
$script:Config = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
if (-not $script:Config.RootDN) {
    Write-Log "Missing RootDN in config" -Level ERROR
    exit 1
}
Write-Log "[OK] Configuration loaded. RootDN: $($script:Config.RootDN)" -Level SUCCESS

# 3b. Resolve relative paths from the configuration to absolute paths.
#     The script can be invoked from any working directory; all paths in the
#     config are interpreted relative to the script's own directory.
if ([System.IO.Path]::IsPathRooted($script:Config.GPOBackupPath)) {
    $gpoBackupPath = $script:Config.GPOBackupPath
} else {
    $gpoBackupPath = Join-Path $scriptPath $script:Config.GPOBackupPath
}
Write-Log "GPO backup path resolved to: $gpoBackupPath" -Level DEBUG

# 4. Preflight
if (-not $SkipPreflight) {
    $preflightOk = Invoke-PreflightChecks `
        -TargetDomain $script:Config.TargetDomain `
        -ConfigPath $ConfigPath `
        -GpoConfigPath $GpoConfigPath `
        -GPOBackupPath $gpoBackupPath
    if (-not $preflightOk) {
        Write-Log "Aborting due to preflight failures." -Level ERROR
        exit 1
    }
} else {
    Write-Log "[!] Preflight checks skipped" -Level WARN
}

# 5. Functional level (needed by some functions)
$functionalLevels = Test-FunctionalLevel -TargetDomain $script:Config.TargetDomain

# 5b. Report-only mode: evaluate, export, exit (never modifies anything)
if ($ReportOnly) {
    $reportResults = Get-HardeningReport `
        -Config $script:Config `
        -GpoConfigPath $GpoConfigPath `
        -PsoConfigPath $PsoConfigPath `
        -GpoBackupPath $gpoBackupPath `
        -FunctionalLevels $functionalLevels
    Show-HardeningReport -Results $reportResults
    $files = Export-HardeningReport -Results $reportResults -OutputDirectory $reportDir -TargetDomain $script:Config.TargetDomain
    Write-Log "`nReport HTML: $($files.Html)" -Level SUCCESS
    Write-Log "Report CSV : $($files.Csv)" -Level SUCCESS
    Write-Log "Report JSON: $($files.Json)" -Level SUCCESS
    Write-Log "Log file   : $(Get-LogFilePath)" -Level INFO
    exit 0
}

# 6. Rollback journal (one JSON file per run, replayed in reverse by restore.ps1)
$journalOpen   = $false
$activeJournal = $null
if (-not $SkipBackup -and -not $DryRun -and -not $WhatIfPreference) {
    $activeJournal = Start-RunJournal -JournalDirectory $journalDir `
        -TargetDomain $script:Config.TargetDomain -RootDN $script:Config.RootDN
    $journalOpen = $true
} elseif ($SkipBackup) {
    Write-Log "[!] Rollback journal skipped: this run cannot be restored" -Level WARN
}

# -WhatIf / -Confirm of this script are NOT inherited by module functions: pass them explicitly
$common = @{ WhatIf = [bool]$WhatIfPreference }
if ($PSBoundParameters.ContainsKey('Confirm')) { $common.Confirm = $PSBoundParameters['Confirm'] }

# 7. Function mappings
$functionMappings = [ordered]@{
    'InitializeADStructure'                 = { Initialize-ADStructure -RootDN $script:Config.RootDN -AdmName $script:Config.AdmName -TierNames $script:Config.TierNames -SubOUs $script:Config.SubOUs -Tier0and1SubOUs $script:Config.Tier0and1SubOUs -DisabledOU $script:Config.DisabledOU @common }
    'ImportSecurityHardeningGPOs'           = { Import-SecurityHardeningGPOs -BackupPath $gpoBackupPath -TargetDomain $script:Config.TargetDomain -FunctionalLevels $functionalLevels -gpoConfigPath $GpoConfigPath @common }
    'ApplyGPOsToTiers'                      = { Set-GPOsToTiers -TargetDomain $script:Config.TargetDomain -RootDN $script:Config.RootDN -TierNames $script:Config.TierNames -gpoConfigPath $GpoConfigPath -FunctionalLevels $functionalLevels @common }
    'SetADSIUnauthenticatedBind'            = { Set-ADSIUnauthenticatedBind -TargetDomain $script:Config.TargetDomain @common }
    'SetDsHeuristicsLDAPSecurity'           = { Set-DsHeuristicsLDAPSecurity -TargetDomain $script:Config.TargetDomain @common }
    'SetmsDSMachineAccountQuota'            = { Set-msDSMachineAccountQuota -TargetDomain $script:Config.TargetDomain @common }
    'SetmsDSSupportedEncryptionTypes-krbtgt'= { Set-KerberosEncryptionTypes @common }
    'EnableRecycleBin'                      = { Enable-RecycleBin -TargetDomain $script:Config.TargetDomain -FunctionalLevels $functionalLevels @common }
    'EnableLAPS'                            = { Enable-LAPS -TargetDomain $script:Config.TargetDomain @common }
    'EnableBitlocker'                       = { Install-BitLockerTools @common }
    'SetTierOUDelegation'                   = {
        $tierAdminMap = @{
            'Tier0'        = 'Tier0_Admins'
            'Tier1'        = 'Tier1_Admins'
            'Tier2'        = 'Tier2_Admins'
            'Tier1_Legacy' = 'Tier1_Legacy_Admins'
        }
        foreach ($tier in $script:Config.TierNames) {
            if (-not $tierAdminMap.ContainsKey($tier)) { continue }
            $self     = $tierAdminMap[$tier]
            $others   = $script:Config.TierNames |
                        Where-Object { $_ -ne $tier -and $tierAdminMap.ContainsKey($_) } |
                        ForEach-Object { $tierAdminMap[$_] }
            Set-TierOUDelegation `
                -TierName $tier `
                -RootDN $script:Config.RootDN `
                -AdminGroupName $self `
                -OtherTierAdminGroups $others @common
        }
    }
    'SetFineGrainedPasswordPolicies'        = { Set-FineGrainedPasswordPolicies -PsoConfigPath $PsoConfigPath -FunctionalLevels $functionalLevels @common }
    'NewTier0AuthenticationPolicySilo'      = {
        $siloConfigPath = Join-Path $scriptPath 'Config\Silo_config.json'
        New-Tier0AuthenticationPolicySilo `
            -FunctionalLevels $functionalLevels `
            -SiloConfigPath $siloConfigPath @common
    }
    'LockPreWindows2000Group'               = { Lock-PreWindows2000Group @common }
    'GetPrivilegedGroupAudit'               = {
        $reportFile = Join-Path $logDir "privileged_audit_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
        Get-PrivilegedGroupAudit -ReportPath $reportFile | Out-Null
    }
    'SetTier0AccountSensitive'              = { Set-Tier0AccountSensitive -RootDN $script:Config.RootDN @common }
    'AddTier0ToProtectedUsers'              = { Add-Tier0ProtectedUsers -RootDN $script:Config.RootDN -BreakGlassAccounts @($script:Config.BreakGlassAccounts | Where-Object { $_ }) -FunctionalLevels $functionalLevels @common }
}

# 8. Execute
try {
    $failedSteps = @(Invoke-Functions -FunctionMappings $functionMappings -DryRun:$DryRun)
} catch {
    if ($journalOpen) { Stop-RunJournal -Status Failed }
    throw
}

# 9. Outcome
$errorCount = Get-LogErrorCount
if ($journalOpen) { Stop-RunJournal -Status $(if ($errorCount) { 'CompletedWithErrors' } else { 'Completed' }) }

if ($errorCount) {
    Write-Log "`n=== Sec_AD finished with $errorCount error(s) ===" -Level WARN
    if ($failedSteps) { Write-Log "Steps with errors: $($failedSteps -join ', ')" -Level WARN }
    Write-Log "Log file: $(Get-LogFilePath)" -Level INFO
    exit 2
}

Write-Log "`n=== Sec_AD execution finished ===" -Level SUCCESS -Color Cyan
Write-Log "Log file: $(Get-LogFilePath)" -Level INFO
exit 0
