<#
.SYNOPSIS
    GPO import and tier-linking functions for Sec_AD.

.DESCRIPTION
    Handles two phases of GPO deployment:
      1. Import  : reads GPO backup folders ({GUID} format) and imports them into the domain
                   via Import-GPO; functional-level filters control which GPOs are included.
      2. Linking : links each imported GPO to the appropriate tier OU (or sub-OU) based on
                   the TierMappings section of GPO_config.json. Operations are idempotent.

    Functions exported:
      - Import-SecurityHardeningGPOs : import GPO backups from a local directory into the domain
      - Set-GPOsToTiers              : link GPOs to tier OUs and to the Domain Controllers OU
      - Get-GpoLinkPlan              : list of the links expected from GPO_config.json
      - Resolve-TierSubOUMapping     : (internal) resolve tier config to a list of {OU, GPOs} pairs
#>

# Rollback journal hooks: no-ops when Journal.psm1 is not loaded (functions usable standalone)
if (-not (Get-Command -Name Add-JournalEntry -ErrorAction SilentlyContinue)) {
    function Add-JournalEntry { param([string]$Type, [string]$Description, [hashtable]$Data) }
}
if (-not (Get-Command -Name Get-RunJournalDirectory -ErrorAction SilentlyContinue)) {
    function Get-RunJournalDirectory { return $null }
}

function Get-GpoBackupInfo {
    <#
    .SYNOPSIS
        List the GPO backups of a folder from their small bkupInfo.xml (no need to parse gpreport.xml).
    .OUTPUTS
        Objects: Name, BackupId (GUID without braces), Folder, BackupTime. One object per backup folder.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string]$BackupPath)

    if (-not (Test-Path $BackupPath)) { return @() }
    $cdata = { param($raw, $tag) [regex]::Match([string]$raw, "<$tag><!\[CDATA\[(.*?)\]\]></$tag>").Groups[1].Value }
    foreach ($dir in Get-ChildItem -Path $BackupPath -Directory -ErrorAction SilentlyContinue) {
        $infoFile = Join-Path $dir.FullName 'bkupInfo.xml'
        if ($dir.Name -notmatch '^\{[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\}$' -or -not (Test-Path $infoFile)) { continue }
        $raw  = Get-Content -Path $infoFile -Raw
        $name = & $cdata $raw 'GPODisplayName'
        if (-not $name) { continue }
        [PSCustomObject]@{
            Name       = $name
            BackupId   = $dir.Name.Trim('{}')
            Folder     = $dir.FullName
            BackupTime = & $cdata $raw 'BackupTime'      # ISO 8601: sorts as text
        }
    }
}

function Get-GPOsToImport {
    param (
        [hashtable]$FunctionalLevels,
        [object]$GPOConfig
    )
    $gposToImport = $GPOConfig.GPOs.Common.gpos
    if ($FunctionalLevels.ForestLevel -ge 2025) {
        $gposToImport += $GPOConfig.GPOs.Level2025.gpos
    } elseif ($FunctionalLevels.ForestLevel -le 2016) {
        $gposToImport += $GPOConfig.GPOs.Level2016.gpos
    }
    return $gposToImport
}

function Import-SecurityHardeningGPOs {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param (
        [Parameter(Mandatory=$true)]
        [ValidateScript({
            if (Test-Path -Path $_ -PathType Container) { return $true }
            throw "BackupPath does not exist or is not a directory: '$_'. " +
                  "If this is a relative path, it is resolved from: '$PWD'. " +
                  "Pass an absolute path or run the script from the repo root."
        })]
        [string]$BackupPath,

        [Parameter(Mandatory=$true)] [string]$TargetDomain,
        [Parameter(Mandatory=$true)] [hashtable]$FunctionalLevels,

        [Parameter(Mandatory=$true)]
        [ValidateScript({
            if (Test-Path -Path $_ -PathType Leaf) { return $true }
            throw "gpoConfigPath does not point to an existing file: '$_'"
        })]
        [string]$gpoConfigPath
    )

    try {
        Write-Log "`n=== Importing Security Hardening GPOs ===" -Level INFO -Color Cyan
        $script:gpoConfig = Get-Content -Path $gpoConfigPath -Raw | ConvertFrom-Json
        $gposToImport = @(Get-GPOsToImport -FunctionalLevels $FunctionalLevels -GPOConfig $script:gpoConfig)
        $optional     = @($script:gpoConfig.OptionalGpos)
        $absoluteBackupPath = (Resolve-Path $BackupPath).Path
        Write-Log "Source path: $absoluteBackupPath" -Level INFO

        Write-Log "`n-> Scanning for GPO backups..." -Level INFO
        $allBackups = @(Get-GpoBackupInfo -BackupPath $absoluteBackupPath)
        Write-Log "  Found $($allBackups.Count) backup folders" -Level DEBUG
        Write-Log "  Total GPOs to import: $($gposToImport.Count)" -Level DEBUG

        if ($allBackups.Count -eq 0) {
            Write-Log "[X] No GPO backup folders found in: $absoluteBackupPath" -Level ERROR
            Write-Log "[X] Please ensure the GPO backup files are present in the specified directory" -Level ERROR
            return
        }

        # Only the GPOs of the current functional level; when a GPO was backed up several times,
        # import the most recent backup only (instead of importing it once per backup)
        $selected = @($allBackups | Where-Object { $_.Name -in $gposToImport } |
                      Group-Object Name |
                      ForEach-Object { $_.Group | Sort-Object BackupTime -Descending | Select-Object -First 1 } |
                      Sort-Object Name)
        Write-Log "  Selected $($selected.Count) backup(s) (others are not in the list for this functional level)" -Level DEBUG

        $selectedNames = @($selected | ForEach-Object { $_.Name })
        foreach ($name in $gposToImport) {
            if ($name -in $selectedNames) { continue }
            if ($name -in $optional) {
                Write-Log "  [!] Optional GPO without backup, not imported: $name" -Level WARN
            } else {
                Write-Log "  [X] No backup for the configured GPO: $name" -Level ERROR
            }
        }

        foreach ($backup in $selected) {
            $gpoName = $backup.Name
            Write-Log "`n-> Importing GPO: $gpoName" -Level INFO
            Write-Log "  -> Backup ID: $($backup.BackupId)  Path: $($backup.Folder)" -Level DEBUG

            try {
                if ($PSCmdlet.ShouldProcess($gpoName, "Import GPO from $($backup.Folder)")) {
                    # Record the pre-run state so the import can be undone
                    $journalDir  = Get-RunJournalDirectory
                    $existingGpo = Get-GPO -Name $gpoName -Domain $TargetDomain -ErrorAction SilentlyContinue
                    $entryData   = @{ GpoName = $gpoName; Domain = $TargetDomain; Created = (-not $existingGpo) }
                    if ($existingGpo -and $journalDir) {
                        $preImportDir = Join-Path $journalDir "gpo_preimport_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
                        New-Item -ItemType Directory -Path $preImportDir -Force -WhatIf:$false -Confirm:$false | Out-Null
                        $preBackup = Backup-GPO -Name $gpoName -Domain $TargetDomain -Path $preImportDir -ErrorAction Stop
                        $entryData.BackupId   = "$($preBackup.Id)"
                        $entryData.BackupPath = $preImportDir
                    }
                    Add-JournalEntry -Type GpoImport -Description "GPO $gpoName$(if ($existingGpo) { ' (overwritten)' } else { ' (created)' })" -Data $entryData
                    Import-GPO -BackupId $backup.BackupId -TargetName $gpoName -Path $absoluteBackupPath -Domain $TargetDomain -CreateIfNeeded -ErrorAction Stop | Out-Null
                    Write-Log "  [OK] GPO imported successfully" -Level SUCCESS
                }
            } catch {
                Write-Log "  [X] Failed to import GPO ${gpoName}: $($_.Exception.Message)" -Level ERROR
                Write-Log "      Verify: backup complete (and registered in manifest.xml), sufficient permissions, domain accessible, path: $absoluteBackupPath" -Level WARN
                continue
            }
        }

        Write-Log "`nGPO import process finished" -Level INFO
    } catch {
        Write-Log "[X] GPO import process failed (check path, permissions, domain access): $($_.Exception.Message)" -Level ERROR
        throw
    }
}

function Get-GpoLevelKey {
    <# 'Level2025', 'Level2016' or $null for a given forest level. #>
    param([hashtable]$FunctionalLevels)
    if (-not $FunctionalLevels -or -not $FunctionalLevels.ForestLevel) { return $null }
    if ($FunctionalLevels.ForestLevel -ge 2025) { return 'Level2025' }
    if ($FunctionalLevels.ForestLevel -lt 2017) { return 'Level2016' }
    return $null
}

function Get-MappedGpoNames {
    <# GPOs of one mapping entry: "gpos" plus "gposLevel2016" / "gposLevel2025" when the forest level matches. #>
    param($Entry, [hashtable]$FunctionalLevels)
    $names = @($Entry.gpos)
    $key = Get-GpoLevelKey -FunctionalLevels $FunctionalLevels
    if ($key) { $names += @($Entry."gpos$key") }
    return @($names | Where-Object { $_ })
}

function Get-GpoLinkPlan {
    <#
    .SYNOPSIS List every OU that must receive GPO links, with the GPOs in precedence order.
    .OUTPUTS  Objects: Name, OU, GPOs, Disabled (names linked disabled), EnforceOrder
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $GpoConfig,
        [Parameter(Mandatory)] [string[]]$TierNames,
        [Parameter(Mandatory)] [string]$RootDN,
        [Parameter()] [string]$DomainControllersDN,
        [Parameter()] [hashtable]$FunctionalLevels
    )

    foreach ($tierName in $TierNames) {
        $mapping = $GpoConfig.TierMappings.$tierName
        if (-not $mapping) { continue }
        foreach ($t in @(Resolve-TierSubOUMapping -TierMapping $mapping -TierName $tierName -RootDN $RootDN -FunctionalLevels $FunctionalLevels)) {
            [PSCustomObject]@{ Name = $tierName; OU = $t.OU; GPOs = @($t.GPOs); Disabled = @(); EnforceOrder = $false }
        }
    }

    if ($GpoConfig.DomainControllers -and $DomainControllersDN) {
        $gpos = @(Get-MappedGpoNames -Entry $GpoConfig.DomainControllers -FunctionalLevels $FunctionalLevels)
        if ($gpos.Count -gt 0) {
            # Precedence matters here: the Default Domain Controllers Policy already sets some of the same values
            [PSCustomObject]@{
                Name = 'DomainControllers'; OU = $DomainControllersDN; GPOs = $gpos
                Disabled = @($GpoConfig.DomainControllers.disabledGpos | Where-Object { $_ }); EnforceOrder = $true
            }
        }
    }
}

function Resolve-TierSubOUMapping {
    <#
    .SYNOPSIS
        Returns an ordered list of @{ OU = <DN>; GPOs = @(...) } pairs from a tier mapping.
    .DESCRIPTION
        Supports two configuration formats:
          - New (granular): tier mapping has a "subOUs" object whose keys are sub-OU names
            (or "_root" for the tier OU itself). Each value has a "gpos" array.
          - Legacy (flat):  tier mapping has a top-level "gpos" array, applied to the tier root.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $TierMapping,
        [Parameter(Mandatory)] [string]$TierName,
        [Parameter(Mandatory)] [string]$RootDN,
        [Parameter()] [hashtable]$FunctionalLevels
    )

    $result   = [System.Collections.Generic.List[object]]::new()
    $tierRoot = "OU=_$TierName,$RootDN"

    if ($TierMapping.PSObject.Properties.Name -contains 'subOUs' -and $TierMapping.subOUs) {
        foreach ($prop in $TierMapping.subOUs.PSObject.Properties) {
            $ouName = $prop.Name
            $entry  = $prop.Value
            $gpos   = @(Get-MappedGpoNames -Entry $entry -FunctionalLevels $FunctionalLevels)
            if ($gpos.Count -eq 0) { continue }
            $targetOU = if ($ouName -eq '_root') { $tierRoot } else { "OU=$ouName,$tierRoot" }
            $result.Add([PSCustomObject]@{
                OU       = $targetOU
                GPOs     = $gpos
                IsRoot   = ($ouName -eq '_root')
                SubOUKey = $ouName
            })
        }
    } elseif ($TierMapping.gpos) {
        $result.Add([PSCustomObject]@{
            OU       = $tierRoot
            GPOs     = @($TierMapping.gpos)
            IsRoot   = $true
            SubOUKey = '_root'
        })
    }

    return $result
}

function Set-GPOsToTiers {
    <#
    .SYNOPSIS Link GPOs to tier OUs, sub-OUs and the Domain Controllers OU based on configuration.
    .DESCRIPTION
        Reads TierMappings and DomainControllers from the GPO config and links each GPO to the
        configured OU. Level-specific lists (gposLevel2016 / gposLevel2025) follow -FunctionalLevels.
        Operations are idempotent: existing links are kept (their enabled state is never changed).
        On the Domain Controllers OU the configured order is enforced, so that these GPOs take
        precedence over the Default Domain Controllers Policy.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param (
        [Parameter(Mandatory=$true)] [string]$TargetDomain,
        [Parameter(Mandatory=$true)] [string]$RootDN,
        [Parameter(Mandatory=$true)] [string[]]$TierNames,

        [Parameter(Mandatory=$true)]
        [ValidateScript({
            if (Test-Path -Path $_ -PathType Leaf) { return $true }
            throw "gpoConfigPath does not point to an existing file: '$_'"
        })]
        [string]$gpoConfigPath,

        [Parameter()] [hashtable]$FunctionalLevels
    )

    Write-Log "`n=== Applying GPOs to Tier Model ===" -Level INFO -Color Cyan
    Write-Log "Target Domain: $TargetDomain" -Level INFO
    Write-Log "Root DN      : $RootDN"       -Level INFO

    Write-Log "-> Loading GPO configuration from: $gpoConfigPath" -Level INFO
    $gpoConfig = Get-Content -Path $gpoConfigPath -Raw | ConvertFrom-Json

    if (-not $gpoConfig.TierMappings) {
        Write-Log "[X] TierMappings section not found in GPO configuration" -Level ERROR
        return
    }
    $optional = @($gpoConfig.OptionalGpos)

    $dcOU = $null
    if ($gpoConfig.DomainControllers) {
        try { $dcOU = (Get-ADDomain -Identity $TargetDomain -ErrorAction Stop).DomainControllersContainer }
        catch { Write-Log "[X] Cannot find the Domain Controllers OU: $($_.Exception.Message)" -Level ERROR }
    }

    $summary = [PSCustomObject]@{
        Linked        = 0
        AlreadyLinked = 0
        Skipped_NoGPO = 0
        Skipped_NoOU  = 0
        Failed        = 0
    }
    # Under -WhatIf nothing was created or imported before: missing objects are expected
    $missingLevel = if ($WhatIfPreference) { 'WARN' } else { 'ERROR' }

    $plan = @(Get-GpoLinkPlan -GpoConfig $gpoConfig -TierNames $TierNames -RootDN $RootDN `
                              -DomainControllersDN $dcOU -FunctionalLevels $FunctionalLevels)

    foreach ($target in $plan) {
        $TargetOU = $target.OU
        Write-Log "`n  -> [$($target.Name)] OU: $TargetOU" -Level INFO -Color Cyan
        Write-Log "     GPOs configured: $($target.GPOs.Count)" -Level DEBUG

        try {
            Get-ADOrganizationalUnit -Identity $TargetOU -ErrorAction Stop | Out-Null
        } catch {
            Write-Log "     [X] OU not found, skipping: $TargetOU" -Level $missingLevel
            $summary.Skipped_NoOU += $target.GPOs.Count
            continue
        }

        try {
            $existingLinks = @((Get-GPInheritance -Target $TargetOU -Domain $TargetDomain -ErrorAction Stop).GpoLinks)
        } catch {
            Write-Log "     [X] Could not enumerate existing links: $($_.Exception.Message)" -Level ERROR
            $summary.Failed += $target.GPOs.Count
            continue
        }

        $position = 0   # next precedence among the configured GPOs (1 = highest)
        foreach ($gpoName in $target.GPOs) {
            try {
                $gpo = Get-GPO -Name $gpoName -Domain $TargetDomain -ErrorAction SilentlyContinue
                if (-not $gpo) {
                    $level = if ($gpoName -in $optional) { 'WARN' } else { $missingLevel }
                    Write-Log "     [!] GPO not found in domain: $gpoName" -Level $level
                    $summary.Skipped_NoGPO++
                    continue
                }

                $link = @($existingLinks | Where-Object { $_.DisplayName -eq $gpoName })
                if ($link.Count -gt 0) {
                    $position++
                    $summary.AlreadyLinked++
                    Write-Log "     [=] Already linked: $gpoName" -Level DEBUG
                    if ($target.EnforceOrder) {
                        # Read the current order again: earlier changes shift the other links
                        $current = @((Get-GPInheritance -Target $TargetOU -Domain $TargetDomain -ErrorAction Stop).GpoLinks |
                                     Where-Object { $_.DisplayName -eq $gpoName })[0]
                        if ($current.Order -ne $position -and
                            $PSCmdlet.ShouldProcess($TargetOU, "Set link order of '$gpoName' to $position")) {
                            Set-GPLink -Name $gpoName -Target $TargetOU -Domain $TargetDomain -Order $position -ErrorAction Stop | Out-Null
                            Add-JournalEntry -Type GpoLinkOrder -Description "Link order $gpoName on $TargetOU" -Data @{ GpoName = $gpoName; Target = $TargetOU; Domain = $TargetDomain; OldOrder = $current.Order }
                        }
                    }
                    continue
                }

                $disabled = $gpoName -in $target.Disabled
                $linkParams = @{
                    Name = $gpoName; Target = $TargetOU; Domain = $TargetDomain
                    LinkEnabled = $(if ($disabled) { 'No' } else { 'Yes' })
                }
                if ($target.EnforceOrder) { $linkParams.Order = $position + 1 }

                if ($PSCmdlet.ShouldProcess($TargetOU, "Link GPO '$gpoName' (enabled: $($linkParams.LinkEnabled))")) {
                    New-GPLink @linkParams -ErrorAction Stop | Out-Null
                    $position++
                    Add-JournalEntry -Type GpoLink -Description "Link $gpoName -> $TargetOU" -Data @{ GpoName = $gpoName; Target = $TargetOU; Domain = $TargetDomain }
                    if ($disabled) {
                        Write-Log "     [!] Linked DISABLED (enable after validation): $gpoName" -Level WARN
                    } else {
                        Write-Log "     [OK] Linked: $gpoName" -Level SUCCESS
                    }
                    $summary.Linked++
                }
            } catch {
                Write-Log "     [X] Failed to link '$gpoName' to ${TargetOU}: $($_.Exception.Message)" -Level ERROR
                $summary.Failed++
            }
        }
    }

    Write-Log "`n=== GPO Linking Summary ===" -Level INFO -Color Cyan
    Write-Log ("  Newly linked              : {0}" -f $summary.Linked)        -Level SUCCESS
    Write-Log ("  Already linked            : {0}" -f $summary.AlreadyLinked) -Level DEBUG
    Write-Log ("  Skipped (no GPO in domain): {0}" -f $summary.Skipped_NoGPO) -Level WARN
    Write-Log ("  Skipped (OU missing)      : {0}" -f $summary.Skipped_NoOU)  -Level WARN
    Write-Log ("  Failed                    : {0}" -f $summary.Failed)        -Level $(if ($summary.Failed -gt 0) { 'WARN' } else { 'DEBUG' })
}

Export-ModuleMember -Function Import-SecurityHardeningGPOs, Set-GPOsToTiers, Resolve-TierSubOUMapping, Get-GpoLinkPlan, Get-GPOsToImport, Get-GpoBackupInfo
