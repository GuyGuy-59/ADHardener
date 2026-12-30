<#
.SYNOPSIS
    Active Directory hardening: domain-level security settings, tier ACL delegation,
    Authentication Policy Silos, Pre-Windows 2000 lockdown, privileged group audit,
    and sensitive-account flagging.

.DESCRIPTION
    Applies non-GPO domain security settings and defense-in-depth controls on top of
    the tiered OU structure created by ADStructure.psm1. All modification functions
    support -WhatIf via SupportsShouldProcess.

    Functions exported:
      - Set-ADSIUnauthenticatedBind      : set DenyUnauthenticatedBind=1 on the Directory Service object
      - Set-DsHeuristicsLDAPSecurity     : enforce CVE-2021-42291 mitigation (LDAPAddAutZVerifications/LDAPOwnerModify=1 in dSHeuristics)
      - Set-msDSMachineAccountQuota      : set ms-DS-MachineAccountQuota to 0 (prevent non-admin machine joins)
      - Set-KerberosEncryptionTypes      : restrict krbtgt and DCs to AES-128/AES-256 (disable RC4/DES)
      - Enable-RecycleBin                : enable the AD Recycle Bin (requires Forest FL >= 2008 R2)
      - Enable-LAPS                      : update the LAPS AD schema and set delegation on the Tier2 Workstations OU
      - Enable-BitLocker                 : install BitLocker RSAT management tools on the DC
      - Set-TierOUDelegation             : delegate FullControl to a tier admin group, deny cross-tier writes
      - Get-DirectoryServiceDn           : DN of the Directory Service object (forest Configuration partition)
      - New-Tier0AuthenticationPolicySilo : create/update policy + silo from Silo_config.json; additive member assignment (Audit/Enforce mode)
      - Add-Tier0SiloMember              : assign Tier 0 admins/users to the silo
      - Lock-PreWindows2000Group         : empty 'Pre-Windows 2000 Compatible Access' membership
      - Get-PrivilegedGroupAudit         : audit DA/EA/SA membership with recommendations
      - Remove-PrivilegedGroupMember     : safely remove a member (refuses to remove built-in Administrator by default)
      - Add-Tier0ProtectedUsers          : add Tier 0 admins to Protected Users, rescue account excluded
      - Set-Tier0AccountSensitive        : mark Tier 0 user accounts as sensitive (cannot be delegated)
#>


# Rollback journal hook: no-op when Journal.psm1 is not loaded (functions usable standalone)
if (-not (Get-Command -Name Add-JournalEntry -ErrorAction SilentlyContinue)) {
    function Add-JournalEntry { param([string]$Type, [string]$Description, [hashtable]$Data) }
}

function Get-DirectoryServiceDn {
    <# DN of the Directory Service object. The Configuration partition belongs to the forest root,
       so it must not be derived from the DNS name of a (possibly child) domain. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string]$TargetDomain)
    $configNC = (Get-ADRootDSE -Server $TargetDomain -ErrorAction Stop).configurationNamingContext
    return "CN=Directory Service,CN=Windows NT,CN=Services,$configNC"
}

function Set-ADSIUnauthenticatedBind {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory=$true)] [string]$TargetDomain
    )

    try {
        Write-Log "`n=== Configuring ADSI Unauthenticated Bind ===" -Level INFO -Color Cyan
        Write-Log "Target Domain: $TargetDomain" -Level INFO

        $directoryServiceDn = Get-DirectoryServiceDn -TargetDomain $TargetDomain

        Write-Log "-> Retrieving Directory Service object..." -Level INFO
        $directoryService = Get-ADObject -Identity $directoryServiceDn -Properties "msDS-Other-Settings"

        Write-Log "`nCurrent Configuration:" -Level INFO
        Write-Log "  msDS-Other-Settings: $($directoryService."msDS-Other-Settings")" -Level DEBUG

        $currentValue = $directoryService."msDS-Other-Settings"

        if ($currentValue -notcontains "DenyUnauthenticatedBind=1") {
            # @() keeps a single existing value as a list element instead of concatenating strings
            $newValue = [string[]](@($currentValue | Where-Object { $_ }) + 'DenyUnauthenticatedBind=1')

            if ($PSCmdlet.ShouldProcess($directoryServiceDn, 'Set DenyUnauthenticatedBind=1')) {
                Add-JournalEntry -Type AdAttribute -Description 'msDS-Other-Settings (DenyUnauthenticatedBind)' -Data @{
                    Dn = $directoryServiceDn; Attribute = 'msDS-Other-Settings'
                    Existed = (@($currentValue).Count -gt 0); Kind = 'Strings'; OldValue = @($currentValue)
                }
                Set-ADObject -Identity $directoryServiceDn -Replace @{ "msDS-Other-Settings" = $newValue }
                Write-Log "[OK] Successfully configured DenyUnauthenticatedBind=1" -Level SUCCESS
            }
        } else {
            Write-Log "[OK] DenyUnauthenticatedBind=1 is already configured" -Level INFO
        }
    } catch {
        Write-Error "[X] Configuration failed: $_"
        throw
    }
}

function Set-DsHeuristicsLDAPSecurity {
    <#
    .SYNOPSIS
        Checks and enforces the CVE-2021-42291 mitigation (KB5008383) via dSHeuristics.

    .DESCRIPTION
        LDAPAddAutZVerifications and LDAPOwnerModify are the 28th and 29th characters of
        dSHeuristics on CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration.
        0 (default) = audit only, 1 (recommended) = mitigation enforced, 2 = audit disabled.
        Characters 10 and 20 are block-boundary markers: AD stops parsing a dSHeuristics
        block early if its boundary character is '0', so any boundary left at '0' by
        padding is bumped to a non-zero filler (1 / 2, per KB5008383) rather than left as-is.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory=$true)] [string]$TargetDomain
    )

    try {
        Write-Log "`n=== Checking DsHeuristics mitigation for CVE-2021-42291 ===" -Level INFO -Color Cyan
        Write-Log "Target Domain: $TargetDomain" -Level INFO

        $directoryServiceDn = Get-DirectoryServiceDn -TargetDomain $TargetDomain

        Write-Log "-> Retrieving dSHeuristics value..." -Level INFO
        $directoryService = Get-ADObject -Identity $directoryServiceDn -Properties "dSHeuristics"
        $current = [string]$directoryService."dSHeuristics"

        Write-Log "Current dSHeuristics: '$current'" -Level DEBUG

        $chars = $current.ToCharArray()
        $target = New-Object System.Collections.Generic.List[char]
        for ($i = 0; $i -lt 29; $i++) {
            if ($i -lt $chars.Length) { $target.Add($chars[$i]) } else { $target.Add('0') }
        }
        if ($target[9]  -eq '0') { $target[9]  = '1' }
        if ($target[19] -eq '0') { $target[19] = '2' }
        for ($i = 29; $i -lt $chars.Length; $i++) { $target.Add($chars[$i]) }

        $ldapAddAutZVerifications = $target[27]
        $ldapOwnerModify          = $target[28]

        Write-Log "LDAPAddAutZVerifications (char 28): $ldapAddAutZVerifications" -Level INFO
        Write-Log "LDAPOwnerModify          (char 29): $ldapOwnerModify" -Level INFO

        if ($ldapAddAutZVerifications -eq '1' -and $ldapOwnerModify -eq '1') {
            Write-Log "[OK] CVE-2021-42291 mitigation is already enabled (LDAPAddAutZVerifications=1, LDAPOwnerModify=1)" -Level SUCCESS
            return
        }

        if ($ldapAddAutZVerifications -eq '2' -or $ldapOwnerModify -eq '2') {
            Write-Log "[!] CVE-2021-42291 mitigation is explicitly disabled (value=2): audit mechanism and new security permissions are OFF" -Level WARN
        } else {
            Write-Log "[!] CVE-2021-42291 mitigation is not enforced (value=0, default/audit-only)" -Level WARN
        }

        $target[27] = '1'
        $target[28] = '1'
        $newValue = -join $target

        Write-Log "New dSHeuristics value to apply: $newValue" -Level INFO

        if ($PSCmdlet.ShouldProcess($directoryServiceDn, "Set dSHeuristics = $newValue")) {
            Add-JournalEntry -Type AdAttribute -Description 'dSHeuristics (CVE-2021-42291)' -Data @{
                Dn = $directoryServiceDn; Attribute = 'dSHeuristics'
                Existed = (-not [string]::IsNullOrEmpty($current)); Kind = 'String'; OldValue = $current
            }
            Set-ADObject -Identity $directoryServiceDn -Replace @{ "dSHeuristics" = $newValue }
            Write-Log "[OK] dSHeuristics updated - LDAPAddAutZVerifications/LDAPOwnerModify set to 1 (mitigation enabled)" -Level SUCCESS
        }
    } catch {
        Write-Error "[X] DsHeuristics configuration failed: $_"
        throw
    }
}

function Set-msDSMachineAccountQuota {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory=$true)] [string]$TargetDomain
    )

    try {
        Write-Log "`n=== Configuring ms-DS-MachineAccountQuota ===" -Level INFO -Color Cyan
        Write-Log "Target Domain: $TargetDomain" -Level INFO

        Write-Log "`n-> Building domain DN..." -Level INFO
        $domainDN = "DC=" + ($TargetDomain -replace '\.', ',DC=')

        Write-Log "-> Retrieving current ms-DS-MachineAccountQuota value..." -Level INFO
        $currentQuota = (Get-ADObject -Identity $domainDN -Properties "ms-DS-MachineAccountQuota")."ms-DS-MachineAccountQuota"

        Write-Log "Current ms-DS-MachineAccountQuota value: $currentQuota" -Level INFO

        if ($currentQuota -ne 0) {
            if ($PSCmdlet.ShouldProcess($domainDN, 'Set ms-DS-MachineAccountQuota = 0')) {
                Write-Log "[!] Updating ms-DS-MachineAccountQuota to 0..." -Level WARN
                Add-JournalEntry -Type AdAttribute -Description 'ms-DS-MachineAccountQuota' -Data @{
                    Dn = $domainDN; Attribute = 'ms-DS-MachineAccountQuota'
                    Existed = ($null -ne $currentQuota); Kind = 'Int'; OldValue = $currentQuota
                }
                Set-ADObject -Identity $domainDN -Replace @{ "ms-DS-MachineAccountQuota" = 0 }
                Write-Log "[OK] Successfully set ms-DS-MachineAccountQuota to 0" -Level SUCCESS
            }
        } else {
            Write-Log "[OK] ms-DS-MachineAccountQuota is already set to 0" -Level INFO
        }
    } catch {
        Write-Error "[X] Configuration failed: $_"
        throw
    }
}

function Enable-RecycleBin {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param (
        [Parameter(Mandatory=$true)] [string]$TargetDomain,
        [Parameter(Mandatory=$true)] [hashtable]$FunctionalLevels
    )

    Write-Log "`n=== Configuring AD Recycle Bin ===" -Level INFO -Color Cyan

    try {
        Write-Log "-> Checking forest functional level..." -Level INFO
        Write-Log "  Current level: $($FunctionalLevels.ForestLevel)" -Level DEBUG
        if ($FunctionalLevels.ForestLevel -lt 2008.5) {
            Write-Log "[!] Forest functional level is not sufficient (minimum: Windows Server 2008 R2)." -Level WARN
            Write-Log "[!] Please raise the forest functional level before enabling the Recycle Bin." -Level WARN
            Write-Log "[!] Skipping Recycle Bin configuration. Other tasks will continue." -Level WARN
            return
        }

        $recycleBinFeature = Get-ADOptionalFeature -Filter {Name -eq 'Recycle Bin Feature'}

        if ($recycleBinFeature.EnabledScopes) {
            Write-Log "[OK] Active Directory Recycle Bin is already enabled." -Level SUCCESS
        } else {
            Write-Log "[!] Enabling Active Directory Recycle Bin..." -Level WARN
            try {
                if ($PSCmdlet.ShouldProcess($TargetDomain, 'Enable AD Recycle Bin (irreversible)')) {
                    Add-JournalEntry -Type Irreversible -Description 'AD Recycle Bin enabled (cannot be disabled)'
                    Enable-ADOptionalFeature -Identity $recycleBinFeature -Scope ForestOrConfigurationSet -Target $TargetDomain -Confirm:$false
                    Write-Log "[OK] Active Directory Recycle Bin has been successfully enabled." -Level SUCCESS
                }
            } catch {
                Write-Log "[X] An error occurred while enabling the Recycle Bin: $($_.Exception.Message)" -Level ERROR
            }
        }

        if ($WhatIfPreference) { return }

        Write-Log "-> Performing final check of Recycle Bin status..." -Level INFO -Color Cyan
        $recycleBinFeature = Get-ADOptionalFeature -Filter {Name -eq 'Recycle Bin Feature'}
        if ($recycleBinFeature.EnabledScopes) {
            Write-Log "[OK] Active Directory Recycle Bin is enabled." -Level SUCCESS
        } else {
            Write-Log "[X] Active Directory Recycle Bin could not be enabled." -Level ERROR
        }
    } catch {
        Write-Error "[X] Recycle Bin configuration failed: $_"
        throw
    }
}

function Enable-LAPS {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory=$true)] [string]$TargetDomain
    )

    try {
        Write-Log "`n=== Configuring LAPS ===" -Level INFO -Color Cyan
        Write-Log "Target Domain: $TargetDomain" -Level INFO

        $lapsFeature = Get-Command -Module LAPS
        if ($lapsFeature) {
            if ($PSCmdlet.ShouldProcess('AD Schema', 'Update LAPS schema')) {
                Add-JournalEntry -Type Irreversible -Description 'LAPS AD schema extended (cannot be reverted)'
                Update-LapsADSchema -Verbose -Confirm:$false
                Write-Log "[!] Updating LAPS AD Schema..." -Level WARN
            }

            $domainDN = (Get-ADDomain $TargetDomain).DistinguishedName
            $workstationsOU = @(
                @{ Name = "$TargetDomain\LAPS-Pwd-Read-T2"; Path = "OU=Workstations,OU=_Tier2,$domainDN" }
                @{ Name = "$TargetDomain\LAPS-Pwd-Read-T0"; Path = "OU=PAW,OU=_Tier0,$domainDN" }
            )
            foreach ($w in $workstationsOU) {
                if (-not $PSCmdlet.ShouldProcess($w.Path, "Set LAPS permissions for $($w.Name)")) { continue }
                try {
                    Add-JournalEntry -Type AdAcl -Description "ACL of $($w.Path) (LAPS permissions)" -Data @{
                        Dn = $w.Path; Sddl = (Get-Acl -Path "AD:$($w.Path)" -ErrorAction Stop).Sddl
                    }
                    Set-LapsADComputerSelfPermission -Identity $w.Path -ErrorAction Stop | Out-Null
                    Write-Log "[OK] LAPS computer self permission set on $($w.Path)" -Level SUCCESS
                    Set-LapsADReadPasswordPermission -Identity $w.Path -AllowedPrincipals $w.Name -ErrorAction Stop | Out-Null
                    Write-Log "[OK] LAPS password read permission set for $($w.Name)" -Level SUCCESS
                    Write-Log "[!] IMPORTANT: add $($w.Name) to 'Configure authorized password decryptors' in the LAPS-Enabled GPO" -Level WARN
                } catch {
                    Write-Log "[X] LAPS permissions failed on $($w.Path): $($_.Exception.Message)" -Level ERROR
                }
            }
        } else {
            Write-Log "[X] LAPS is not installed." -Level ERROR
        }
    } catch {
        Write-Error "[X] LAPS configuration failed: $_"
        throw
    }
}

function Set-KerberosEncryptionTypes {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    try {
        Write-Log "`n=== Setting msDS-SupportedEncryptionTypes for krbtgt and Domain Controllers ===" -Level INFO -Color Cyan

        $encryptionTypes = @{
            0x1  = "DES_CBC_CRC"
            0x2  = "DES_CBC_MD5"
            0x4  = "RC4"
            0x8  = "AES 128"
            0x10 = "AES 256"
        }
        $newEncryptionTypes = 0x18

        function Update-EncryptionTypes {
            param(
                [Parameter(Mandatory=$true)] $Account,
                [Parameter(Mandatory=$true)] [string]$AccountName
            )

            $currentEncryptionTypes = if ($null -eq $Account."msDS-SupportedEncryptionTypes") { 0 } else { $Account."msDS-SupportedEncryptionTypes" }

            Write-Log "`n-> $AccountName" -Level INFO
            Write-Log "  Current Encryption Types (Decimal: $currentEncryptionTypes, Hex: 0x$($currentEncryptionTypes.ToString('X')))" -Level DEBUG
            Write-Log "  Supported Encryption Types:" -Level DEBUG

            $supportedTypes = @()
            foreach ($type in $encryptionTypes.GetEnumerator()) {
                if ($currentEncryptionTypes -band $type.Key) { $supportedTypes += $type.Value }
            }

            if ($supportedTypes.Count -eq 0) {
                Write-Log "    Not defined - defaults to RC4_HMAC_MD5" -Level DEBUG
            } else {
                $supportedTypes | ForEach-Object { Write-Log "    $_" -Level DEBUG }
            }

            if ($currentEncryptionTypes -eq $newEncryptionTypes) {
                Write-Log "  [OK] Encryption types already configured correctly" -Level SUCCESS
                return
            }
            if (-not $PSCmdlet.ShouldProcess($AccountName, 'Set msDS-SupportedEncryptionTypes = 0x18 (AES only)')) { return }
            try {
                Add-JournalEntry -Type AdAttribute -Description "msDS-SupportedEncryptionTypes of $AccountName" -Data @{
                    Dn = $Account.DistinguishedName; Attribute = 'msDS-SupportedEncryptionTypes'
                    Existed = ($null -ne $Account."msDS-SupportedEncryptionTypes"); Kind = 'Int'
                    OldValue = $Account."msDS-SupportedEncryptionTypes"
                }
                Set-ADObject -Identity $Account.DistinguishedName -Replace @{"msDS-SupportedEncryptionTypes" = $newEncryptionTypes} -ErrorAction Stop
                Write-Log "  [OK] msDS-SupportedEncryptionTypes set to 0x18 (AES 128 / AES 256)" -Level SUCCESS
            } catch {
                Write-Log "  [X] Failed to update msDS-SupportedEncryptionTypes of ${AccountName}: $($_.Exception.Message)" -Level ERROR
            }
        }

        Write-Log "`n=== Configuring krbtgt account ===" -Level INFO -Color Cyan
        $krbtgtAccount = Get-ADObject -Filter {Name -eq "krbtgt"} -Property msDS-SupportedEncryptionTypes
        if ($krbtgtAccount) {
            Update-EncryptionTypes -Account $krbtgtAccount -AccountName "krbtgt"
        } else {
            Write-Log "[X] krbtgt account not found." -Level ERROR
        }

        Write-Log "`n=== Configuring Domain Controllers ===" -Level INFO -Color Cyan
        $domainControllers = Get-ADComputer -Filter {PrimaryGroupID -eq 516} -Property msDS-SupportedEncryptionTypes

        if ($domainControllers) {
            Write-Log "Found $($domainControllers.Count) Domain Controller(s)" -Level INFO
            foreach ($dc in $domainControllers) {
                Update-EncryptionTypes -Account $dc -AccountName $dc.Name
            }
        } else {
            Write-Log "[!] No Domain Controllers found." -Level WARN
        }
    } catch {
        Write-Error "[X] Failed to set msDS-SupportedEncryptionTypes: $_"
        throw
    }
}

function Install-BitLockerTools {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    try {
        Write-Log "`n=== Installing BitLocker RSAT Features ===" -Level INFO -Color Cyan

        $requiredFeatures = @(
            "RSAT-Feature-Tools-BitLocker",
            "RSAT-Feature-Tools-BitLocker-RemoteAdminTool",
            "RSAT-Feature-Tools-BitLocker-BdeAducExt"
        )

        Write-Log "-> Checking and installing BitLocker RSAT features..." -Level INFO

        foreach ($feature in $requiredFeatures) {
            $installed = Get-WindowsFeature -Name $feature -ErrorAction SilentlyContinue
            if (-not $installed -or $installed.InstallState -ne "Installed") {
                Write-Log "  Installing: $feature" -Level DEBUG
                if ($PSCmdlet.ShouldProcess($feature, 'Install-WindowsFeature')) {
                    Install-WindowsFeature -Name $feature -IncludeAllSubFeature -IncludeManagementTools -ErrorAction Stop
                    Write-Log "  [OK] $feature installed successfully" -Level SUCCESS
                }
            } else {
                Write-Log "  [OK] $feature is already installed" -Level SUCCESS
            }
        }

        Write-Log "`n[OK] All BitLocker RSAT features are now installed!" -Level SUCCESS
    } catch {
        Write-Error "[X] Failed to install BitLocker RSAT features: $_"
        throw
    }
}


function Set-TierOUDelegation {
    <#
    .SYNOPSIS Delegate FullControl on a tier OU to its admin group, and deny writes from other tier admin groups.
    .DESCRIPTION
        Implements the cross-tier isolation principle: only the admin group for tier N
        can modify objects in tier N's OU. Other tier admin groups receive an explicit Deny on Write.
        Run after Initialize-ADStructure.
    .PARAMETER TierName
        e.g. Tier0, Tier1, Tier2, Tier1_Legacy
    .PARAMETER AdminGroupName
        SamAccountName of the group that owns this tier (will be created if missing).
    .PARAMETER OtherTierAdminGroups
        SamAccountNames of admin groups for the other tiers (Deny applied).
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory)] [string]$TierName,
        [Parameter(Mandatory)] [string]$RootDN,
        [Parameter(Mandatory)] [string]$AdminGroupName,
        [Parameter()]          [string[]]$OtherTierAdminGroups = @()
    )

    Write-Log "`n=== Delegating $TierName OU ===" -Level INFO
    $tierOU = "OU=_$TierName,$RootDN"

    try {
        $ouObj = Get-ADOrganizationalUnit -Identity $tierOU -ErrorAction Stop
    } catch {
        $level = if ($WhatIfPreference) { 'WARN' } else { 'ERROR' }
        Write-Log "  [X] Tier OU not found: $tierOU" -Level $level
        Write-Log "      Run Initialize-ADStructure first." -Level WARN
        return
    }

    # Resolve admin group SID (create if missing under Groups OU of the tier)
    $adminGroup = Get-ADGroup -Filter "Name -eq '$AdminGroupName'" -ErrorAction SilentlyContinue
    if (-not $adminGroup) {
        $groupsOU = "OU=Groups,$tierOU"
        Write-Log "  -> Creating admin group $AdminGroupName in $groupsOU" -Level INFO
        if ($PSCmdlet.ShouldProcess($AdminGroupName, "Create DomainLocal admin group in $groupsOU")) {
            try {
                New-ADGroup -Name $AdminGroupName -GroupScope DomainLocal -GroupCategory Security -Path $groupsOU -ErrorAction Stop
                $adminGroup = Get-ADGroup -Filter "Name -eq '$AdminGroupName'"
                Add-JournalEntry -Type AdObjectCreated -Data @{ Dn = $adminGroup.DistinguishedName; ObjectClass = 'group' }
            } catch {
                Write-Log "  [X] Failed to create $AdminGroupName : $($_.Exception.Message)" -Level ERROR
                return
            }
        }
    }

    if (-not $adminGroup) {
        Write-Log "  [!] Skipping ACL changes (admin group unavailable, possibly due to -WhatIf)" -Level WARN
        return
    }

    $adminSid = New-Object System.Security.Principal.SecurityIdentifier($adminGroup.SID)

    # Resolve other tier admin SIDs for Deny entries
    $denySids = @()
    foreach ($otherName in $OtherTierAdminGroups) {
        $g = Get-ADGroup -Filter "Name -eq '$otherName'" -ErrorAction SilentlyContinue
        if ($g) {
            $denySids += [PSCustomObject]@{ Name = $otherName; Sid = (New-Object System.Security.Principal.SecurityIdentifier($g.SID)) }
        } else {
            Write-Log "  [!] Other-tier admin group not found (skipped): $otherName" -Level WARN
        }
    }

    $aclPath = "AD:$tierOU"
    $acl = Get-Acl -Path $aclPath
    $originalSddl = $acl.Sddl

    # Allow FullControl for the tier admin group (inherit to descendants)
    $allRights = [System.DirectoryServices.ActiveDirectoryRights]::GenericAll
    $allowAce = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        $adminSid,
        $allRights,
        [System.Security.AccessControl.AccessControlType]::Allow,
        [System.DirectoryServices.ActiveDirectorySecurityInheritance]::All
    )
    $acl.AddAccessRule($allowAce)

    # Deny WriteProperty / CreateChild / DeleteChild / WriteDacl / WriteOwner for cross-tier admin groups
    $denyRights = [System.DirectoryServices.ActiveDirectoryRights]'WriteProperty,CreateChild,DeleteChild,WriteDacl,WriteOwner'
    foreach ($entry in $denySids) {
        $denyAce = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
            $entry.Sid,
            $denyRights,
            [System.Security.AccessControl.AccessControlType]::Deny,
            [System.DirectoryServices.ActiveDirectorySecurityInheritance]::All
        )
        $acl.AddAccessRule($denyAce)
        Write-Log "  -> Deny cross-tier writes for $($entry.Name)" -Level INFO
    }

    if ($PSCmdlet.ShouldProcess($tierOU, "Apply ACL: Allow $AdminGroupName / Deny $($OtherTierAdminGroups -join ', ')")) {
        try {
            Add-JournalEntry -Type AdAcl -Description "ACL of $tierOU (tier delegation)" -Data @{ Dn = $tierOU; Sddl = $originalSddl }
            Set-Acl -Path $aclPath -AclObject $acl -ErrorAction Stop
            Write-Log "  [OK] ACL applied to $tierOU" -Level SUCCESS
        } catch {
            Write-Log "  [X] Set-Acl failed: $($_.Exception.Message)" -Level ERROR
            throw
        }
    }
}


function New-Tier0AuthenticationPolicySilo {
    <#
    .SYNOPSIS Create or update the Tier 0 Authentication Policy and Silo from a config file.
    .DESCRIPTION
        Reads policy name, silo name, mode (Audit/Enforce), TGT lifetime, and member SamAccountNames
        from a JSON config file (Silo_config.json). Creates or updates the policy and silo, then
        performs an ADDITIVE assignment of members:
          - Accounts listed in the config but not yet assigned to the silo are added.
          - Accounts already assigned to the silo but absent from the config are NOT removed.

        The policy enforces two SDDL conditions on the resource side:
          - userAllowedToAuthenticateFrom:(@USER.ad://ext/AuthenticationSilo == "<SiloName>")
          - ComputerAllowedToAuthenticateTo:(@USER.ad://ext/AuthenticationSilo == "<SiloName>")

        Audit mode is the recommended default. Switch to Enforce only after confirming that no
        legitimate authentication is denied. The mode is read from the JSON; this function
        does not expose a -Mode parameter.

        Prerequisite (one-time, via GPO on DCs): "KDC support for claims, compound authentication
        and Kerberos armoring" set to "Always provide claims".

    .PARAMETER FunctionalLevels
        Hashtable with DomainLevel / ForestLevel produced by Test-FunctionalLevel.

    .PARAMETER SiloConfigPath
        Path to Silo_config.json.

    .EXAMPLE
        New-Tier0AuthenticationPolicySilo -FunctionalLevels $fl -SiloConfigPath .\Config\Silo_config.json
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory)] [hashtable]$FunctionalLevels,
        [Parameter(Mandatory)]
        [ValidateScript({
            if (Test-Path -Path $_ -PathType Leaf) { return $true }
            throw "SiloConfigPath does not point to an existing file: '$_'"
        })]
        [string]$SiloConfigPath
    )

    # --- Load config ---
    try {
        $cfg = Get-Content -Path $SiloConfigPath -Raw | ConvertFrom-Json -ErrorAction Stop
    } catch {
        Write-Log "  [X] Failed to read $SiloConfigPath : $($_.Exception.Message)" -Level ERROR
        throw
    }

    $PolicyName         = if ($cfg.PolicyName)         { $cfg.PolicyName }         else { 'Tier0-AuthPolicy' }
    $SiloName           = if ($cfg.SiloName)           { $cfg.SiloName }           else { 'Tier0-Silo' }
    $Mode               = if ($cfg.Mode)               { $cfg.Mode }               else { 'Audit' }
    $TGTLifetimeMinutes = if ($cfg.TGTLifetimeMinutes) { [int]$cfg.TGTLifetimeMinutes } else { 45 }

    if ($Mode -notin @('Audit', 'Enforce')) {
        Write-Log "  [X] Invalid Mode '$Mode' in config (must be 'Audit' or 'Enforce')" -Level ERROR
        throw "Invalid Silo Mode: $Mode"
    }

    Write-Log "`n=== Tier 0 Authentication Policy Silo ($Mode mode) ===" -Level INFO
    Write-Log "Config file: $SiloConfigPath" -Level INFO

    if ($FunctionalLevels.DomainLevel -lt 2012.5) {
        Write-Log "  [!] Domain Functional Level >= 2012R2 required (current: $($FunctionalLevels.DomainLevel))" -Level WARN
        Write-Log "  [!] Skipping silo creation. Raise DFL first." -Level WARN
        return
    }

    # SDDL conditions on the resource side 
    $userAllowedToAuthenticateFrom = "O:SYG:SYD:(XA;OICI;CR;;;WD;(@USER.ad://ext/AuthenticationSilo == ""$SiloName""))"
    $computerAllowedToAuthTo = "O:SYG:SYD:(XA;OICI;CR;;;WD;(@USER.ad://ext/AuthenticationSilo == ""$SiloName""))"
    $enforce = ($Mode -eq 'Enforce')

    # ---- Policy ----
    $existingPolicy = Get-ADAuthenticationPolicy -Filter "Name -eq '$PolicyName'" -ErrorAction SilentlyContinue
    if ($existingPolicy) {
        Write-Log "  [=] Policy '$PolicyName' already exists; updating Mode and SDDL conditions" -Level INFO
        if ($PSCmdlet.ShouldProcess($PolicyName, "Set Mode=$Mode (Enforce=$enforce) and SDDL conditions")) {
            try {
                Set-ADAuthenticationPolicy -Identity $PolicyName `
                    -Enforce:$enforce `
                    -UserAllowedToAuthenticateFrom $userAllowedToAuthenticateFrom `
                    -ComputerAllowedToAuthenticateTo $computerAllowedToAuthTo `
                    -ErrorAction Stop
                Add-JournalEntry -Type Irreversible -Description "Authentication policy '$PolicyName' updated (Enforce/conditions): previous settings not recorded, review manually"
                Write-Log "  [OK] Policy updated: Enforce=$enforce, conditions set" -Level SUCCESS
            } catch {
                Write-Log "  [X] Failed to update policy: $($_.Exception.Message)" -Level ERROR
                throw
            }
        }
    } else {
        if ($PSCmdlet.ShouldProcess($PolicyName, "Create Authentication Policy ($Mode mode)")) {
            try {
                New-ADAuthenticationPolicy -Name $PolicyName `
                    -Description "Tier 0 access policy. Restricts inbound authentication to members of the Tier 0 silo. Managed by Sec_AD." `
                    -UserTGTLifetimeMins $TGTLifetimeMinutes `
                    -ComputerTGTLifetimeMins $TGTLifetimeMinutes `
                    -ServiceTGTLifetimeMins $TGTLifetimeMinutes `
                    -UserAllowedToAuthenticateFrom $userAllowedToAuthenticateFrom `
                    -ComputerAllowedToAuthenticateTo $computerAllowedToAuthTo `
                    -Enforce:$enforce `
                    -ErrorAction Stop
                $createdPolicy = Get-ADAuthenticationPolicy -Identity $PolicyName -ErrorAction SilentlyContinue
                if ($createdPolicy) {
                    Add-JournalEntry -Type AdObjectCreated -Description "Authentication policy $PolicyName" -Data @{ Dn = $createdPolicy.DistinguishedName; ObjectClass = 'msDS-AuthNPolicy' }
                }
                Write-Log "  [OK] Policy created: $PolicyName (TGT lifetime: ${TGTLifetimeMinutes}m, Enforce=$enforce)" -Level SUCCESS
                Write-Log "      Condition (User -> Tier 0)  : user.AuthenticationSilo == '$SiloName'" -Level INFO
                Write-Log "      Condition (Device -> Tier 0): device.AuthenticationSilo == '$SiloName'" -Level INFO
            } catch {
                Write-Log "  [X] Failed to create policy: $($_.Exception.Message)" -Level ERROR
                throw
            }
        }
    }

    # ---- Silo ----
    $existingSilo = Get-ADAuthenticationPolicySilo -Filter "Name -eq '$SiloName'" -ErrorAction SilentlyContinue
    if ($existingSilo) {
        Write-Log "  [=] Silo '$SiloName' already exists; updating Mode" -Level INFO
        if ($PSCmdlet.ShouldProcess($SiloName, "Set Mode=$Mode (Enforce=$enforce)")) {
            try {
                Set-ADAuthenticationPolicySilo -Identity $SiloName -Enforce:$enforce -ErrorAction Stop
                Add-JournalEntry -Type Irreversible -Description "Authentication policy silo '$SiloName' updated (Enforce): previous mode not recorded, review manually"
                Write-Log "  [OK] Silo updated: Enforce=$enforce" -Level SUCCESS
            } catch {
                Write-Log "  [X] Failed to update silo: $($_.Exception.Message)" -Level ERROR
                throw
            }
        }
    } else {
        if ($PSCmdlet.ShouldProcess($SiloName, "Create Authentication Policy Silo ($Mode mode)")) {
            try {
                New-ADAuthenticationPolicySilo -Name $SiloName `
                    -Description "Tier 0 silo. Membership defines what user.AuthenticationSilo and device.AuthenticationSilo will report. Managed by Sec_AD." `
                    -UserAuthenticationPolicy $PolicyName `
                    -ComputerAuthenticationPolicy $PolicyName `
                    -ServiceAuthenticationPolicy $PolicyName `
                    -Enforce:$enforce `
                    -ErrorAction Stop
                $createdSilo = Get-ADAuthenticationPolicySilo -Identity $SiloName -ErrorAction SilentlyContinue
                if ($createdSilo) {
                    Add-JournalEntry -Type AdObjectCreated -Description "Authentication policy silo $SiloName" -Data @{ Dn = $createdSilo.DistinguishedName; ObjectClass = 'msDS-AuthNPolicySilo' }
                }
                Write-Log "  [OK] Silo created: $SiloName (Enforce=$enforce)" -Level SUCCESS
            } catch {
                Write-Log "  [X] Failed to create silo: $($_.Exception.Message)" -Level ERROR
                throw
            }
        }
    }

    # ---- Members (additive) ----
    # Flatten Users/Computers/Services into one list. Sections are for readability only.
    $allMembers = @()
    if ($cfg.Members) {
        foreach ($section in @('Users', 'Computers', 'Services')) {
            if ($cfg.Members.PSObject.Properties.Name -contains $section) {
                $allMembers += @($cfg.Members.$section | Where-Object { $_ -and -not $_.StartsWith('_') })
            }
        }
    }
    $allMembers = $allMembers | Where-Object { $_ } | Select-Object -Unique

    Write-Log "`n-> Member assignment (additive): $($allMembers.Count) account(s) in config" -Level INFO

    if ($allMembers.Count -gt 0) {
        # Read current silo members once for idempotence check
        $currentlyAssigned = @()
        try {
            $siloDN = (Get-ADAuthenticationPolicySilo -Filter "Name -eq '$SiloName'" -ErrorAction Stop).DistinguishedName
            $currentlyAssigned = @(Get-ADObject -Filter { msDS-AssignedAuthNPolicySilo -eq $siloDN } `
                                       -ErrorAction SilentlyContinue |
                                   ForEach-Object { $_.distinguishedName })
        } catch {
            Write-Log "  [!] Could not enumerate current silo members (skipping duplicate detection): $($_.Exception.Message)" -Level WARN
        }

        # -Filter returns nothing for a missing silo, -Identity would throw
        $silo = Get-ADAuthenticationPolicySilo -Filter "Name -eq '$SiloName'" -ErrorAction SilentlyContinue
        if (-not $silo) {
            Write-Log "  [!] Silo not found post-creation (probably -WhatIf). Skipping member assignment." -Level WARN
        } else {
            foreach ($sam in $allMembers) {
                $obj = $null
                try {
                    $obj = Get-ADUser     -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue
                    if (-not $obj) {
                        $obj = Get-ADComputer -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue
                    }
                } catch {
                    Write-Log "  [!] Lookup of $sam failed: $($_.Exception.Message)" -Level WARN
                }

                if (-not $obj) {
                    Write-Log "  [X] Account not found: $sam" -Level ERROR
                    continue
                }

                if ($obj.DistinguishedName -in $currentlyAssigned) {
                    Write-Log "  [=] Already assigned: $sam" -Level INFO
                    continue
                }

                if ($PSCmdlet.ShouldProcess($sam, "Grant silo access and assign silo '$SiloName' / policy '$PolicyName'")) {
                    try {
                        Grant-ADAuthenticationPolicySiloAccess -Identity $silo -Account $obj.SamAccountName -ErrorAction Stop
                        Set-ADAccountAuthenticationPolicySilo -Identity $obj -AuthenticationPolicySilo $SiloName -ErrorAction Stop
                        Set-ADAccountAuthenticationPolicySilo -Identity $obj -AuthenticationPolicy $PolicyName -ErrorAction SilentlyContinue
                        Add-JournalEntry -Type SiloMember -Description "Silo ${SiloName}: $sam" -Data @{ Dn = $obj.DistinguishedName; Sam = $obj.SamAccountName; Silo = $SiloName }
                        Write-Log "  [OK] Assigned: $sam" -Level SUCCESS
                    } catch {
                        Write-Log "  [X] Failed to assign $sam : $($_.Exception.Message)" -Level ERROR
                    }
                }
            }
        }
    } else {
        Write-Log "  [!] No members declared in config. Silo created/updated but empty." -Level WARN
        Write-Log "      Add SamAccountNames to '$SiloConfigPath' under Members.Users / Computers / Services." -Level WARN
    }

    Write-Log "`n  [!] Next steps:" -Level WARN
    Write-Log "      1. Ensure 'KDC support for claims, compound authentication and Kerberos armoring'" -Level WARN
    Write-Log "         is set to 'Always provide claims' on Domain Controllers (GPO)." -Level WARN
    if ($Mode -eq 'Audit') {
        Write-Log "      2. Monitor DC events 105/305 (silo/policy), 4625, 4768, 4769, 4770." -Level WARN
        Write-Log "      3. When audit shows no unexpected denials, set Mode='Enforce' in $SiloConfigPath and re-run." -Level WARN
    } else {
        Write-Log "      [!] ENFORCE MODE ACTIVE -- authentication failures will BLOCK access." -Level WARN
        Write-Log "      To revert: set Mode='Audit' in $SiloConfigPath and re-run." -Level WARN
    }
}

function Add-Tier0SiloMember {
    <#
    .SYNOPSIS Add an account (user, computer, or service) to the Tier 0 silo.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory)] [string]$Identity,
        [Parameter()]          [string]$SiloName = 'Tier0-Silo',
        [Parameter()]          [string]$PolicyName = 'Tier0-AuthPolicy'
    )

    try {
        $silo = Get-ADAuthenticationPolicySilo -Identity $SiloName -ErrorAction Stop
    } catch {
        Write-Log "  [X] Silo not found: $SiloName" -Level ERROR
        return
    }

    # Try resolving as user, then computer
    $obj = Get-ADUser -Filter "SamAccountName -eq '$Identity'" -ErrorAction SilentlyContinue
    if (-not $obj) {
        $obj = Get-ADComputer -Filter "SamAccountName -eq '$Identity'" -ErrorAction SilentlyContinue
    }
    if (-not $obj) {
        Write-Log "  [X] Identity not found as user or computer: $Identity" -Level ERROR
        return
    }

    if ($PSCmdlet.ShouldProcess($Identity, "Grant silo '$SiloName' and assign policy '$PolicyName'")) {
        try {
            Grant-ADAuthenticationPolicySiloAccess -Identity $silo -Account $obj.SamAccountName -ErrorAction Stop
            Set-ADAccountAuthenticationPolicySilo -Identity $obj -AuthenticationPolicySilo $SiloName -ErrorAction Stop
            Set-ADAccountAuthenticationPolicySilo -Identity $obj -AuthenticationPolicy $PolicyName -ErrorAction SilentlyContinue
            Add-JournalEntry -Type SiloMember -Description "Silo ${SiloName}: $Identity" -Data @{ Dn = $obj.DistinguishedName; Sam = $obj.SamAccountName; Silo = $SiloName }
            Write-Log "  [OK] $Identity assigned to silo $SiloName" -Level SUCCESS
        } catch {
            Write-Log "  [X] Failed to assign $Identity : $($_.Exception.Message)" -Level ERROR
            throw
        }
    }
}


function Lock-PreWindows2000Group {
    <#
    .SYNOPSIS Empty the 'Pre-Windows 2000 Compatible Access' group (S-1-5-32-554).
    .DESCRIPTION
        This built-in group historically grants read access to user/group attributes anonymously
        when 'Anonymous Logon' is a member. Removing all members (especially 'Authenticated Users'
        and 'Anonymous Logon') is a known hardening recommendation (ANSSI, MS).
        Every removal is recorded in the rollback journal.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    Write-Log "`n=== Locking down 'Pre-Windows 2000 Compatible Access' ===" -Level INFO

    $sid = 'S-1-5-32-554'
    try {
        $group = Get-ADGroup -Identity $sid -Properties member -ErrorAction Stop
    } catch {
        Write-Log "  [X] Could not resolve built-in group SID $sid : $($_.Exception.Message)" -Level ERROR
        return
    }

    # Work on the 'member' DNs: Get-/Remove-ADGroupMember fail on foreign security principals
    # such as Authenticated Users (S-1-5-11) or Anonymous Logon (S-1-5-7).
    $members = @($group.member | Where-Object { $_ })
    if ($members.Count -eq 0) {
        Write-Log "  [OK] Group is already empty" -Level SUCCESS
        return
    }

    Write-Log "  Current members ($($members.Count)):" -Level INFO
    foreach ($dn in $members) {
        $name = ($dn -split ',')[0] -replace '^CN=', ''
        if ($name -like 'S-1-*') {
            try {
                $name = ([System.Security.Principal.SecurityIdentifier]$name).Translate([System.Security.Principal.NTAccount]).Value
            } catch {
                Write-Log "    [!] Unresolved SID: $name" -Level DEBUG
            }
        }
        Write-Log "    - $name" -Level INFO

        if ($PSCmdlet.ShouldProcess($name, "Remove from Pre-Windows 2000 Compatible Access")) {
            try {
                Set-ADObject -Identity $group.DistinguishedName -Remove @{ member = $dn } -Confirm:$false -ErrorAction Stop
                Add-JournalEntry -Type GroupMember -Description "Pre-Windows 2000 Compatible Access: $name" -Data @{
                    Group = $group.DistinguishedName; Member = $dn; Action = 'Removed'
                }
                Write-Log "    [OK] Removed: $name" -Level SUCCESS
            } catch {
                Write-Log "    [X] Failed to remove ${name}: $($_.Exception.Message)" -Level ERROR
            }
        }
    }
}


function Get-PrivilegedGroupIdentity {
    <# Domain / Enterprise / Schema Admins by SID: their names are localized.
       Enterprise and Schema Admins only exist in the forest root domain. #>
    [CmdletBinding()]
    param()
    $domain = Get-ADDomain -ErrorAction Stop
    $root   = Get-ADDomain -Identity (Get-ADForest -ErrorAction Stop).RootDomain -ErrorAction Stop
    [PSCustomObject]@{ Identity = "$($domain.DomainSID)-512"; Server = $domain.DNSRoot }
    [PSCustomObject]@{ Identity = "$($root.DomainSID)-519";   Server = $root.DNSRoot }
    [PSCustomObject]@{ Identity = "$($root.DomainSID)-518";   Server = $root.DNSRoot }
}

function Get-PrivilegedGroupAudit {
    <#
    .SYNOPSIS List members of Domain Admins / Enterprise Admins / Schema Admins.
    .DESCRIPTION
        Read-only audit. Recommends review/removal for any human account that isn't
        an emergency-use ('break-glass') account. Returns a structured report.
        Without -GroupNames the three groups are resolved by SID (works on any AD language).
    #>
    [CmdletBinding()]
    param(
        [Parameter()] [string[]]$GroupNames,
        [Parameter()] [string]$ReportPath
    )

    Write-Log "`n=== Privileged Group Audit ===" -Level INFO
    $report = [System.Collections.Generic.List[object]]::new()

    $targets = if ($GroupNames) {
        $GroupNames | ForEach-Object { [PSCustomObject]@{ Identity = $_; Server = $null } }
    } else {
        Get-PrivilegedGroupIdentity
    }

    foreach ($target in $targets) {
        $srv = @{}
        if ($target.Server) { $srv.Server = $target.Server }
        try {
            $group = Get-ADGroup -Identity $target.Identity @srv -ErrorAction Stop
            $members = @(Get-ADGroupMember -Identity $group @srv -Recursive -ErrorAction Stop)
        } catch {
            Write-Log "  [!] Group not found or unreadable: $($target.Identity) ($($_.Exception.Message))" -Level WARN
            continue
        }

        Write-Log "`n  [$($group.Name)] $($members.Count) member(s)" -Level INFO
        foreach ($m in $members) {
            $userObj = $null
            try {
                if ($m.objectClass -eq 'user') {
                    $userObj = Get-ADUser -Identity $m.distinguishedName @srv -Properties LastLogonDate, PasswordLastSet, Enabled, Description -ErrorAction Stop
                }
            } catch {
                Write-Log "  [!] Could not read $($m.SamAccountName): $($_.Exception.Message)" -Level WARN
            }

            $entry = [PSCustomObject]@{
                Group           = $group.Name
                Member          = $m.SamAccountName
                ObjectClass     = $m.objectClass
                DistinguishedName = $m.distinguishedName
                Enabled         = if ($userObj) { $userObj.Enabled } else { $null }
                LastLogonDate   = if ($userObj) { $userObj.LastLogonDate } else { $null }
                PasswordLastSet = if ($userObj) { $userObj.PasswordLastSet } else { $null }
                Description     = if ($userObj) { $userObj.Description } else { $null }
                Recommendation  = ''
            }

            # Heuristic recommendations
            if ("$($m.SID)" -match '-500$') {
                $entry.Recommendation = 'Built-in Administrator: keep as break-glass (offline credentials, MFA, monitored).'
            } elseif ($m.objectClass -eq 'user') {
                $entry.Recommendation = 'Review: human accounts should not be permanent members; use just-in-time elevation.'
            } elseif ($m.objectClass -eq 'group') {
                $entry.Recommendation = 'Nested group: enumerate recursively; flat membership is preferred for privileged groups.'
            }

            $report.Add($entry)
            Write-Log "    - $($entry.Member) ($($entry.ObjectClass), enabled=$($entry.Enabled))" -Level INFO
            if ($entry.Recommendation) {
                Write-Log "      => $($entry.Recommendation)" -Level WARN
            }
        }
    }

    if ($ReportPath) {
        $report | ConvertTo-Json -Depth 5 | Set-Content -Path $ReportPath -Encoding UTF8 -WhatIf:$false -Confirm:$false
        Write-Log "`n  [OK] Report saved: $ReportPath" -Level SUCCESS
    }

    return $report
}

function Remove-PrivilegedGroupMember {
    <#
    .SYNOPSIS Remove a member from a privileged group, with safety checks.
    .DESCRIPTION
        Refuses to remove the built-in Administrator account (RID 500, whatever its name) by default
        (-AllowAdministratorRemoval to override). -GroupName accepts a name or a SID.
        Always runs through ShouldProcess; combined with -Confirm:$true (default for High impact).
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)] [string]$GroupName,
        [Parameter(Mandatory)] [string]$MemberSamAccountName,
        [Parameter()] [switch]$AllowAdministratorRemoval
    )

    $memberObj = Get-ADObject -Filter "SamAccountName -eq '$MemberSamAccountName'" -Properties objectSid -ErrorAction SilentlyContinue |
                 Select-Object -First 1
    $isBuiltInAdmin = ($MemberSamAccountName -eq 'Administrator') -or ("$($memberObj.objectSid)" -match '-500$')
    if ($isBuiltInAdmin -and -not $AllowAdministratorRemoval) {
        Write-Log "  [X] Refusing to remove the built-in Administrator account '$MemberSamAccountName' (use -AllowAdministratorRemoval to override)" -Level ERROR
        return
    }

    try {
        $group = Get-ADGroup -Identity $GroupName -ErrorAction Stop
    } catch {
        Write-Log "  [X] Group not found: $GroupName" -Level ERROR
        return
    }

    if ($PSCmdlet.ShouldProcess("$MemberSamAccountName from $GroupName", 'Remove privileged group membership')) {
        try {
            Remove-ADGroupMember -Identity $group -Members $MemberSamAccountName -Confirm:$false -ErrorAction Stop
            if ($memberObj) {
                Add-JournalEntry -Type GroupMember -Description "${GroupName}: $MemberSamAccountName" -Data @{
                    Group = $group.DistinguishedName; Member = $memberObj.DistinguishedName; Action = 'Removed'
                }
            }
            Write-Log "  [OK] Removed $MemberSamAccountName from $GroupName" -Level SUCCESS
        } catch {
            Write-Log "  [X] Failed: $($_.Exception.Message)" -Level ERROR
            throw
        }
    }
}


function Set-Tier0AccountSensitive {
    <#
    .SYNOPSIS Mark Tier 0 user accounts as 'Account is sensitive and cannot be delegated'.
    .DESCRIPTION
        Sets the AccountNotDelegated flag on user accounts found in the _Tier0\Admins OU.
        This prevents the account's TGT from being forwarded to services for delegation,
        a key control against credential theft via Kerberos delegation abuse.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory)] [string]$RootDN,
        [Parameter()] [string]$Tier0AdminsOU
    )

    Write-Log "`n=== Setting AccountNotDelegated on Tier 0 admin accounts ===" -Level INFO

    if (-not $Tier0AdminsOU) {
        $Tier0AdminsOU = "OU=Admins,OU=_Tier0,$RootDN"
    }

    try {
        Get-ADOrganizationalUnit -Identity $Tier0AdminsOU -ErrorAction Stop | Out-Null
    } catch {
        $level = if ($WhatIfPreference) { 'WARN' } else { 'ERROR' }
        Write-Log "  [X] Tier 0 Admins OU not found: $Tier0AdminsOU" -Level $level
        return
    }

    $users = Get-ADUser -SearchBase $Tier0AdminsOU -Filter * -Properties AccountNotDelegated, Enabled
    if (-not $users) {
        Write-Log "  [!] No user accounts in $Tier0AdminsOU" -Level WARN
        return
    }

    foreach ($u in $users) {
        if ($u.AccountNotDelegated) {
            Write-Log "  [OK] $($u.SamAccountName): already sensitive" -Level SUCCESS
            continue
        }
        if ($PSCmdlet.ShouldProcess($u.SamAccountName, 'Set AccountNotDelegated = $true')) {
            try {
                Add-JournalEntry -Type AccountNotDelegated -Description "AccountNotDelegated of $($u.SamAccountName)" -Data @{
                    Dn = $u.DistinguishedName; OldValue = [bool]$u.AccountNotDelegated
                }
                Set-ADUser -Identity $u -AccountNotDelegated $true -ErrorAction Stop
                Write-Log "  [OK] $($u.SamAccountName): marked sensitive (cannot be delegated)" -Level SUCCESS
            } catch {
                Write-Log "  [X] $($u.SamAccountName): $($_.Exception.Message)" -Level ERROR
            }
        }
    }
}

function Add-Tier0ProtectedUsers {
    <#
    .SYNOPSIS Add the Tier 0 administrators to the 'Protected Users' group, keeping a rescue account outside.
    .DESCRIPTION
        Candidates: user accounts of the _Tier0\Admins OU, members of Tier0_Admins and members of
        Domain / Enterprise / Schema Admins. Never added:
          - the built-in Administrator (RID 500) and the accounts listed in -BreakGlassAccounts
          - disabled accounts and accounts carrying a servicePrincipalName (service accounts break
            under Protected Users: no NTLM, no delegation, no RC4/DES, 4 hour TGT)
        Nothing is done unless at least one rescue account (RID 500 or break-glass) is an enabled
        Domain Admin outside Protected Users. Every addition is recorded in the rollback journal.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory)] [string]$RootDN,
        [Parameter()] [string[]]$BreakGlassAccounts = @(),
        [Parameter()] [hashtable]$FunctionalLevels
    )

    Write-Log "`n=== Adding Tier 0 administrators to 'Protected Users' ===" -Level INFO -Color Cyan
    if ($FunctionalLevels -and $FunctionalLevels.DomainLevel -lt 2012.5) {
        Write-Log "  [!] Domain Functional Level 2012 R2 or later required for the DC side protections. Skipping." -Level WARN
        return
    }

    $domainSid = "$((Get-ADDomain -ErrorAction Stop).DomainSID)"
    $protected = Get-ADGroup -Identity "$domainSid-525" -ErrorAction Stop

    $candidates = @{}
    $ou = "OU=Admins,OU=_Tier0,$RootDN"
    try {
        foreach ($u in Get-ADUser -SearchBase $ou -Filter * -ErrorAction Stop) { $candidates[$u.DistinguishedName] = $true }
    } catch {
        Write-Log "  [!] Cannot read $ou : $($_.Exception.Message)" -Level WARN
    }
    $tier0Group = Get-ADGroup -Filter "Name -eq 'Tier0_Admins'" -ErrorAction SilentlyContinue
    if ($tier0Group) {
        foreach ($m in Get-ADGroupMember -Identity $tier0Group -Recursive -ErrorAction Stop) {
            if ($m.objectClass -eq 'user') { $candidates[$m.distinguishedName] = $true }
        }
    }
    foreach ($target in Get-PrivilegedGroupIdentity) {
        foreach ($m in Get-ADGroupMember -Identity $target.Identity -Server $target.Server -Recursive -ErrorAction Stop) {
            # accounts of another domain of the forest are handled when the script runs there
            if ($m.objectClass -eq 'user' -and "$($m.SID)" -like "$domainSid-*") { $candidates[$m.distinguishedName] = $true }
        }
    }

    $users = @(foreach ($dn in $candidates.Keys) {
        Get-ADUser -Identity $dn -Properties Enabled, ServicePrincipalName, MemberOf, SID -ErrorAction Stop
    })
    $isRescue = { param($u) "$($u.SID)" -like '*-500' -or $u.SamAccountName -in $BreakGlassAccounts }

    $domainAdmins = @(Get-ADGroupMember -Identity "$domainSid-512" -Recursive -ErrorAction Stop | ForEach-Object { $_.distinguishedName })
    $rescue = @($users | Where-Object {
        (& $isRescue $_) -and $_.Enabled -and $_.DistinguishedName -in $domainAdmins -and $_.MemberOf -notcontains $protected.DistinguishedName
    })
    if ($rescue.Count -eq 0) {
        Write-Log "  [X] No usable rescue account (enabled Domain Admin, outside Protected Users, RID 500 or listed in BreakGlassAccounts). Nothing changed." -Level ERROR
        return
    }
    Write-Log "  Rescue account(s) kept outside: $(($rescue | ForEach-Object { $_.SamAccountName }) -join ', ')" -Level INFO

    foreach ($u in ($users | Sort-Object SamAccountName)) {
        $name = $u.SamAccountName
        if (& $isRescue $u) { Write-Log "  [=] Rescue account, not added: $name" -Level INFO; continue }
        if (-not $u.Enabled) { Write-Log "  [=] Disabled, not added: $name" -Level INFO; continue }
        if (@($u.ServicePrincipalName | Where-Object { $_ }).Count -gt 0) {
            Write-Log "  [!] Has a servicePrincipalName (service account), not added: $name" -Level WARN; continue
        }
        if ($u.MemberOf -contains $protected.DistinguishedName) { Write-Log "  [=] Already member: $name" -Level INFO; continue }
        if (-not $PSCmdlet.ShouldProcess($name, "Add to '$($protected.Name)'")) { continue }
        try {
            Add-ADGroupMember -Identity $protected -Members $u.DistinguishedName -ErrorAction Stop
            Add-JournalEntry -Type GroupMemberAdded -Description "$($protected.Name): $name" -Data @{ Group = $protected.DistinguishedName; Member = $u.DistinguishedName }
            Write-Log "  [OK] Added: $name" -Level SUCCESS
        } catch {
            Write-Log "  [X] Failed to add ${name}: $($_.Exception.Message)" -Level ERROR
        }
    }
}

function Set-FineGrainedPasswordPolicies {
    <#
    .SYNOPSIS
        Create / update Fine-Grained Password Policies (PSO) from PSO_config.json and apply them to groups.

    .DESCRIPTION
        Replaces the local-only "password and lockout policy" idea of WindowsHardener by the
        domain-level equivalent: one PSO per population (tier admins, service accounts, standard users).
        Idempotent: a PSO whose settings already match is left untouched; subjects already linked are skipped.
        Every change is recorded in the rollback journal (PSO created / previous settings / subject added).

        Subjects are GLOBAL SECURITY GROUPS (SamAccountName). A missing group is skipped with a warning.
        The default Domain Policy (GptTmpl.inf of the Default Domain Policy) is NOT modified.

    .PARAMETER PsoConfigPath
        Path to PSO_config.json.
    .PARAMETER FunctionalLevels
        Hashtable returned by Test-FunctionalLevel. DomainLevel must be >= 2008.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory)] [string]$PsoConfigPath,
        [Parameter()] [hashtable]$FunctionalLevels
    )

    Write-Log "`n=== Configuring Fine-Grained Password Policies (PSO) ===" -Level INFO -Color Cyan

    if (-not (Test-Path $PsoConfigPath)) {
        Write-Log "  [X] PSO configuration not found: $PsoConfigPath" -Level ERROR
        throw "PSO configuration not found: $PsoConfigPath"
    }
    if ($FunctionalLevels -and $FunctionalLevels.DomainLevel -and $FunctionalLevels.DomainLevel -lt 2008) {
        Write-Log "  [!] Domain Functional Level >= 2008 required (current: $($FunctionalLevels.DomainLevel)). Skipping PSO." -Level WARN
        return
    }

    $cfg  = Get-Content -Path $PsoConfigPath -Raw | ConvertFrom-Json
    $psos = @($cfg.PSOs)
    if ($psos.Count -eq 0) { Write-Log '  [!] No PSO defined in configuration' -Level WARN; return }

    $precedences = @($psos | ForEach-Object { [int]$_.Precedence })
    if (($precedences | Select-Object -Unique).Count -ne $precedences.Count) {
        throw 'Duplicate Precedence values in PSO_config.json: each PSO needs a unique precedence.'
    }

    foreach ($p in $psos) {
        $name = [string]$p.Name
        Write-Log "`n-> PSO: $name (precedence $($p.Precedence))" -Level INFO

        try {
            $observation = [TimeSpan]::Parse([string]$p.LockoutObservationWindow)
            $duration    = [TimeSpan]::Parse([string]$p.LockoutDuration)
            if ($observation -gt $duration) {
                throw "LockoutObservationWindow ($observation) must not exceed LockoutDuration ($duration)"
            }
            $settings = @{
                Precedence                  = [int]$p.Precedence
                ComplexityEnabled           = [bool]$p.ComplexityEnabled
                ReversibleEncryptionEnabled = [bool]$p.ReversibleEncryptionEnabled
                LockoutThreshold            = [int]$p.LockoutThreshold
                LockoutDuration             = $duration
                LockoutObservationWindow    = $observation
                MinPasswordLength           = [int]$p.MinPasswordLength
                PasswordHistoryCount        = [int]$p.PasswordHistoryCount
                MinPasswordAge              = [TimeSpan]::Parse([string]$p.MinPasswordAge)
                MaxPasswordAge              = [TimeSpan]::Parse([string]$p.MaxPasswordAge)
            }
        } catch {
            Write-Log "  [X] Invalid settings for ${name}: $($_.Exception.Message)" -Level ERROR
            continue
        }

        try {
            $existing = Get-ADFineGrainedPasswordPolicy -Filter "Name -eq '$name'" -ErrorAction SilentlyContinue
            $psoReady = $false

            if (-not $existing) {
                if ($PSCmdlet.ShouldProcess($name, 'Create PSO')) {
                    New-ADFineGrainedPasswordPolicy -Name $name -Description ([string]$p.Description) `
                        -ProtectedFromAccidentalDeletion $true @settings -ErrorAction Stop
                    Add-JournalEntry -Type Pso -Description "PSO $name (created)" -Data @{ Name = $name; Created = $true }
                    Write-Log "  [OK] PSO created" -Level SUCCESS
                    $psoReady = $true
                }
            } else {
                $old = @{}
                $differs = $false
                foreach ($key in $settings.Keys) {
                    $oldValue = $existing.$key
                    $old[$key] = if ($oldValue -is [TimeSpan]) { $oldValue.ToString() } else { $oldValue }
                    if ("$oldValue" -ne "$($settings[$key])") { $differs = $true }
                }
                if ($differs) {
                    if ($PSCmdlet.ShouldProcess($name, 'Update PSO')) {
                        Add-JournalEntry -Type Pso -Description "PSO $name (updated)" -Data @{ Name = $name; Created = $false; Old = $old }
                        Set-ADFineGrainedPasswordPolicy -Identity $name -Description ([string]$p.Description) @settings -ErrorAction Stop
                        Write-Log "  [OK] PSO updated" -Level SUCCESS
                    }
                } else {
                    Write-Log "  [=] PSO already up to date" -Level INFO
                }
                $psoReady = $true
            }

            if (-not $psoReady) { continue }   # -WhatIf on a new PSO: no subject assignment possible

            $currentSubjects = @(Get-ADFineGrainedPasswordPolicySubject -Identity $name -ErrorAction SilentlyContinue |
                                 ForEach-Object { $_.DistinguishedName })
            foreach ($subjectName in @($p.Subjects)) {
                $group = Get-ADGroup -Filter "SamAccountName -eq '$subjectName'" -ErrorAction SilentlyContinue
                if (-not $group) {
                    Write-Log "  [!] Subject group not found, skipped: $subjectName" -Level WARN
                    continue
                }
                if ($group.DistinguishedName -in $currentSubjects) {
                    Write-Log "  [=] Already applied to $subjectName" -Level INFO
                    continue
                }
                if ($PSCmdlet.ShouldProcess("$name -> $subjectName", 'Apply PSO to group')) {
                    Add-ADFineGrainedPasswordPolicySubject -Identity $name -Subjects $group -ErrorAction Stop
                    Add-JournalEntry -Type PsoSubject -Description "PSO $name -> $subjectName" -Data @{ Pso = $name; Subject = $group.DistinguishedName }
                    Write-Log "  [OK] Applied to $subjectName" -Level SUCCESS
                }
            }
        } catch {
            Write-Log "  [X] Failed to configure ${name}: $($_.Exception.Message)" -Level ERROR
        }
    }

    Write-Log "`n  [!] PSOs only affect accounts that are members of the listed groups." -Level WARN
    Write-Log "      Check the effective policy with: Get-ADUserResultantPasswordPolicy -Identity <user>" -Level WARN
}

Export-ModuleMember -Function `
    Set-ADSIUnauthenticatedBind, Set-DsHeuristicsLDAPSecurity, Set-msDSMachineAccountQuota, `
    Set-KerberosEncryptionTypes, Enable-RecycleBin, Enable-LAPS, Install-BitLockerTools, `
    Set-TierOUDelegation, Get-DirectoryServiceDn, `
    New-Tier0AuthenticationPolicySilo, Add-Tier0SiloMember, `
    Lock-PreWindows2000Group, `
    Get-PrivilegedGroupAudit, Remove-PrivilegedGroupMember, `
    Set-Tier0AccountSensitive, Add-Tier0ProtectedUsers, Set-FineGrainedPasswordPolicies
