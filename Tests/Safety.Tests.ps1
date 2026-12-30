<#
.SYNOPSIS
    -WhatIf must not write anything; functional level parsing; error counting.
    Offline: every AD cmdlet is stubbed.
#>

BeforeAll {
    $script:Root = Join-Path $PSScriptRoot '..'
    $global:Writes = [System.Collections.Generic.List[string]]::new()

    # Cmdlets that modify something: any call is recorded
    $script:WriteCmdlets = 'New-ADOrganizationalUnit', 'New-ADGroup', 'Set-ADObject', 'Set-ADUser', 'Set-Acl',
        'Enable-ADOptionalFeature', 'Update-LapsADSchema', 'Set-LapsADComputerSelfPermission',
        'Set-LapsADReadPasswordPermission', 'Install-WindowsFeature', 'Remove-ADGroupMember',
        'New-ADAuthenticationPolicy', 'Set-ADAuthenticationPolicy', 'New-ADAuthenticationPolicySilo',
        'Set-ADAuthenticationPolicySilo', 'Grant-ADAuthenticationPolicySiloAccess',
        'Set-ADAccountAuthenticationPolicySilo', 'New-ADFineGrainedPasswordPolicy',
        'Set-ADFineGrainedPasswordPolicy', 'Add-ADFineGrainedPasswordPolicySubject'
    foreach ($c in $script:WriteCmdlets) {
        Set-Item "function:global:$c" ([scriptblock]::Create("`$global:Writes.Add('$c')"))
    }

    # Read cmdlets: return just enough for each function to reach its write
    $script:ReadStubs = @{
        'Get-ADRootDSE'          = { [PSCustomObject]@{ configurationNamingContext = 'CN=Configuration,DC=lab' } }
        'Get-ADDomain'           = { [PSCustomObject]@{ DistinguishedName = 'DC=lab'; DomainSID = 'S-1-5-21-1'; DNSRoot = 'lab' } }
        'Get-ADObject'           = { [PSCustomObject]@{ DistinguishedName = 'CN=x'; 'ms-DS-MachineAccountQuota' = 10 } }
        'Get-ADComputer'         = { [PSCustomObject]@{ Name = 'DC1'; DistinguishedName = 'CN=DC1'; SamAccountName = 'DC1$' } }
        'Get-ADUser'             = { [PSCustomObject]@{ SamAccountName = 'u'; DistinguishedName = 'CN=u'; AccountNotDelegated = $false } }
        'Get-ADOptionalFeature'  = { [PSCustomObject]@{ EnabledScopes = $null } }
        'Get-ADOrganizationalUnit' = { $null }
        'Get-ADGroup'            = { $null }
        'Get-ADGroupMember'      = { [PSCustomObject]@{ SamAccountName = 'm'; objectClass = 'user'; distinguishedName = 'CN=m' } }
        'Get-WindowsFeature'     = { $null }
        'Get-Acl'                = { [PSCustomObject]@{ Sddl = 'D:' } }
        'Get-Command'            = $null
        'Get-ADAuthenticationPolicy'     = { $null }
        'Get-ADAuthenticationPolicySilo' = { $null }
        'Get-ADFineGrainedPasswordPolicy' = { $null }
    }
    $script:ReadStubs.Remove('Get-Command')
    foreach ($k in $script:ReadStubs.Keys) { Set-Item "function:global:$k" $script:ReadStubs[$k] }

    function global:Write-Log { param($Message, $Level, $Color) }
    foreach ($m in 'Validation', 'ADStructure', 'ADHardening') {
        Import-Module (Join-Path $script:Root "Modules\$m.psm1") -Force -DisableNameChecking
    }
    $script:Levels = @{ ForestLevel = 2016; DomainLevel = 2016 }
}

AfterAll {
    Remove-Module Validation, ADStructure, ADHardening -Force -ErrorAction SilentlyContinue
    foreach ($c in @($script:WriteCmdlets) + @($script:ReadStubs.Keys) + 'Write-Log') {
        Remove-Item "function:global:$c" -ErrorAction SilentlyContinue
    }
    Remove-Variable Writes -Scope Global -ErrorAction SilentlyContinue
}

Describe '-WhatIf writes nothing' {
    BeforeEach { $global:Writes.Clear() }

    It '<Name>' -ForEach @(
        @{ Name = 'Initialize-ADStructure'; Call = { Initialize-ADStructure -RootDN 'DC=lab' -AdmName 'ADM' -TierNames 'Tier0', 'Tier2' -SubOUs 'Groups' -Tier0and1SubOUs 'Groups' -DisabledOU 'Disabled' -WhatIf } }
        @{ Name = 'Set-ADSIUnauthenticatedBind'; Call = { Set-ADSIUnauthenticatedBind -TargetDomain 'lab' -WhatIf } }
        @{ Name = 'Set-DsHeuristicsLDAPSecurity'; Call = { Set-DsHeuristicsLDAPSecurity -TargetDomain 'lab' -WhatIf } }
        @{ Name = 'Set-msDSMachineAccountQuota'; Call = { Set-msDSMachineAccountQuota -TargetDomain 'lab' -WhatIf } }
        @{ Name = 'Set-KerberosEncryptionTypes'; Call = { Set-KerberosEncryptionTypes -WhatIf } }
        @{ Name = 'Enable-RecycleBin'; Call = { Enable-RecycleBin -TargetDomain 'lab' -FunctionalLevels $script:Levels -WhatIf } }
        @{ Name = 'Install-BitLockerTools'; Call = { Install-BitLockerTools -WhatIf } }
        @{ Name = 'Lock-PreWindows2000Group'; Call = { Lock-PreWindows2000Group -WhatIf } }
    ) {
        & $Call *>$null
        $global:Writes | Should -BeNullOrEmpty
    }

    It 'the stubs do record a write without -WhatIf' {
        Set-msDSMachineAccountQuota -TargetDomain 'lab' *>$null
        Set-KerberosEncryptionTypes *>$null
        $global:Writes | Should -Contain 'Set-ADObject'
    }

    It 'Lock-PreWindows2000Group removes foreign security principals by DN' {
        InModuleScope ADHardening {
            Mock Get-ADGroup { [PSCustomObject]@{ DistinguishedName = 'CN=Pre,DC=lab'
                member = @('CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=lab') } }
            Mock Set-ADObject { }
            Lock-PreWindows2000Group -WhatIf *>$null
            Should -Invoke Set-ADObject -Times 0 -Exactly
            Lock-PreWindows2000Group -Confirm:$false *>$null
            Should -Invoke Set-ADObject -Times 1 -Exactly
        }
    }

    It 'Enable-LAPS' {
        InModuleScope ADHardening {
            Mock Get-Command { 'LAPS' } -ParameterFilter { $Module -eq 'LAPS' }
            Enable-LAPS -TargetDomain 'lab' -WhatIf *>$null
        }
        $global:Writes | Should -BeNullOrEmpty
    }

    It 'adhardened.ps1 forwards -WhatIf to every modifying step' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Root 'adhardened.ps1'), [ref]$null, [ref]$null)
        $calls = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and
            $n.GetCommandName() -match '^(Initialize-ADStructure|Import-SecurityHardeningGPOs|Set-(?!Content)|Enable-|Install-BitLocker|Lock-|New-Tier0|Add-Tier0)' }, $true)
        $calls.Count | Should -BeGreaterThan 14
        foreach ($call in $calls) { $call.Extent.Text | Should -Match '@common' }
    }
}

Describe 'ConvertTo-FunctionalLevel' {
    It '<Mode> is <Level>' -ForEach @(
        @{ Mode = 'Windows2008R2Forest'; Level = 2008.5 }
        @{ Mode = 'Windows2012Domain';   Level = 2012 }
        @{ Mode = 'Windows2012R2Domain'; Level = 2012.5 }
        @{ Mode = 'Windows2016Forest';   Level = 2016 }
        @{ Mode = 'Windows2025Domain';   Level = 2025 }
    ) {
        ConvertTo-FunctionalLevel -Mode $Mode | Should -Be $Level
    }
    It 'rejects an unknown format' { { ConvertTo-FunctionalLevel -Mode 'Unknown' } | Should -Throw }
}

Describe 'Error count' {
    It 'counts ERROR messages only' {
        Remove-Item function:global:Write-Log
        Import-Module (Join-Path $script:Root 'Modules\Logging.psm1') -Force
        Initialize-Logging -LogDirectory $TestDrive 6>$null | Out-Null
        Write-Log 'a' -Level WARN -NoConsole
        Write-Log 'b' -Level ERROR -NoConsole
        Get-LogErrorCount | Should -Be 1
        Remove-Module Logging -Force
        function global:Write-Log { param($Message, $Level, $Color) }
    }
}
