#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    function global:Get-ADDomain { [PSCustomObject]@{ DomainSID = 'S-1-5-21-1-2-3' } }
    function global:Get-ADForest { [PSCustomObject]@{ RootDomain = 'lab.test' } }
    function global:Get-ADGroup { param($Identity, $Filter, $Server, $ErrorAction)
        if ($Filter) { return $null }
        [PSCustomObject]@{ Name = 'Protected Users'; DistinguishedName = 'CN=Protected Users,DC=lab,DC=test' }
    }
    function global:Get-ADGroupMember { param($Identity, $Server, [switch]$Recursive, $ErrorAction)
        if ("$Identity" -like '*-512') {
            $global:FakeUsers.Values | ForEach-Object {
                [PSCustomObject]@{ objectClass = 'user'; distinguishedName = $_.DistinguishedName; SID = $_.SID; SamAccountName = $_.SamAccountName }
            }
        }
    }
    function global:Get-ADUser { param($Identity, $SearchBase, $Filter, $LDAPFilter, $Properties, $Server, $ErrorAction)
        if ($Identity) { return $global:FakeUsers["$Identity"] }
    }
    function global:Get-ADComputer { param($LDAPFilter, $Identity, $Properties, $Server, $ErrorAction) }
    function global:Get-ADObject { param($LDAPFilter, $SearchBase, $SearchScope, $Properties, $Server, $ErrorAction) }
    function global:Get-ADRootDSE { param($Server, $ErrorAction) [PSCustomObject]@{ configurationNamingContext = 'CN=Configuration,DC=lab,DC=test' } }
    function global:Add-ADGroupMember { param($Identity, $Members, $ErrorAction) $global:Added += $Members }

    function global:New-FakeUser {
        param($Name, $Rid, [bool]$Enabled = $true, $Spn = @(), $MemberOf = @())
        [PSCustomObject]@{ SamAccountName = $Name; DistinguishedName = "CN=$Name,DC=lab,DC=test"; SID = "S-1-5-21-1-2-3-$Rid"
            Enabled = $Enabled; ServicePrincipalName = $Spn; MemberOf = $MemberOf }
    }
    function global:Set-FakeUsers { param([object[]]$Users)
        $global:FakeUsers = @{}; $global:Added = @()
        foreach ($u in $Users) { $global:FakeUsers[$u.DistinguishedName] = $u }
    }

    Import-Module "$root/Modules/Logging.psm1" -Force -DisableNameChecking
    Import-Module "$root/Modules/ADHardening.psm1" -Force -DisableNameChecking
    Import-Module "$root/Modules/RiskAudit.psm1" -Force
    Import-Module "$root/Modules/ADCSAudit.psm1" -Force

    # Fake AD security descriptor with one allow ACE
    function New-FakeAcl {
        param([string]$Sid, [int]$Rights, [guid]$ObjectType = [guid]::Empty)
        $ace = [PSCustomObject]@{ AccessControlType = 'Allow'; IdentityReference = [PSCustomObject]@{ Value = $Sid }; ActiveDirectoryRights = $Rights; ObjectType = $ObjectType }
        $sd = [PSCustomObject]@{ Aces = @($ace) }
        $sd | Add-Member -MemberType ScriptMethod -Name GetAccessRules -Value { param($a, $b, $c) $this.Aces } -PassThru
    }
    function New-FakeTemplate {
        param($Acl, [int]$NameFlag = 1, [int]$EnrollFlag = 0, [int]$RaSignature = 0, $Eku = @('1.3.6.1.5.5.7.3.2'))
        [PSCustomObject]@{ cn = 'T'; nTSecurityDescriptor = $Acl; pKIExtendedKeyUsage = $Eku
            'msPKI-Certificate-Application-Policy' = $null; 'msPKI-Certificate-Name-Flag' = $NameFlag
            'msPKI-Enrollment-Flag' = $EnrollFlag; 'msPKI-RA-Signature' = $RaSignature }
    }
    $script:Enroll = [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
}

AfterAll {
    'Get-ADDomain', 'Get-ADForest', 'Get-ADGroup', 'Get-ADGroupMember', 'Get-ADUser', 'Get-ADComputer', 'Get-ADObject',
    'Get-ADRootDSE', 'Add-ADGroupMember', 'New-FakeUser', 'Set-FakeUsers' | ForEach-Object { Remove-Item "function:global:$_" -ErrorAction SilentlyContinue }
}

Describe 'Add-Tier0ProtectedUsers' {
    It 'adds administrators and keeps rescue, disabled and service accounts out' {
        Set-FakeUsers @(
            New-FakeUser 'Administrator' 500
            New-FakeUser 'breakglass' 1100
            New-FakeUser 'alice' 1101
            New-FakeUser 'old' 1102 -Enabled $false
            New-FakeUser 'svc' 1103 -Spn @('HTTP/x')
        )
        Add-Tier0ProtectedUsers -RootDN 'DC=lab,DC=test' -BreakGlassAccounts 'breakglass' -Confirm:$false
        $global:Added | Should -Be @('CN=alice,DC=lab,DC=test')
    }
    It 'does nothing without a usable rescue account' {
        Set-FakeUsers @(
            New-FakeUser 'Administrator' 500 -Enabled $false
            New-FakeUser 'alice' 1101
        )
        Add-Tier0ProtectedUsers -RootDN 'DC=lab,DC=test' -Confirm:$false
        $global:Added.Count | Should -Be 0
    }
    It 'writes nothing with -WhatIf' {
        Set-FakeUsers @( (New-FakeUser 'Administrator' 500), (New-FakeUser 'alice' 1101) )
        Add-Tier0ProtectedUsers -RootDN 'DC=lab,DC=test' -WhatIf
        $global:Added.Count | Should -Be 0
    }
}

Describe 'Account risk audit' {
    It 'returns the six controls' {
        $r = @(Get-AccountRiskResults -Config ([PSCustomObject]@{}))
        $r.Id | Should -Be @('RISK-01', 'RISK-02', 'RISK-03', 'RISK-04', 'RISK-05', 'RISK-06')
        ($r | Where-Object Id -eq 'RISK-01').Status | Should -Be 'Compliant'
    }
}

Describe 'AD CS audit' {
    It 'reports NotApplicable when no Enterprise CA is published' {
        $r = @(Get-AdcsAuditResults -TargetDomain 'lab.test')
        $r.Count | Should -Be 1
        $r[0].Status | Should -Be 'NotApplicable'
    }
    It 'flags ESC1 for an open template that takes the subject from the request' {
        $t = New-FakeTemplate (New-FakeAcl 'S-1-5-11' 0x100 $script:Enroll)
        Get-TemplateFindings $t | Should -Be @('ESC1')
    }
    It 'ignores ESC1 with <Case>' -ForEach @(
        @{ Case = 'manager approval'; Params = @{ EnrollFlag = 2 } }
        @{ Case = 'a required signature'; Params = @{ RaSignature = 1 } }
        @{ Case = 'the subject built from AD'; Params = @{ NameFlag = 0 } }
    ) {
        $t = New-FakeTemplate (New-FakeAcl 'S-1-5-11' 0x100 $script:Enroll) @Params
        Get-TemplateFindings $t | Should -BeNullOrEmpty
    }
    It 'ignores enrollment limited to a specific group' {
        $t = New-FakeTemplate (New-FakeAcl 'S-1-5-21-1-2-3-1500' 0x100 $script:Enroll)
        Get-TemplateFindings $t | Should -BeNullOrEmpty
    }
    It 'flags ESC2 and ESC3' {
        $acl = New-FakeAcl 'S-1-5-21-1-2-3-513' 0x100 $script:Enroll
        Get-TemplateFindings (New-FakeTemplate $acl -NameFlag 0 -Eku @('2.5.29.37.0')) | Should -Be @('ESC2')
        Get-TemplateFindings (New-FakeTemplate $acl -NameFlag 0 -Eku @('1.3.6.1.4.1.311.20.2.1')) | Should -Be @('ESC3')
    }
    It 'flags ESC4 when a broad group can write the template' {
        $t = New-FakeTemplate (New-FakeAcl 'S-1-5-11' 0x40000)
        Get-TemplateFindings $t | Should -Be @('ESC4')
    }
}
