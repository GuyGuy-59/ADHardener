<#
.SYNOPSIS
    Pester tests for the GPO module (offline / no AD required).

.DESCRIPTION
    Tests the pure logic functions that don't need AD connectivity:
    - Get-GPOsToImport
    - GUID validation regex
    - Configuration parsing
#>

BeforeAll {
    $script:ModulePath = Join-Path $PSScriptRoot '..\Modules\GPO.psm1'
    if (-not (Test-Path $script:ModulePath)) {
        throw "GPO module not found at: $script:ModulePath"
    }
    function global:Write-Log { param($Message, $Level, $Color) }
    Import-Module $script:ModulePath -Force -DisableNameChecking
}

AfterAll {
    Remove-Module GPO -Force -ErrorAction SilentlyContinue
    Remove-Item function:global:Write-Log -ErrorAction SilentlyContinue
}

Describe 'Get-GPOsToImport' {
    BeforeAll {
        $script:Config = [PSCustomObject]@{
            GPOs = [PSCustomObject]@{
                Common    = [PSCustomObject]@{ gpos = @('Common-A', 'Common-B') }
                Level2016 = [PSCustomObject]@{ gpos = @('Legacy-Win2016') }
                Level2025 = [PSCustomObject]@{ gpos = @('Modern-Win2025') }
            }
        }
    }

    It 'returns Common GPOs for any forest level' {
        $levels = @{ ForestLevel = 2019; DomainLevel = 2019 }
        $result = Get-GPOsToImport -FunctionalLevels $levels -GPOConfig $script:Config
        'Common-A' | Should -BeIn $result
        'Common-B' | Should -BeIn $result
    }

    It 'adds Level2016 GPOs when forest level is 2016' {
        $levels = @{ ForestLevel = 2016; DomainLevel = 2016 }
        $result = Get-GPOsToImport -FunctionalLevels $levels -GPOConfig $script:Config
        'Legacy-Win2016' | Should -BeIn $result
        'Modern-Win2025' | Should -Not -BeIn $result
    }

    It 'adds Level2025 GPOs when forest level is 2025+' {
        $levels = @{ ForestLevel = 2025; DomainLevel = 2025 }
        $result = Get-GPOsToImport -FunctionalLevels $levels -GPOConfig $script:Config
        'Modern-Win2025' | Should -BeIn $result
        'Legacy-Win2016' | Should -Not -BeIn $result
    }

    It 'returns only Common between 2017 and 2024' {
        $levels = @{ ForestLevel = 2019; DomainLevel = 2019 }
        $result = Get-GPOsToImport -FunctionalLevels $levels -GPOConfig $script:Config
        $result.Count | Should -Be 2
    }
}

Describe 'GPO backup folder GUID validation' {
    It 'matches valid GUIDs in {GUID} format' {
        $valid = @(
            '{02DE5552-EAA5-40A6-A2E1-A659C1DE57D0}',
            '{046E6EC2-1D63-4467-A766-DC936BBC3AF4}'
        )
        foreach ($name in $valid) {
            $name | Should -Match '^\{[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\}$'
        }
    }

    It 'rejects malformed names' {
        $invalid = @('not-a-guid', '02DE5552-EAA5-40A6', '{ZZZZ5552-EAA5-40A6-A2E1-A659C1DE57D0}')
        foreach ($name in $invalid) {
            $name | Should -Not -Match '^\{[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\}$'
        }
    }
}

Describe 'Resolve-TierSubOUMapping' {
    It 'parses granular subOUs format and builds correct DNs' {
        $mapping = [PSCustomObject]@{
            description = 'test'
            subOUs = [PSCustomObject]@{
                Workstations = [PSCustomObject]@{ gpos = @('GPO-A', 'GPO-B') }
                Users        = [PSCustomObject]@{ gpos = @('GPO-C') }
            }
        }
        $result = @(Resolve-TierSubOUMapping -TierMapping $mapping -TierName 'Tier2' -RootDN 'DC=lab,DC=local')

        $result.Count | Should -Be 2
        $ws = $result | Where-Object SubOUKey -EQ 'Workstations'
        $ws.OU       | Should -Be 'OU=Workstations,OU=_Tier2,DC=lab,DC=local'
        $ws.GPOs     | Should -Be @('GPO-A', 'GPO-B')
        $ws.IsRoot   | Should -BeFalse
    }

    It 'falls back to legacy flat format when subOUs is missing' {
        $mapping = [PSCustomObject]@{
            description = 'legacy'
            gpos = @('Legacy-GPO-1', 'Legacy-GPO-2')
        }
        $result = @(Resolve-TierSubOUMapping -TierMapping $mapping -TierName 'Tier1' -RootDN 'DC=lab,DC=local')

        $result.Count | Should -Be 1
        $result[0].OU     | Should -Be 'OU=_Tier1,DC=lab,DC=local'
        $result[0].IsRoot | Should -BeTrue
        $result[0].GPOs.Count | Should -Be 2
    }

    It 'handles _root as a special key linking to the tier OU itself' {
        $mapping = [PSCustomObject]@{
            subOUs = [PSCustomObject]@{
                _root  = [PSCustomObject]@{ gpos = @('Tier-Wide-GPO') }
                Admins = [PSCustomObject]@{ gpos = @('Admin-GPO') }
            }
        }
        $result = @(Resolve-TierSubOUMapping -TierMapping $mapping -TierName 'Tier0' -RootDN 'DC=lab,DC=local')

        $rootEntry = $result | Where-Object IsRoot -EQ $true
        $rootEntry.OU | Should -Be 'OU=_Tier0,DC=lab,DC=local'

        $adminEntry = $result | Where-Object SubOUKey -EQ 'Admins'
        $adminEntry.OU | Should -Be 'OU=Admins,OU=_Tier0,DC=lab,DC=local'
    }

    It 'skips sub-OUs with empty gpos arrays' {
        $mapping = [PSCustomObject]@{
            subOUs = [PSCustomObject]@{
                Empty   = [PSCustomObject]@{ gpos = @() }
                Servers = [PSCustomObject]@{ gpos = @('Server-GPO') }
            }
        }
        $result = @(Resolve-TierSubOUMapping -TierMapping $mapping -TierName 'Tier1' -RootDN 'DC=lab,DC=local')
        $result.Count | Should -Be 1
        $result[0].SubOUKey | Should -Be 'Servers'
    }

    It 'returns empty when no gpos and no subOUs' {
        $mapping = [PSCustomObject]@{ description = 'empty' }
        $result = @(Resolve-TierSubOUMapping -TierMapping $mapping -TierName 'Tier2' -RootDN 'DC=lab,DC=local')
        $result.Count | Should -Be 0
    }
}

Describe 'Get-GpoLinkPlan' {
    BeforeAll {
        $script:real = Get-Content (Join-Path $PSScriptRoot '..\Config\GPO_config.json') -Raw | ConvertFrom-Json
        $script:tiers = 'Tier0', 'Tier1', 'Tier2', 'Tier1_Legacy'
        $script:dcDN = 'OU=Domain Controllers,DC=lab,DC=local'
        function Get-Plan($Level) {
            @(Get-GpoLinkPlan -GpoConfig $script:real -TierNames $script:tiers -RootDN 'DC=lab,DC=local' `
                -DomainControllersDN $script:dcDN -FunctionalLevels @{ ForestLevel = $Level })
        }
    }
    It 'targets the Domain Controllers OU with an enforced order and the risky links disabled' {
        $dc = Get-Plan 2016 | Where-Object OU -eq $script:dcDN
        $dc.EnforceOrder | Should -BeTrue
        $dc.GPOs | Should -Contain 'LDAP-Server-Signing-Required'
        $dc.Disabled | Should -Contain 'NTLM-Disabled'
    }
    It 'links the 2016 GPOs on every computer OU below 2025' {
        foreach ($t in Get-Plan 2016 | Where-Object { $_.GPOs -contains 'Secure-NetLogon' }) {
            $t.GPOs | Should -Contain 'LMHASH-Disabled' -Because $t.OU
            $t.GPOs | Should -Not -Contain 'SMB-NTLM-Disabled' -Because $t.OU
        }
    }
    It 'links the 2025 GPOs on every computer OU from 2025' {
        foreach ($t in Get-Plan 2025 | Where-Object { $_.GPOs -contains 'Secure-NetLogon' }) {
            $t.GPOs | Should -Contain 'SMB-NTLM-Disabled' -Because $t.OU
            $t.GPOs | Should -Not -Contain 'LMHASH-Disabled' -Because $t.OU
        }
    }
    It 'links every importable GPO of the catalog somewhere' {
        foreach ($level in 2016, 2025) {
            $linked = @(Get-Plan $level | ForEach-Object GPOs)
            foreach ($name in Get-GPOsToImport -FunctionalLevels @{ ForestLevel = $level } -GPOConfig $script:real) {
                $linked | Should -Contain $name -Because "level $level"
            }
        }
    }
}

Describe 'Set-GPOsToTiers on the Domain Controllers OU' {
    BeforeAll {
        $script:cfgFile = Join-Path $TestDrive 'gpo.json'
        '{"TierMappings":{"Tier9":{"gpos":[]}},"DomainControllers":{"gpos":["A","B","C"],"disabledGpos":["B"]}}' | Set-Content $script:cfgFile
        function global:Get-ADDomain { param($Identity, $ErrorAction) [PSCustomObject]@{ DomainControllersContainer = 'OU=Domain Controllers,DC=lab' } }
        function global:Get-ADOrganizationalUnit { param($Identity, $ErrorAction) $true }
        function global:Get-GPO { param($Name, $Domain, $ErrorAction) [PSCustomObject]@{ DisplayName = $Name } }
        function global:Get-GPInheritance { param($Target, $Domain, $ErrorAction)
            [PSCustomObject]@{ GpoLinks = @([PSCustomObject]@{ DisplayName = 'Default Domain Controllers Policy'; Order = 1 }) } }
        function global:New-GPLink { param($Name, $Target, $Domain, $LinkEnabled, $Order, $ErrorAction)
            $global:Links += "$Name|$Order|$LinkEnabled" }
    }
    AfterAll {
        Remove-Item function:global:Get-ADDomain, function:global:Get-ADOrganizationalUnit, function:global:Get-GPO, function:global:Get-GPInheritance, function:global:New-GPLink -ErrorAction SilentlyContinue
        Remove-Variable Links -Scope Global -ErrorAction SilentlyContinue
    }
    It 'inserts the links above the Default Domain Controllers Policy, in the configured order' {
        $global:Links = @()
        Set-GPOsToTiers -TargetDomain 'lab' -RootDN 'DC=lab' -TierNames 'Tier9' -gpoConfigPath $script:cfgFile
        $global:Links | Should -Be @('A|1|Yes', 'B|2|No', 'C|3|Yes')
    }
    It 'creates no link under -WhatIf' {
        $global:Links = @()
        Set-GPOsToTiers -TargetDomain 'lab' -RootDN 'DC=lab' -TierNames 'Tier9' -gpoConfigPath $script:cfgFile -WhatIf
        $global:Links.Count | Should -Be 0
    }
}
