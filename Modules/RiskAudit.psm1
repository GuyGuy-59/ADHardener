<#
.SYNOPSIS
    Read-only audit of risky accounts, returned as hardening report results.

.DESCRIPTION
    RISK-01 Kerberoastable user accounts (servicePrincipalName on a user)
    RISK-02 Accounts without Kerberos pre-authentication (AS-REP roasting)
    RISK-03 Unconstrained delegation outside domain controllers
    RISK-04 Inactive user accounts
    RISK-05 Inactive computer accounts
    RISK-06 Age of the krbtgt password

    Only enabled accounts are evaluated. Nothing is modified.
    Thresholds come from "RiskAudit" in Global_config.json.
#>

function New-RiskResult {
    param([string]$Id, [string]$Control, [string]$Remediation, [scriptblock]$Test)
    $status = 'Error'; $details = ''
    try {
        $outcome = & $Test
        $status  = if ($outcome.Ok) { 'Compliant' } else { 'NonCompliant' }
        $details = $outcome.Details
    } catch {
        $details = $_.Exception.Message
    }
    [PSCustomObject]@{
        Id = $Id; Category = 'Account risks'; Control = $Control; Status = $status; ConfiguredToApply = $false
        Details = $details; Remediation = $(if ($status -eq 'NonCompliant') { $Remediation } else { '' })
    }
}

function New-ListOutcome {
    <# Compliant when the list is empty; only the first names are shown. #>
    param([object[]]$Accounts, [int]$Max = 25)
    $names = @($Accounts | Where-Object { $_ } | ForEach-Object { $_.SamAccountName } | Sort-Object)
    if ($names.Count -eq 0) { return @{ Ok = $true; Details = 'none' } }
    $text = "$($names.Count): $(($names | Select-Object -First $Max) -join ', ')"
    if ($names.Count -gt $Max) { $text += " (+$($names.Count - $Max) more)" }
    return @{ Ok = $false; Details = $text }
}

function Get-AccountRiskResults {
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Config)

    $inactiveDays = 90; $krbtgtDays = 180
    if ($Config.RiskAudit.InactiveDays)     { $inactiveDays = [int]$Config.RiskAudit.InactiveDays }
    if ($Config.RiskAudit.KrbtgtMaxAgeDays) { $krbtgtDays   = [int]$Config.RiskAudit.KrbtgtMaxAgeDays }

    # userAccountControl bits, matched with the LDAP "bit and" rule
    $enabled   = '(!(userAccountControl:1.2.840.113556.1.4.803:=2))'
    $user      = "(objectCategory=person)(objectClass=user)$enabled"

    New-RiskResult 'RISK-01' 'No Kerberoastable user account (SPN on a user)' 'Remove the SPN, or use a gMSA / a password of 25+ characters and AES only' {
        New-ListOutcome @(Get-ADUser -LDAPFilter "(&$user(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))" -ErrorAction Stop)
    }
    New-RiskResult 'RISK-02' 'No account without Kerberos pre-authentication (AS-REP roasting)' 'Clear "Do not require Kerberos preauthentication" and reset the password' {
        New-ListOutcome @(Get-ADUser -LDAPFilter "(&$user(userAccountControl:1.2.840.113556.1.4.803:=4194304))" -ErrorAction Stop)
    }
    New-RiskResult 'RISK-03' 'No unconstrained delegation outside domain controllers' 'Use constrained or resource-based delegation' {
        # primaryGroupID 516 / 521: domain controllers and read-only domain controllers
        $found = @(Get-ADObject -LDAPFilter "(&(userAccountControl:1.2.840.113556.1.4.803:=524288)$enabled(!(primaryGroupID=516))(!(primaryGroupID=521)))" -Properties sAMAccountName -ErrorAction Stop)
        New-ListOutcome $found
    }

    $limit = (Get-Date).AddDays(-$inactiveDays)
    $fileTime = $limit.ToFileTimeUtc()
    $created = $limit.ToUniversalTime().ToString('yyyyMMddHHmmss.0Z')
    # Last logon older than the limit, or never logged on and created before it
    $stale = "(|(lastLogonTimestamp<=$fileTime)(&(!(lastLogonTimestamp=*))(whenCreated<=$created)))"

    New-RiskResult 'RISK-04' "No enabled user inactive for more than $inactiveDays days" 'Disable, then delete the unused accounts' {
        # RID 500 is a rescue account: not using it is expected
        New-ListOutcome @(Get-ADUser -LDAPFilter "(&$user$stale)" -ErrorAction Stop | Where-Object { "$($_.SID)" -notlike '*-500' })
    }
    New-RiskResult 'RISK-05' "No enabled computer inactive for more than $inactiveDays days" 'Disable, then delete the unused computer accounts' {
        New-ListOutcome @(Get-ADComputer -LDAPFilter "(&$enabled$stale)" -ErrorAction Stop)
    }
    New-RiskResult 'RISK-06' "krbtgt password changed within $krbtgtDays days" 'Reset the krbtgt password twice, waiting for replication and ticket lifetime in between' {
        $set = (Get-ADUser -Identity 'krbtgt' -Properties PasswordLastSet -ErrorAction Stop).PasswordLastSet
        if (-not $set) { throw 'krbtgt PasswordLastSet is not readable' }
        $age = [int]((Get-Date) - $set).TotalDays
        @{ Ok = ($age -le $krbtgtDays); Details = "changed $age days ago ($($set.ToString('yyyy-MM-dd')))" }
    }
}

Export-ModuleMember -Function Get-AccountRiskResults
