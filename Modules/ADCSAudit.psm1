<#
.SYNOPSIS
    Read-only audit of Active Directory Certificate Services (ESC1 to ESC8).

.DESCRIPTION
    Runs only when an Enterprise CA is published in the forest; otherwise one "NotApplicable" result.

    ESC1 template: requester supplies the subject + authentication usage, enrollable by everyone
    ESC2 template: Any Purpose or no usage restriction, enrollable by everyone
    ESC3 template: Certificate Request Agent, enrollable by everyone
    ESC4 template ACL writable by a broad group
    ESC5 PKI objects (containers, CA objects, CA computer) writable by a broad group
    ESC6 CA flag EDITF_ATTRIBUTESUBJECTALTNAME2
    ESC7 ManageCA / ManageCertificates granted to a broad group
    ESC8 web enrollment reachable over HTTP

    Limits: only the broad principals are considered (Everyone, Anonymous, Authenticated Users,
    Users, Domain Users, Domain Computers), not custom groups; deny ACEs are ignored.
    ESC6 and ESC7 need the Remote Registry service on the CA.
#>

$script:EnrollRights = '0e10c968-78fb-11d2-90d4-00c04f79dc55', 'a05b8cc2-17bc-4802-a710-e7c15ab866a2'   # Enroll, AutoEnroll
$script:AuthUsages   = '1.3.6.1.5.5.7.3.2', '1.3.6.1.5.2.3.4', '1.3.6.1.4.1.311.20.2.2', '2.5.29.37.0'   # client auth, PKINIT, smart card, any
$script:AnyPurpose   = '2.5.29.37.0'
$script:RequestAgent = '1.3.6.1.4.1.311.20.2.1'

function Test-BroadSid {
    param([string]$Sid)
    return ($Sid -in 'S-1-1-0', 'S-1-5-7', 'S-1-5-11', 'S-1-5-32-545') -or ($Sid -match '^S-1-5-21-.*-(513|515)$')
}

function Get-BroadAce {
    <# Allow ACEs of an AD security descriptor granted to a broad principal. #>
    param($SecurityDescriptor)
    if (-not $SecurityDescriptor) { throw 'security descriptor not readable' }
    foreach ($ace in $SecurityDescriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ("$($ace.AccessControlType)" -eq 'Allow' -and (Test-BroadSid "$($ace.IdentityReference.Value)")) { $ace }
    }
}

function Test-BroadEnroll {
    param($SecurityDescriptor)
    foreach ($ace in Get-BroadAce $SecurityDescriptor) {
        $rights = [int]$ace.ActiveDirectoryRights
        if (($rights -band 0xF01FF) -eq 0xF01FF) { return $true }                      # GenericAll
        if (($rights -band 0x100) -and ("$($ace.ObjectType)" -in $script:EnrollRights -or
            "$($ace.ObjectType)" -eq [guid]::Empty.ToString())) { return $true }       # extended right
    }
    return $false
}

function Test-BroadWrite {
    param($SecurityDescriptor)
    foreach ($ace in Get-BroadAce $SecurityDescriptor) {
        $rights = [int]$ace.ActiveDirectoryRights
        if ($rights -band 0x40000) { return $true }                                     # WriteDacl
        if ($rights -band 0x80000) { return $true }                                     # WriteOwner
        # WriteProperty on every property (GenericAll / GenericWrite include it)
        if (($rights -band 0x20) -and "$($ace.ObjectType)" -eq [guid]::Empty.ToString()) { return $true }
    }
    return $false
}

function Get-TemplateFindings {
    <# Which of ESC1-ESC4 apply to one certificate template. Pure function. #>
    param([Parameter(Mandatory)] $Template, [bool]$Published = $true)

    $findings = @()
    if (Test-BroadWrite $Template.nTSecurityDescriptor) { $findings += 'ESC4' }
    if (-not $Published -or -not (Test-BroadEnroll $Template.nTSecurityDescriptor)) { return $findings }
    # manager approval or a required signature stops direct abuse
    if (([int]$Template.'msPKI-Enrollment-Flag' -band 0x2) -or [int]$Template.'msPKI-RA-Signature' -gt 0) { return $findings }

    $usages = @(@($Template.pKIExtendedKeyUsage) + @($Template.'msPKI-Certificate-Application-Policy') | Where-Object { $_ })
    $suppliesSubject = [bool]([int]$Template.'msPKI-Certificate-Name-Flag' -band 0x1)
    if ($suppliesSubject -and ($usages.Count -eq 0 -or @($usages | Where-Object { $_ -in $script:AuthUsages }).Count)) { $findings += 'ESC1' }
    if ($usages.Count -eq 0 -or $usages -contains $script:AnyPurpose) { $findings += 'ESC2' }
    if ($usages -contains $script:RequestAgent) { $findings += 'ESC3' }
    return $findings
}

function Get-CARegistryValue {
    param([string]$Server, [string]$SubKey, [string]$Name)
    $hive = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey('LocalMachine', $Server)
    try {
        $key = $hive.OpenSubKey("SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$SubKey")
        if (-not $key) { throw "registry key not found on ${Server}: $SubKey" }
        $value = $key.GetValue($Name)
        if ($null -eq $value) { throw "registry value not found on ${Server}: $SubKey\$Name" }
        return , $value
    } finally { $hive.Close() }
}

function Test-WebEndpoint {
    <# $true when the URL answers (200 or an authentication challenge). #>
    param([string]$Url)
    try {
        $request = [System.Net.WebRequest]::Create($Url)
        $request.Timeout = 5000
        $request.AllowAutoRedirect = $false
        $request.GetResponse().Close()
        return $true
    } catch {
        $e = $_.Exception
        while ($e -and -not ($e -is [System.Net.WebException])) { $e = $e.InnerException }
        return ($e -and $e.Response -and [int]$e.Response.StatusCode -eq 401)
    }
}

function New-AdcsResult {
    param([string]$Id, [string]$Control, [string]$Status, [string]$Details = '', [string]$Remediation = '')
    [PSCustomObject]@{
        Id = $Id; Category = 'AD CS'; Control = $Control; Status = $Status; ConfiguredToApply = $false
        Details = $Details; Remediation = $(if ($Status -eq 'NonCompliant') { $Remediation } else { '' })
    }
}

function New-AdcsListResult {
    param([string]$Id, [string]$Control, [string[]]$Bad, [string]$Remediation)
    if (@($Bad | Where-Object { $_ }).Count) { New-AdcsResult $Id $Control NonCompliant (($Bad | Sort-Object) -join ', ') $Remediation }
    else { New-AdcsResult $Id $Control Compliant 'none' }
}

function Get-AdcsAuditResults {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string]$TargetDomain)

    try {
        $configNC = (Get-ADRootDSE -Server $TargetDomain -ErrorAction Stop).configurationNamingContext
        $pkiDn = "CN=Public Key Services,CN=Services,$configNC"
        $objects = @(Get-ADObject -SearchBase $pkiDn -SearchScope Subtree -LDAPFilter '(objectClass=*)' -Server $TargetDomain -ErrorAction Stop -Properties `
            objectClass, cn, dNSHostName, certificateTemplates, pKIExtendedKeyUsage, nTSecurityDescriptor,
            'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature', 'msPKI-Certificate-Application-Policy')
    } catch {
        if ($_.Exception.GetType().Name -eq 'ADIdentityNotFoundException') {
            return New-AdcsResult 'ADCS' 'Active Directory Certificate Services' NotApplicable 'AD CS not detected'
        }
        return New-AdcsResult 'ADCS' 'Active Directory Certificate Services' Error $_.Exception.Message
    }

    $cas = @($objects | Where-Object { $_.objectClass -eq 'pKIEnrollmentService' })
    if ($cas.Count -eq 0) {
        return New-AdcsResult 'ADCS' 'Active Directory Certificate Services' NotApplicable 'AD CS not detected (no Enterprise CA published)'
    }

    # ---- templates: ESC1 to ESC4 ----
    $published = @($cas | ForEach-Object { $_.certificateTemplates })
    $templates = @($objects | Where-Object { $_.objectClass -eq 'pKICertificateTemplate' })
    $hits = @{ ESC1 = @(); ESC2 = @(); ESC3 = @(); ESC4 = @() }
    $unreadable = @()
    foreach ($t in $templates) {
        try {
            foreach ($f in Get-TemplateFindings -Template $t -Published ($t.cn -in $published)) { $hits[$f] += "$($t.cn)" }
        } catch { $unreadable += "$($t.cn): $($_.Exception.Message)" }
    }
    if ($unreadable.Count) { New-AdcsResult 'ADCS-ACL' 'Every certificate template can be evaluated' Error ($unreadable -join '; ') }
    New-AdcsListResult 'ESC1' 'No template lets everyone choose the subject of an authentication certificate' $hits.ESC1 'Remove "Supply in the request", or require manager approval, or restrict enrollment'
    New-AdcsListResult 'ESC2' 'No Any Purpose template enrollable by everyone' $hits.ESC2 'Restrict the usages or the enrollment rights'
    New-AdcsListResult 'ESC3' 'No enrollment agent template enrollable by everyone' $hits.ESC3 'Restrict enrollment to dedicated agents'
    New-AdcsListResult 'ESC4' 'No template writable by a broad group' $hits.ESC4 'Remove the write permissions from the template ACL'

    # ---- PKI objects and CA computers: ESC5 ----
    $bad = @()
    $errors = @()
    foreach ($o in @($objects | Where-Object { $_.objectClass -ne 'pKICertificateTemplate' })) {
        try { if (Test-BroadWrite $o.nTSecurityDescriptor) { $bad += "$($o.cn)" } } catch { $errors += "$($o.cn)" }
    }
    foreach ($ca in $cas) {
        $short = "$($ca.dNSHostName)".Split('.')[0]
        try {
            $computer = Get-ADComputer -Identity $short -Properties nTSecurityDescriptor -Server $TargetDomain -ErrorAction Stop
            if (Test-BroadWrite $computer.nTSecurityDescriptor) { $bad += $short }
        } catch { $errors += $short }
    }
    if ($errors.Count -and -not $bad.Count) { New-AdcsResult 'ESC5' 'No PKI object writable by a broad group' Error "not readable: $($errors -join ', ')" }
    else { New-AdcsListResult 'ESC5' 'No PKI object writable by a broad group' $bad 'Remove the write permissions on the PKI objects' }

    # ---- per CA: ESC6, ESC7, ESC8 ----
    foreach ($ca in $cas) {
        $name = "$($ca.cn)"; $server = "$($ca.dNSHostName)"

        $control = "CA $name ignores user-supplied SAN attributes"
        try {
            $flags = [int](Get-CARegistryValue -Server $server -SubKey "$name\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy" -Name 'EditFlags')
            if ($flags -band 0x40000) { New-AdcsResult "ESC6-$name" $control NonCompliant 'EDITF_ATTRIBUTESUBJECTALTNAME2 is set' 'certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2, then restart CertSvc' }
            else { New-AdcsResult "ESC6-$name" $control Compliant 'flag not set' }
        } catch { New-AdcsResult "ESC6-$name" $control Error $_.Exception.Message }

        $control = "CA $name is not managed by a broad group"
        try {
            $bytes = [byte[]](Get-CARegistryValue -Server $server -SubKey $name -Name 'Security')
            $sd = [System.Security.AccessControl.RawSecurityDescriptor]::new($bytes, 0)
            # 1 = ManageCA, 2 = ManageCertificates
            $who = @($sd.DiscretionaryAcl | Where-Object { "$($_.AceType)" -eq 'AccessAllowed' -and ($_.AccessMask -band 3) -and (Test-BroadSid "$($_.SecurityIdentifier)") } |
                     ForEach-Object { "$($_.SecurityIdentifier)" })
            New-AdcsListResult "ESC7-$name" $control $who 'Remove Manage CA / Issue and Manage Certificates from these principals'
        } catch { New-AdcsResult "ESC7-$name" $control Error $_.Exception.Message }

        $control = "CA $name has no web enrollment over HTTP"
        if (Test-WebEndpoint "http://$server/certsrv/") {
            New-AdcsResult "ESC8-$name" $control NonCompliant "http://$server/certsrv/ answers" 'Remove web enrollment, or require HTTPS with Extended Protection and disable NTLM'
        } elseif (Test-WebEndpoint "https://$server/certsrv/") {
            New-AdcsResult "ESC8-$name" $control NotApplicable 'HTTPS only: verify manually that Extended Protection is required'
        } else {
            New-AdcsResult "ESC8-$name" $control Compliant 'no web enrollment found (CES endpoints are not checked)'
        }
    }
}

Export-ModuleMember -Function Get-AdcsAuditResults, Get-TemplateFindings
