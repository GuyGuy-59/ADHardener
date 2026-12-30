# ADHardened

Automated Active Directory hardening with tiered administration, security baseline GPOs, defense-in-depth controls, and best-effort rollback.

**ADHardened** helps security teams deploy and maintain a hardened Active Directory security architecture based on a tiered administration model.

It automates the creation of Tier 0, Tier 1, and Tier 2 administrative structures, applies security-focused Group Policy Objects, enables optional advanced Active Directory hardening, and provides state backups for controlled rollback.

> **ADHardened is designed as a security automation and reference framework. Always test changes in a lab environment before deploying them to production.**

---

## Table of Contents

* [Overview](#overview)
* [Features](#features)
* [Architecture](#architecture)
* [Prerequisites](#prerequisites)
* [Usage](#usage)
* [Configuration](#configuration)
* [Module Structure](#module-structure)
* [GPO Linking Strategy](#gpo-linking-strategy)
* [Advanced AD Hardening](#advanced-ad-hardening)
* [Rollback](#rollback)
* [Security Considerations](#security-considerations)
* [Testing](#testing)
* [Roadmap](#roadmap)

---

<a id="overview"></a>

## 📦 Overview

Active Directory is one of the most critical components of a Windows enterprise environment.

A compromise of privileged identities, Domain Controllers, or administrative workstations can provide an attacker with control over the entire domain.

**ADHardened** helps reduce this attack surface by automating a tiered security model:

```text
                    ┌─────────────────────┐
                    │       TIER 0        │
                    │                     │
                    │ Domain Controllers  │
                    │ Enterprise Admins   │
                    │ Domain Admins       │
                    │ Critical Identity   │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │       TIER 1        │
                    │                     │
                    │ Servers             │
                    │ Server Admins       │
                    │ Infrastructure      │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │       TIER 2        │
                    │                     │
                    │ Workstations        │
                    │ End Users           │
                    │ Helpdesk             │
                    └─────────────────────┘
```

ADHardened is designed to be:

* **Idempotent** — safe to run repeatedly.
* **Auditable** — every execution generates a log and a rollback journal.
* **Reversible** — the previous value of every change is recorded before modification whenever possible.
* **Modular** — individual security functions can be enabled or disabled.
* **Preview friendly** — every change can be previewed with `-WhatIf`; `-DryRun` lists the enabled functions.

---

<a id="features"></a>

## ✨ Features

### Active Directory Architecture

* Tier 0 / Tier 1 / Tier 2 OU structure
* Tier 1 Legacy support
* Dedicated administrative containers
* Tier-specific security boundaries
* Automated group creation

### Group Policy Security

* Security-hardening GPO import
* Forest functional level-aware selection
* Granular GPO linking
* Separate policies for:

  * Domain Controllers
  * Servers
  * Workstations
  * Users
  * Administrators
* Network baseline GPOs:

  * `Firewall-Hardened`: firewall enabled on all profiles, inbound blocked by default
  * `WinRM-Server-Hardened` / `WinRM-Client-Hardened`: no Basic / Digest / CredSSP / unencrypted traffic, channel binding Strict, listener filter
  * `PowerShellv2-Disabled`: PowerShell 2.0 engine removed (same idea as `SMBv1-Disabled`)

### Active Directory Hardening

* ADSI unauthenticated bind hardening
* DsHeuristics LDAP security mitigation (CVE-2021-42291 / KB5008383)
* Machine Account Quota configuration
* Kerberos encryption type hardening
* Active Directory Recycle Bin enablement
* LAPS prerequisites
* BitLocker prerequisites
* Pre-Windows 2000 group lockdown
* Tier 0 account delegation protection
* Tier 0 administrators added to `Protected Users`, rescue account excepted
* Print Spooler disabled on domain controllers (`Spooler-Disabled` GPO)
* Privileged group auditing
* Authentication Policy Silos
* Tier OU ACL delegation
* Fine-Grained Password Policies (PSO) per population: tier admins, service accounts, standard users

### Reporting

* `-ReportOnly` mode: read-only evaluation of every control
* Risky account audit and AD CS audit (ESC1 to ESC8)
* Self-contained HTML report, plus CSV and JSON, with a compliance score (overall and per category)

### Operational Safety

* Preflight environment validation
* Centralized logging
* Severity-based log levels
* Error summary and non-zero exit code when an operation fails
* Best-effort rollback driven by one rollback journal per run
* `-WhatIf` support
* `-DryRun` mode
* Offline Pester test suite

---

<a id="architecture"></a>

## 🏗️ Architecture

ADHardened separates administrative responsibilities into security tiers.

### Tier 0

Assets and identities that control the Active Directory environment.

Examples:

* Domain Controllers
* Domain Admins
* Enterprise Admins
* Schema Admins
* Tier 0 administrative accounts

### Tier 1

Server and infrastructure administration.

Examples:

* Member servers
* Application servers
* Infrastructure services
* Server administrators

### Tier 2

User and workstation administration.

Examples:

* Workstations
* Standard users
* Helpdesk operations

The goal is to prevent administrative credentials from being reused across security boundaries.

---

<a id="prerequisites"></a>

## ✅ Prerequisites

* Windows Server with RSAT
* Active Directory Domain Services
* PowerShell 5.1 or later
* PowerShell 7 supported with Windows Compatibility where required
* `ActiveDirectory` PowerShell module
* `GroupPolicy` PowerShell module
* `LAPS` module (optional)
* Domain Administrator privileges
* Active Directory forest/domain functional level ≥ Windows Server 2008 R2

> The Active Directory Recycle Bin requires a forest functional level of at least Windows Server 2008 R2.
> The Authentication Policy Silo requires a domain functional level of at least Windows Server 2012 R2.

---

<a id="usage"></a>

## ▶️ Usage

The main deployment script is:

```text
adhardened.ps1
```

The rollback script is:

```text
restore.ps1
```

### Standard execution

```powershell
.\adhardened.ps1
```

---

### Recommended: preview first

```powershell
.\adhardened.ps1 -WhatIf
```

Lists every change that would be made, without applying any. No rollback journal is created.
On a domain where nothing has been deployed yet, missing OUs and GPOs are reported as warnings.

```powershell
.\adhardened.ps1 -DryRun
```

Runs the preflight checks and only lists which functions are enabled.

---

### Report only (hardening score)

```powershell
.\adhardened.ps1 -ReportOnly
```

Read-only. Nothing is modified and no rollback journal is created. The script evaluates the
**current** state of the domain for every control (domain hardening, Tier 0 protection, PSO,
GPO import and linking) and writes:

```text
reports/hardening_report_YYYYMMDD_HHMMSS.html   readable report (open in a browser)
reports/hardening_report_YYYYMMDD_HHMMSS.csv    one line per control
reports/hardening_report_YYYYMMDD_HHMMSS.json   results + score
```

The HTML file is self-contained (no external resource, safe to mail or archive): score gauge,
score per category, status counters, and a table filterable by status and searchable by text.
Light/dark theme follows the system setting.

Each line has a `Status`:

| Status | Meaning |
| --- | --- |
| `Compliant` | The control is in place |
| `NonCompliant` | Missing or only partly applied (`Remediation` says which function to enable) |
| `NotApplicable` | Cannot be evaluated (OU missing, GPO without backup in the repository...) - not scored |
| `Error` | The check itself failed - not scored |

#### Risky accounts (`Account risks`)

| Id | Finding (enabled accounts only) |
| --- | --- |
| `RISK-01` | Kerberoastable user accounts (SPN on a user) |
| `RISK-02` | No Kerberos pre-authentication (AS-REP roasting) |
| `RISK-03` | Unconstrained delegation outside domain controllers |
| `RISK-04` / `RISK-05` | Inactive users / computers |
| `RISK-06` | Age of the `krbtgt` password |

Thresholds are in `Global_config.json`: `"RiskAudit": { "InactiveDays": 90, "KrbtgtMaxAgeDays": 180 }`.

#### AD CS (`AD CS`)

Runs only when an Enterprise CA is published in the forest, otherwise one `NotApplicable` line.
Checks ESC1 to ESC8. Know the limits before relying on a `Compliant` result:

* Only broad principals are considered (Everyone, Anonymous, Authenticated Users, Users, Domain Users,
  Domain Computers). A template open to a large custom group is not reported; deny ACEs are ignored.
* ESC6 and ESC7 read the registry of the CA: the `Remote Registry` service must be reachable, otherwise `Error`.
* ESC8 only probes `/certsrv/`. HTTPS-only web enrollment needs a manual check of Extended Protection.

`Score = Compliant / (Compliant + NonCompliant)`, reported overall and per category. The column
`ConfiguredToApply` shows whether the control is enabled in `Global_config.json`, so you can tell
"not yet applied" from "not intended".

---

### Debug logging

```powershell
.\adhardened.ps1 -LogLevel DEBUG
```

---

### Skip preflight checks

Not recommended:

```powershell
.\adhardened.ps1 -SkipPreflight
```

---

### Skip the rollback journal

Not recommended (the run cannot be restored afterwards):

```powershell
.\adhardened.ps1 -SkipBackup
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Aborted (preflight, configuration or fatal error) |
| `2` | Finished, but at least one operation failed: see the log. The journal is marked `CompletedWithErrors` |

---

## Logs and Backups

### Logs

```text
logs/sec_ad_YYYYMMDD_HHMMSS.log
```

### Rollback journal (one file per run)

```text
backups/journal/rollback_YYYYMMDD_HHMMSS.json
backups/journal/gpo_preimport_*/          previous content of GPOs overwritten by the run
```

### Reports

```text
reports/hardening_report_YYYYMMDD_HHMMSS.html
reports/hardening_report_YYYYMMDD_HHMMSS.csv
reports/hardening_report_YYYYMMDD_HHMMSS.json
```

<a id="configuration"></a>

## ⚙️ Configuration

ADHardened uses JSON configuration files located in the `Config/` directory.

### Global_config.json

This file controls the overall deployment.

Example:

```json
{
    "RootDN": "DC=lab,DC=local",
    "AdmName": "ADM",
    "TierNames": [
        "Tier0",
        "Tier1",
        "Tier2",
        "Tier1_Legacy"
    ],
    "TargetDomain": "lab.local",
    "GPOBackupPath": "GPO",
    "Functions": {
        "InitializeADStructure": true,
        "ImportSecurityHardeningGPOs": true,
        "ApplyGPOsToTiers": true,
        "SetADSIUnauthenticatedBind": true,
        "SetDsHeuristicsLDAPSecurity": true,
        "SetTierOUDelegation": false,
        "SetFineGrainedPasswordPolicies": false,
        "NewTier0AuthenticationPolicySilo": false,
        "LockPreWindows2000Group": false,
        "GetPrivilegedGroupAudit": false,
        "SetTier0AccountSensitive": false,
        "AddTier0ToProtectedUsers": false
    }
}
```

Security-sensitive functions are disabled by default and must be explicitly enabled.

#### Protected Users (`AddTier0ToProtectedUsers`)

Adds the users of `_Tier0\Admins`, `Tier0_Admins`, Domain / Enterprise / Schema Admins to `Protected Users`.
Protected accounts cannot use NTLM, DES/RC4 or delegation, their credentials are not cached and their TGT
lasts 4 hours.

* The built-in Administrator (RID 500) and the accounts in `BreakGlassAccounts` are never added.
  At least one of them must be an enabled Domain Admin outside the group, otherwise nothing changes.
* Disabled accounts and accounts with an SPN are skipped.
* Additions are recorded in the rollback journal.
* Accounts whose password was set before the domain reached functional level 2008 have no AES key:
  reset their password first.

```json
"BreakGlassAccounts": [ "breakglass-t0" ]
```

---

### GPO_config.json

Defines which GPOs are linked to which tiers and organizational units.

See [GPO Linking Strategy](#gpo-linking-strategy).

---

### PSO_config.json

Fine-Grained Password Policies, applied by `SetFineGrainedPasswordPolicies` (domain functional level 2008 or later).
One PSO per population, each targeting global security groups:

| PSO | Precedence | Min length | Lockout | Groups |
| --- | --- | --- | --- | --- |
| `PSO-Tier0-Admins` | 10 | 16 | 3 failures / 15 min | `Tier0_Admins` |
| `PSO-Tier1-Admins` | 20 | 15 | 3 failures / 15 min | `Tier1_Admins`, `Tier1_Legacy_Admins` |
| `PSO-Tier2-Admins` | 30 | 15 | 3 failures / 15 min | `Tier2_Admins` |
| `PSO-Service-Accounts` | 40 | 25 | none (a lockout would be a denial of service) | `Service-Accounts` |
| `PSO-Standard-Users` | 100 | 12 | 3 failures / 15 min | `Tier2_Users` |

Behavior:

* Idempotent: a PSO that already matches is left untouched; subjects already applied are skipped.
* A missing group is skipped with a warning (the group `Service-Accounts` is not created by ADHardened).
* Every change goes into the rollback journal (PSO created, previous settings, subject added).
* The Default Domain Policy is **not** modified. PSOs only affect members of the listed groups.
* Check the result with `Get-ADUserResultantPasswordPolicy -Identity <user>`.

Test the lockout settings on administrator accounts in a lab first.

---

### Silo_config.json

Authentication Policy Silo configuration:

```json
{
    "PolicyName": "Tier0-AuthPolicy",
    "SiloName": "Tier0-Silo",
    "Mode": "Audit",
    "TGTLifetimeMinutes": 45,
    "Members": {
        "Users": [
            "t0-admin1",
            "t0-admin2"
        ],
        "Computers": [
            "DC01$",
            "DC02$",
            "PAW-T0-01$"
        ],
        "Services": []
    }
}
```

Start with:

```json
"Mode": "Audit"
```

Only switch to:

```json
"Mode": "Enforce"
```

after validating the resulting audit events and authentication behavior.

---

<a id="module-structure"></a>

## 🧩 Module Structure

### Logging.psm1

Centralized logging.

Responsibilities:

* Console output
* File logging
* Severity levels
* Timestamped execution logs

---

### Journal.psm1

Single per-run rollback journal.

Responsibilities:

* One `rollback_<timestamp>.json` per run, flushed after every change
* Entries for attributes, created objects, ACLs, group members, GPO imports and links, PSO, silo assignments
* Replay in reverse order (`Restore-RunJournal`)
* No-op when no journal is active, so hardening functions still work standalone

---

### RiskAudit.psm1 / ADCSAudit.psm1

Read-only audits added to the report: risky accounts, and AD CS misconfigurations.

---

### Reporting.psm1

Read-only hardening report.

Responsibilities:

* Evaluate AD hardening, Tier 0 protection, PSO and GPO import / linking
* Compliance score overall and per category
* HTML (self-contained), CSV and JSON export

---

### Validation.psm1

Preflight validation.

Checks:

* Required PowerShell modules
* PowerShell version
* Administrative privileges
* Active Directory connectivity
* Configuration integrity

---

### GPO.psm1

GPO management.

Responsibilities:

* GPO import
* GPO detection
* Granular linking, including the Domain Controllers OU
* Functional-level specific links
* Idempotent GPO deployment

---

### ADStructure.psm1

Active Directory structure creation.

Responsibilities:

* Tier OU creation
* Administrative OU creation
* Group creation
* Tier hierarchy deployment

---

### ADHardening.psm1

Security hardening functions.

Responsibilities:

* Domain-level hardening
* Kerberos security settings
* Machine Account Quota
* ADSI binding security
* DsHeuristics LDAP security mitigation (CVE-2021-42291)
* Active Directory Recycle Bin
* LAPS
* BitLocker prerequisites
* OU ACL delegation
* Authentication Policy Silos
* Privileged group auditing
* Pre-Windows 2000 group lockdown
* Tier 0 account protection

---

<a id="gpo-linking-strategy"></a>

## 🔗 GPO Linking Strategy

GPOs are linked to the most appropriate organizational unit rather than automatically linking everything at the tier root.

This avoids applying inappropriate user or computer policies.

### Granular configuration

Example:

```json
{
    "TierMappings": {
        "Tier2": {
            "description": "Workstations and end users",
            "subOUs": {
                "Workstations": {
                    "gpos": [
                        "Bitlocker-Enabled"
                    ]
                },
                "Users": {
                    "gpos": [
                        "ScreenLock-enabled"
                    ]
                },
                "Admins": {
                    "gpos": []
                }
            }
        }
    }
}
```

The special `_root` key can be used to link a GPO directly to the tier root OU.

---

### Domain Controllers

Domain controllers stay in the built-in `Domain Controllers` OU. The `DomainControllers` section of
`GPO_config.json` lists the GPOs linked there:

* The links are inserted **above the Default Domain Controllers Policy**, in the configured order
  (that default policy sets LDAP server signing to `Negotiate`, which would otherwise win).
* GPOs listed in `disabledGpos` are created as **disabled links**. Enable each one once validated:

| Disabled link | Why |
| --- | --- |
| `NTLM-Disabled` | Denies NTLM for the **whole domain**. Review the `NTLM-Audit-Enabled` events first |
| `SMBv3.1.1-Enforced` | Older clients lose access to SYSVOL / NETLOGON |
| `VBS-Enabled` | Turns on Credential Guard with UEFI lock, not recommended on domain controllers |
| `RPC-Hardened` | CIS reserves these settings to member servers |

```powershell
Set-GPLink -Name 'NTLM-Disabled' -Target (Get-ADDomain).DomainControllersContainer -LinkEnabled Yes
```

The enabled links **change domain controller behavior** (LDAP signing and channel binding required,
firewall, AES Kerberos...). Test in a lab first. Security settings coming from `GptTmpl.inf` stay in
the registry after a GPO is unlinked: set them back explicitly if you need to revert them on a DC.

### Functional level specific GPOs

`gposLevel2016` (forest level below 2025, up to 2016) and `gposLevel2025` (2025 and later) in a
mapping entry are linked only when the forest level matches.

---

### Legacy flat configuration

The legacy flat format remains supported:

```json
{
    "TierMappings": {
        "Tier2": {
            "gpos": [
                "Applocker-Enabled"
            ]
        }
    }
}
```

---

### GPO Categories

The default configuration groups policies into categories.

#### AllComputers

Applies to:

* Domain Controllers
* Servers
* Workstations

#### ServersOnly

Server-specific security policies.

#### WorkstationsOnly

Workstation security policies such as:

* BitLocker
* AppLocker
* Exploit Guard
* LAPS

#### UsersSide

User-context security policies such as:

* Screen lock
* WPAD restrictions
* Proxy lockdown

---

### Idempotence

ADHardened checks existing GPO links before making changes.

Re-running the deployment is therefore safe.

The final summary reports:

* Newly linked GPOs
* Already linked GPOs
* Missing GPOs
* Missing OUs
* Failed operations

---

<a id="advanced-ad-hardening"></a>

## 🛡️ Advanced AD Hardening

Advanced hardening features are disabled by default.

Review and enable each feature individually.

| Function                           | Purpose                                                           | Potential Risk                                              |
| ---------------------------------- | ----------------------------------------------------------------- | ----------------------------------------------------------- |
| `SetTierOUDelegation`              | Creates tier admin groups and applies OU ACL delegation           | Incorrect delegation may cause administrative access issues |
| `NewTier0AuthenticationPolicySilo` | Creates and configures a Tier 0 Authentication Policy Silo        | Enforce mode can block authentication                       |
| `LockPreWindows2000Group`          | Removes members from the Pre-Windows 2000 Compatible Access group | Legacy applications may stop working                        |
| `GetPrivilegedGroupAudit`          | Audits privileged group membership                                | Read-only operation                                         |
| `SetTier0AccountSensitive`         | Sets `AccountNotDelegated` on Tier 0 accounts                     | Kerberos delegation may stop working intentionally          |

---

### Authentication Policy Silo

All silo parameters are stored in:

```text
Config/Silo_config.json
```

Example:

```json
{
    "PolicyName": "Tier0-AuthPolicy",
    "SiloName": "Tier0-Silo",
    "Mode": "Audit",
    "TGTLifetimeMinutes": 45,
    "Members": {
        "Users": [
            "t0-admin1",
            "t0-admin2"
        ],
        "Computers": [
            "DC01$",
            "DC02$",
            "PAW-T0-01$"
        ],
        "Services": []
    }
}
```

#### Audit mode

The policy and silo are created but not enforced.

Monitor relevant Domain Controller events before enabling enforcement.

#### Enforce mode

Non-members may be blocked from authenticating to protected resources.

Only enable after validating the impact in your environment.

Re-running the function is safe:

* Existing policies are updated.
* Existing silos are updated.
* Member assignment is additive.
* Existing members are not automatically removed.

---

### Manual cleanup helper

`Remove-PrivilegedGroupMember` is intentionally not connected to the main orchestrator.

Audit first:

```powershell
Import-Module .\Modules\ADHardening.psm1

Get-PrivilegedGroupAudit `
    -ReportPath .\logs\audit.json
```

Dry-run a removal:

```powershell
Remove-PrivilegedGroupMember `
    -GroupName 'Domain Admins' `
    -MemberSamAccountName 'jdoe' `
    -WhatIf
```

Perform the removal:

```powershell
Remove-PrivilegedGroupMember `
    -GroupName 'Domain Admins' `
    -MemberSamAccountName 'jdoe'
```

The built-in `Administrator` account is protected unless:

```powershell
-AllowAdministratorRemoval
```

is explicitly provided.

---

### Recommended Hardening Order

1. Initialize the Active Directory structure.
2. Import security GPOs.
3. Apply GPOs to the appropriate tiers.
4. Enable Tier 0 account protection.
5. Lock down the Pre-Windows 2000 group after checking legacy dependencies.
6. Audit privileged groups.
7. Review the audit results.
8. Configure tier OU delegation.
9. Configure Authentication Policy Silos.
10. Start in `Audit` mode.
11. Switch to `Enforce` only after validation.

---

<a id="rollback"></a>

## ↩️ Rollback

Every run that modifies Active Directory writes **one rollback journal**:

```text
backups/journal/rollback_YYYYMMDD_HHMMSS.json
```

Each change is appended with what is needed to undo it, and the file is flushed after every entry
(it is usable even if the run crashes). `restore.ps1` replays the journal **in reverse order**, so
the newest change is undone first: links before GPOs, child OUs before parent OUs.

The `restore.ps1` script remains a separate entry point from `adhardened.ps1`.
This separation prevents mixing deployment and rollback workflows.

### Journal restore

```powershell
# List journals
.\restore.ps1 -List

# Show the content of the last journal
.\restore.ps1 -LastJournal -ShowJournal

# Preview, then restore, the last run
.\restore.ps1 -LastJournal -WhatIf
.\restore.ps1 -LastJournal

# Restore a specific run
.\restore.ps1 -JournalFile .\backups\journal\rollback_20260510_213601.json
```

Behavior:

* One confirmation for the whole journal; `-WhatIf` lists every entry that would be undone.
* A failing entry is reported and skipped, the others are still processed.
* Undone entries are marked `RestoredAt`; they are not replayed unless `-Force` is given.
* `-LastJournal` picks the most recent run (by the date in the file name).
* Exit code `2` when at least one entry could not be restored.

The journal is the only rollback mechanism. The former `state_backup_*`, `acl_*` and
`preWin2000_members_*` files are no longer produced or restored; to restore one, use a release of the
repository that still contains `StateManagement.psm1`.

| Entry type | Recorded by | Undo |
| --- | --- | --- |
| `AdAttribute` | ADSI bind, dSHeuristics, MachineAccountQuota, Kerberos encryption types | Previous value restored, or attribute cleared |
| `AdObjectCreated` | OUs, groups, authentication policy / silo | Object removed (only if it has no child) |
| `AdAcl` | Tier OU delegation, LAPS permissions | Previous security descriptor restored |
| `GroupMember` | Pre-Windows 2000 lockdown, privileged group removal | Member re-added |
| `AccountNotDelegated` | Tier 0 sensitive accounts | Previous flag restored |
| `GpoImport` | GPO import | GPO removed if created, otherwise previous content re-imported from `gpo_preimport_*` |
| `GpoLink` | GPO linking | Link removed |
| `GpoLinkOrder` | Reordered link on the Domain Controllers OU | Previous order restored |
| `Pso`, `PsoSubject` | Fine-grained password policies | PSO removed / previous settings restored; subject removed |
| `SiloMember` | Authentication policy silo members | Silo assignment cleared |
| `Irreversible` | Recycle Bin, LAPS schema, updated existing policy / silo | Reported as a manual action |

---

### What Cannot Be Fully Reversed

Some changes are inherently irreversible or require manual remediation.

Examples:

* Active Directory Recycle Bin enablement
* LAPS schema updates
* Updates of an already existing authentication policy / silo (previous settings are not recorded)
* OUs containing user-created child objects

Rollback is therefore **best effort** and should not replace a complete Active Directory backup strategy.

---

<a id="security-considerations"></a>

## 🔐 Security Considerations

ADHardened modifies security-critical Active Directory settings.

Before using it in production:

* Test all changes in a dedicated lab.
* Review every GPO.
* Validate the impact on legacy applications.
* Maintain full System State backups of Domain Controllers.
* Use the rollback journal as a complement, not a replacement.
* Review the firewall GPO (`Firewall-Hardened`) on a pilot OU first: inbound traffic not allowed by an enabled rule is blocked.
* Review all advanced hardening functions before enabling them.
* Start Authentication Policy Silos in `Audit` mode.
* Monitor Domain Controller security logs after changes.
* Maintain a documented rollback procedure.
* Test restoration procedures regularly.

### AppLocker is not a security boundary: add App Control for Business (WDAC)

The `Applocker-Enabled` GPO reduces the attack surface but cannot close every bypass. It is shipped in **audit mode**. For a real security boundary, Microsoft recommends **App Control for Business** (formerly WDAC) as a complement: it also controls kernel drivers and applies to administrators. ADHardened does **not** deploy it.

Suggested deployment path:

1. Pick a reference workstation or PAW with a clean, representative software set.
2. Start from a Microsoft template in `C:\Windows\schemas\CodeIntegrity\ExamplePolicies` (for example `AllowMicrosoft.xml`), or use the App Control Wizard. Add rules for your own applications.
3. Keep **audit mode** (rule option `3`) and compile the policy:

   ```powershell
   Copy-Item C:\Windows\schemas\CodeIntegrity\ExamplePolicies\AllowMicrosoft.xml .\AppControl.xml
   Set-RuleOption -FilePath .\AppControl.xml -Option 3     # audit mode
   ConvertFrom-CIPolicy -XmlFilePath .\AppControl.xml -BinaryFilePath .\SIPolicy.p7b
   ```

4. Deploy to a pilot OU only. By GPO: `Computer Configuration > Administrative Templates > System > Device Guard > Deploy App Control for Business`, pointing to the `.p7b` on a share readable by the computer accounts. GPO deployment only supports the single policy format; use Intune or `CiTool.exe` for multiple policies.
5. Review the events in `Microsoft-Windows-CodeIntegrity/Operational` (`3076` = would be blocked, `3077` = blocked) and complete the rules.
6. Remove option `3` (`Set-RuleOption -FilePath .\AppControl.xml -Option 3 -Delete`), recompile, and extend ring by ring.

Before enforcing, keep a recovery path (tested removal procedure, BitLocker recovery keys): a wrong kernel-mode rule can prevent a machine from booting.

References:

* Microsoft: [App Control for Business overview](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/appcontrol)
* Microsoft: [App Control and AppLocker compared](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/appcontrol-and-applocker-overview)
* Microsoft: [Design guide](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/appcontrol-design-guide)
* Microsoft: [Policy for fully managed devices](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/create-appcontrol-policy-for-fully-managed-devices)
* Microsoft: [Deployment guide](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/deployment/appcontrol-deployment-guide)
* Microsoft: [Deployment with Group Policy](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/deployment/deploy-appcontrol-policies-using-group-policy)
* Microsoft: [Operational guide (events, debugging)](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/appcontrol-operational-guide)
* Microsoft: [Applications that can bypass App Control](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/applications-that-can-bypass-appcontrol)
* Microsoft: [Recommended driver block rules](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules)
* Tools: [App Control Wizard](https://webapp-wdac-wizard.azurewebsites.net/), [WDAC Toolkit](https://github.com/MicrosoftDocs/WDAC-Toolkit)
* Community: [Harden Windows Security wiki](https://github.com/HotCakeX/Harden-Windows-Security/wiki)
* AppLocker: [ANSSI technical note](https://messervices.cyber.gouv.fr/documents-guides/np_applocker_notetech-v2.pdf) (French), [AaronLocker](https://github.com/microsoft/AaronLocker), [Ultimate AppLocker Bypass List](https://github.com/api0cradle/UltimateAppLockerByPassList)

---

<a id="testing"></a>

## 🧪 Testing

ADHardened includes an offline Pester test suite.

No live Active Directory environment is required.

Run tests:

```powershell
.\Tests\Invoke-Tests.ps1
```

Run tests with CI-compatible NUnit XML output:

```powershell
.\Tests\Invoke-Tests.ps1 -CI
```

Results are written to:

```text
Tests/TestResults.xml
```

The test runner automatically installs Pester 5 or later if required.

---

<a id="roadmap"></a>

## 📝 Roadmap

### Completed

* [x] Centralized logging
* [x] Preflight validation
* [x] PowerShell 7 compatibility fallback
* [x] `-WhatIf` support
* [x] `-DryRun` support
* [x] Best-effort rollback
* [x] Tiered OU structure
* [x] Tier-specific GPO linking
* [x] OU and group ACL delegation
* [x] Authentication Policy Silos
* [x] Privileged group auditing
* [x] Pre-Windows 2000 group lockdown
* [x] Tier 0 account protection
* [x] Offline Pester test suite
* [x] Modular PowerShell architecture
* [x] Granular GPO linking per sub-OU
* [x] GPO linking on the Domain Controllers OU
* [x] `-ReportOnly` mode with HTML / CSV / JSON report and compliance score
* [x] Fine-Grained Password Policies (PSO)
* [x] Firewall, WinRM and legacy feature removal GPOs
* [x] Single rollback journal per run

### Planned

* [ ] GitHub Actions CI pipeline
* [ ] PSScriptAnalyzer integration
* [ ] Automated Pester execution
* [ ] Extended hybrid Active Directory support
* [ ] Additional security baseline profiles
* [ ] Per-machine posture report (local state of firewall, WinRM, SMBv1, PowerShell 2.0)
* [ ] Additional Tier 0 protection controls

---

## Project Status

**ADHardened** is an Active Directory security automation framework designed to help organizations deploy a structured, tiered, and hardened Active Directory environment.

It should be considered a security automation framework and reference implementation.

Always validate its behavior against your own:

* Active Directory architecture
* Security requirements
* Legacy applications
* Compliance requirements
* Operational processes

---

## License

See [`LICENSE`](LICENSE).

---

**ADHardened — Harden Active Directory. Defend the Domain.**
