<div align="center">

# 🛡️ Microsoft Entra ID Toolkit

**Audit identity security, review privileged access and track Conditional Access changes with PowerShell.**

![PowerShell](https://img.shields.io/badge/PowerShell-7.4-5391FE?style=for-the-badge&logo=powershell&logoColor=white)
![Microsoft Graph](https://img.shields.io/badge/Microsoft_Graph-SDK_2.x-0078D4?style=for-the-badge&logo=microsoft&logoColor=white)
![Entra ID](https://img.shields.io/badge/Entra_ID-Audit_and_PIM-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white)
![Pester](https://img.shields.io/badge/Tests-Pester_5-2E7D32?style=for-the-badge)
[![CI](https://img.shields.io/github/actions/workflow/status/shevchenkod/entra-id-toolkit/ci.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/shevchenkod/entra-id-toolkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](LICENSE)

</div>

<div align="center">

| 📜 **4 scripts** | 🔍 **6 audit areas** | ✅ **47 Pester tests** | 🖥️ **Windows and Linux CI** | 🔒 **Read-only reports** |
|:-:|:-:|:-:|:-:|:-:|

</div>

---

## 👀 What the report looks like

`Get-EntraSecurityReport.ps1` writes one CSV per topic and a `summary.md` into a new timestamped folder. The table below is the real output of the unchanged script, run against a **synthetic tenant** with [`examples/Invoke-DemoReport.ps1`](examples/Invoke-DemoReport.ps1): 30 users, three guests, privileged roles, app credentials and five Conditional Access policies. CI regenerates it on every push. Full output: [`examples/sample-report/`](examples/sample-report/).

| Check | Result |
| --- | --- |
| Enabled users without MFA registration | 5 |
| Administrators without MFA registration | 1 |
| Accounts with last successful sign-in older than 90 days | 3 |
| Accounts older than 90 days with no successful sign-in recorded (unknown activity) | 1 |
| Guest accounts | 3 |
| Guest invitations still pending | 1 |
| Role assignments, active | 4 |
| Role assignments, eligible | 3 |
| Active role assignments without an end date | 3 |
| Distinct principals with an active Global Administrator assignment | 3 |
| Distinct users holding a role (active or eligible) without MFA registration | 2 |
| Credentials expired | 1 |
| Credentials expiring within 30 days | 1 |
| Credentials valid (not listed) | 2 |
| Conditional Access policies: on | 3 |
| Conditional Access policies: report-only | 1 |
| Conditional Access policies: off | 1 |
| Conditional Access policies with exclusions | 3 |
| Heuristic: legacy authentication blocked for all users | yes |
| Heuristic: MFA for all users and all apps | NOT FOUND |
| Heuristic: MFA for administrator roles | yes |

What it caught in the demo tenant: an administrator without MFA, two dormant accounts (last successful sign-in 150 and 210 days ago), a guest invitation never accepted, an expired app secret, a spreadsheet formula in a guest's display name (exported as text, not executed) and no enforced MFA policy for all users – it exists, but only in report-only mode.

A check that could not run shows `Unavailable` with the reason, never zero. Heuristic checks look at the shape of Conditional Access policies only; confirm real coverage with the What If tool and the sign-in logs.

Try it without a tenant:

```powershell
./examples/Invoke-DemoReport.ps1 -OutputPath ./demo-output
```

--- | --- |
| Enabled users without MFA registration | 14 |
| Administrators without MFA registration | 0 |
| Accounts with last successful sign-in older than 90 days | 37 |
| Accounts older than 90 days with no successful sign-in recorded (unknown activity) | 9 |
| Guest accounts | 52 |
| Guest invitations still pending | 11 |
| Role assignments, active | 8 |
| Role assignments, eligible | Unavailable |
| Active role assignments without an end date | 3 |
| Distinct users holding a role (active or eligible) without MFA registration | Unavailable |
| Credentials expired | 2 |
| Credentials expiring within 30 days | 4 |
| Conditional Access policies: on / report-only / off | 12 / 2 / 1 |
| Heuristic: legacy authentication blocked for all users | yes |
| Heuristic: MFA for all users and all apps | NOT FOUND |

> **Unavailable checks:** Eligible role assignments – the tenant is not licensed for PIM.
> Heuristic checks look at the shape of Conditional Access policies only. Confirm real coverage with the What If tool and the sign-in logs.

---

## 🏗️ How an audit run works

```mermaid
graph TB
    subgraph Auth["🔑 Session"]
        A["Connect-MgGraph<br/>read-only scopes"]
        T["Tenant GUID<br/>check"]
    end
    subgraph Collect["🔍 Checks - each isolated"]
        U["Users and<br/>sign-in activity"]
        M["MFA<br/>registration"]
        R["Role assignments<br/>active, eligible"]
        S["App secrets and<br/>certificates"]
        C["Conditional Access<br/>policies"]
    end
    subgraph Out["📄 New run folder"]
        F["CSV per topic"]
        Y["summary.md<br/>Unavailable checks"]
    end
    A --> T
    T --> U & M & R & S & C
    U & M & R & S & C --> F
    F --> Y
```

Each check runs on its own. If one fails, for example because of a missing license, it is marked `Unavailable` with the reason and the rest of the report is still produced. Every run writes into its own folder, so an old CSV is never mistaken for a new result.

---

## 📜 Scripts

| Script | What it does | Changes the tenant? |
| --- | --- | --- |
| [Get-EntraSecurityReport.ps1](scripts/Get-EntraSecurityReport.ps1) | Audit: MFA registration, dormant accounts, guests, role assignments, app credentials, Conditional Access summary. | No |
| [Get-PimEligibilityReport.ps1](scripts/Get-PimEligibilityReport.ps1) | Who is eligible or active for which directory role, with expiry dates. | No |
| [Request-PimRoleActivation.ps1](scripts/Request-PimRoleActivation.ps1) | Self-activate one of your own eligible roles with a justification and duration. `-WhatIf` supported. | Only your own activation |
| [Export-ConditionalAccessPolicies.ps1](scripts/Export-ConditionalAccessPolicies.ps1) | One stable, sorted JSON file per Conditional Access policy, for review and diffs. `-WhatIf` supported. | No (writes local files) |

Every script has full help: `Get-Help ./scripts/Get-EntraSecurityReport.ps1 -Full`. Background notes: [Conditional Access baseline](docs/conditional-access-baseline.md) and [PIM practices](docs/pim-practices.md).

---

## 🚀 Quick start

```powershell
git clone https://github.com/shevchenkod/entra-id-toolkit.git
cd entra-id-toolkit

# 1. Full audit; a new entra-security-report-<timestamp> folder is created inside ./reports
./scripts/Get-EntraSecurityReport.ps1 -TenantId contoso.onmicrosoft.com -OutputPath ./reports

# 2. Who can do what in PIM
./scripts/Get-PimEligibilityReport.ps1 | Format-Table Role, Principal, State, End, DaysToExpiry

# 3. Activate a role you are eligible for (dry run first)
./scripts/Request-PimRoleActivation.ps1 -ListEligible
./scripts/Request-PimRoleActivation.ps1 -RoleName 'User Administrator' `
    -Justification 'Password reset for locked-out user' -DurationMinutes 60 -WhatIf

# 4. Snapshot Conditional Access into a folder that stays in a PRIVATE location
./scripts/Export-ConditionalAccessPolicies.ps1 -OutputPath ../ca-export-private -IncludeNamedLocations -WhatIf
```

`-TenantId` accepts a tenant GUID or a verified domain. A GUID is checked against the tenant of the Graph session, so a session that belongs to another tenant is never reused by mistake.

## 📦 Requirements

- PowerShell 7.2 or newer. `Export-ConditionalAccessPolicies.ps1` needs PowerShell 7.4 or newer.
- Microsoft Graph PowerShell SDK v2. Install only what is needed:

```powershell
Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Reports, `
    Microsoft.Graph.Applications, Microsoft.Graph.Identity.Governance, Microsoft.Graph.Identity.SignIns `
    -Scope CurrentUser
```

- An account that can consent to the delegated permissions below, or an administrator who has granted consent for the "Microsoft Graph Command Line Tools" application.
- Licensing: sign-in activity needs Microsoft Entra ID P1. PIM eligibility needs Entra ID P2 or Microsoft Entra ID Governance. Without them the affected check is marked `Unavailable`.

Tested with PowerShell 7.6 and Microsoft Graph PowerShell SDK 2.34 (unit tests with mocked Graph cmdlets). Other SDK versions are untested; please report problems.

## 🔐 Permissions (least privilege)

All scripts use delegated permissions and request only what they need. Reports ask for read scopes only.

| Script | Graph permissions |
| --- | --- |
| `Get-EntraSecurityReport.ps1` | `User.Read.All`, `AuditLog.Read.All`, `RoleManagement.Read.Directory`, `Application.Read.All`, `Policy.Read.All`, `Directory.Read.All` |
| `Get-PimEligibilityReport.ps1` | `RoleManagement.Read.Directory`, `Directory.Read.All` |
| `Request-PimRoleActivation.ps1` | `User.Read`, `RoleEligibilitySchedule.Read.Directory`, `RoleAssignmentSchedule.ReadWrite.Directory` |
| `Export-ConditionalAccessPolicies.ps1` | `Policy.Read.All` |

The signed-in account also needs a suitable Entra role. For the reports, Global Reader covers everything; Security Reader plus Reports Reader is enough for most of it. For activation, the account must already be eligible for the role. The scripts never grant anyone new access.

---

## 📋 What the audit reports

| File | Content |
| --- | --- |
| `users-without-mfa.csv` | Enabled accounts with no MFA method registered, administrators first. |
| `dormant-accounts.csv` | Enabled accounts whose last successful sign-in is older than `-StaleDays` (default 90), plus accounts with no successful sign-in recorded, listed as unknown activity. |
| `guest-accounts.csv` | All guests with invitation state and last successful sign-in. |
| `role-assignments.csv` | Active and eligible directory role assignments, permanent or time-bound, with an MFA flag for users. |
| `app-credentials.csv` | Application (optionally service principal) secrets and certificates that are expired or expire within `-CredentialWarningDays` (default 30). |
| `conditional-access-summary.csv` | Every policy with state, target (users or workload identities), inclusions and exclusions, apps, client types and grant controls. |
| `summary.md` | Results per check, unavailable checks with reasons, and heuristic Conditional Access checks. |

Dormant accounts use the last successful sign-in, so failed attempts such as password spraying do not make an account look active. Counts for privileged users are distinct accounts, not assignments.

## 🧯 Safety notes

- The reports are read-only. They request read scopes and never write to the tenant.
- `Request-PimRoleActivation.ps1` supports `-WhatIf` and `-Confirm`. Lookups still run under `-WhatIf`, the activation request does not.
- `Export-ConditionalAccessPolicies.ps1` writes local files only, and every write goes through `-WhatIf` and `-Confirm`. `-RemoveStale` deletes only files that its own earlier run wrote (recorded in a manifest with the tenant ID), and a folder that holds another tenant's export is refused.
- Exports and audit reports contain tenant identifiers, user and group IDs, exclusions and named locations (corporate IP ranges). Keep them in a private repository or folder, never a public one. This repository's `.gitignore` excludes the usual output names and `*.csv`.
- CSV cells that start with `=`, `+`, `-` or `@` are prefixed with an apostrophe, so a hostile display name cannot run as a spreadsheet formula.
- No secrets are stored or accepted on the command line. Authentication is interactive. For unattended runs use an app registration with a certificate and application permissions, and keep the certificate in a vault.
- Sign-in activity is a best-effort signal. Service-only accounts and rarely used break-glass accounts can look dormant. Review before disabling anything.

## 🧪 Tests and CI

Pester tests in `tests/` run the scripts against mocked Graph cmdlets: no tenant and no Graph modules are needed.

```powershell
Install-Module Pester -MinimumVersion 5.5 -Scope CurrentUser
Invoke-Pester ./tests
Invoke-ScriptAnalyzer -Path ./scripts -Recurse
```

The GitHub Actions workflow runs PSScriptAnalyzer and Pester on Windows and Linux, markdownlint and gitleaks, with pinned action versions and read-only repository permissions. The tests include regression cases for failed checks (`Unavailable` instead of zero), `-WhatIf`, tenant mismatch and workload identity policies.

## 🤝 Contributing

Issues and pull requests are welcome. Keep scripts read-only by default, add `SupportsShouldProcess` to anything that changes state, add or update a test, and keep tenant-specific values out of examples (use `contoso.onmicrosoft.com` and similar placeholders).

## 📄 License

MIT, see [LICENSE](LICENSE). This project is not affiliated with or endorsed by Microsoft. Microsoft and Entra are trademarks of the Microsoft group of companies.
