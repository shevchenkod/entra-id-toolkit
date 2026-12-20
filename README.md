# entra-id-toolkit

A small set of PowerShell 7 scripts for running a Microsoft Entra ID tenant: a read-only security audit, a PIM eligibility report, self-activation of eligible roles, and a Conditional Access export for review.

The scripts grew out of the routine checks that come up when you look after Entra ID for several organizations: who has no MFA, which accounts are inactive, who holds which role, which app secrets are about to expire, and what the Conditional Access policies actually say.

No tenant data, identifiers or credentials are stored in this repository. Everything is read from your own tenant at run time.

## Available scripts

| Script | Purpose | Changes the tenant? |
| --- | --- | --- |
| `scripts/Get-EntraSecurityReport.ps1` | Audit: MFA registration, dormant accounts, guests, role assignments, app credentials, Conditional Access summary. CSV files and `summary.md` in a new folder per run. | No |
| `scripts/Get-PimEligibilityReport.ps1` | Who is eligible or active for which directory role, with expiry dates. | No |
| `scripts/Request-PimRoleActivation.ps1` | Self-activate one of your own eligible roles with a justification and duration. | Yes, only your own activation. `-WhatIf` supported. |
| `scripts/Export-ConditionalAccessPolicies.ps1` | One stable JSON file per Conditional Access policy, for review and diffs. | No (writes local files, `-WhatIf` supported) |
| `scripts/lib/Common.ps1` | Shared helpers, dot-sourced by the scripts. | No |

Background notes live in `docs/`:

- [docs/conditional-access-baseline.md](docs/conditional-access-baseline.md) – a practical baseline and how to roll it out safely.
- [docs/pim-practices.md](docs/pim-practices.md) – eligible instead of permanent, approvals, durations and alerts.

## Requirements

- PowerShell 7.2 or newer (`pwsh`). `Export-ConditionalAccessPolicies.ps1` needs PowerShell 7.4 or newer.
- Microsoft Graph PowerShell SDK v2 modules. Install only what is needed:

```powershell
Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Reports, `
    Microsoft.Graph.Applications, Microsoft.Graph.Identity.Governance, Microsoft.Graph.Identity.SignIns `
    -Scope CurrentUser
```

- An account that can consent to the delegated permissions below, or an administrator who has granted consent for the "Microsoft Graph Command Line Tools" application.
- Licensing: sign-in activity needs Microsoft Entra ID P1. PIM eligibility needs Entra ID P2 or Microsoft Entra ID Governance. Without them the scripts mark the affected check as unavailable and say so.

Tested with PowerShell 7.6 and Microsoft Graph PowerShell SDK 2.34 (unit tests with mocked Graph cmdlets, see [Tests and CI](#tests-and-ci)). The scripts have not been run against every SDK version; please report problems with other versions.

## Permissions (least privilege)

All scripts use delegated permissions and request only what they need. Reports ask for read scopes only.

| Script | Graph permissions |
| --- | --- |
| `Get-EntraSecurityReport.ps1` | `User.Read.All`, `AuditLog.Read.All`, `RoleManagement.Read.Directory`, `Application.Read.All`, `Policy.Read.All`, `Directory.Read.All` |
| `Get-PimEligibilityReport.ps1` | `RoleManagement.Read.Directory`, `Directory.Read.All` |
| `Request-PimRoleActivation.ps1` | `User.Read`, `RoleEligibilitySchedule.Read.Directory`, `RoleAssignmentSchedule.ReadWrite.Directory` |
| `Export-ConditionalAccessPolicies.ps1` | `Policy.Read.All` |

The signed-in account also needs a suitable Entra role. For the reports, Global Reader covers everything; Security Reader plus Reports Reader is enough for most of it. For activation, the account must already be eligible for the role it asks for. The scripts never grant anyone new access.

## Quick start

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

Every script has full help: `Get-Help ./scripts/Get-EntraSecurityReport.ps1 -Full`.

`-TenantId` accepts a tenant GUID or a verified domain. A GUID is checked against the tenant of the Graph session, so a session that belongs to another tenant is never reused by mistake.

## Audit flow

```mermaid
flowchart TD
    A[Connect-MgGraph - read-only scopes] --> B[Load users and sign-in activity]
    B --> C[MFA registration report]
    B --> D[Dormant accounts and guests]
    A --> E[Role assignments - active and eligible]
    A --> F[App secrets and certificates]
    A --> G[Conditional Access policies]
    C --> H[CSV files in a new run folder]
    D --> H
    E --> H
    F --> H
    G --> H
    H --> I[summary.md with results, Unavailable checks and heuristic checks]
```

Each check runs on its own. If one fails, for example because of a missing license, it is shown as `Unavailable` in `summary.md` (never as zero) with the reason, and the rest of the report is still produced.

## What the audit reports

| File | Content |
| --- | --- |
| `users-without-mfa.csv` | Enabled accounts with no MFA method registered, administrators first. |
| `dormant-accounts.csv` | Enabled accounts whose last successful sign-in is older than `-StaleDays` (default 90), plus accounts with no successful sign-in recorded at all, listed as unknown activity. |
| `guest-accounts.csv` | All guests with invitation state and last successful sign-in. |
| `role-assignments.csv` | Active and eligible directory role assignments, permanent or time-bound, with an MFA flag for users. |
| `app-credentials.csv` | Application (and, with a switch, service principal) secrets and certificates that are expired or expire within `-CredentialWarningDays` (default 30). |
| `conditional-access-summary.csv` | Every policy with state, included and excluded users, groups and roles, apps, client types and grant controls. |
| `summary.md` | Results per check plus a few heuristic checks on Conditional Access. |

Dormant accounts are found with the last successful sign-in, so failed attempts (for example password spraying) do not make an account look active. Counts for privileged users are distinct accounts, not assignments.

The Conditional Access checks in the summary (legacy authentication blocked, MFA for all users, MFA for administrators) look at the shape of the policies only. They are a prompt to look closer, not proof that a policy works. Use the What If tool and the sign-in logs to confirm.

## Safety notes

- The reports are read-only. They request read scopes and never write to the tenant.
- `Request-PimRoleActivation.ps1` supports `-WhatIf` and `-Confirm`. Lookups still run under `-WhatIf`, the activation request does not.
- `Export-ConditionalAccessPolicies.ps1` writes local files only. Every write goes through `-WhatIf` and `-Confirm`. `-RemoveStale` deletes only files that its own previous run listed in a manifest.
- CA exports and audit reports contain tenant identifiers, user and group IDs, exclusions and named locations (corporate IP ranges). Keep them in a private repository or a private folder, never in a public one. The `.gitignore` of this repository excludes the usual output names and `*.csv`.
- CSV cells that start with `=`, `+`, `-` or `@` are prefixed with an apostrophe, so a hostile display name cannot run as a spreadsheet formula.
- No secrets are stored or accepted on the command line. Authentication is interactive (device code or browser). For unattended runs use an app registration with a certificate and the matching application permissions, and keep the certificate in a vault.
- Sign-in activity is a best-effort signal. Accounts used only by services or by rarely used break-glass procedures can look dormant. Review the list before disabling anything.

## Tests and CI

Pester tests in `tests/` run the scripts against mocked Graph cmdlets: no tenant and no Graph modules are needed.

```powershell
Install-Module Pester -MinimumVersion 5.5 -Scope CurrentUser
Invoke-Pester ./tests
Invoke-ScriptAnalyzer -Path ./scripts -Recurse
```

The GitHub Actions workflow runs PSScriptAnalyzer and Pester on Windows and Linux, markdownlint and gitleaks, with pinned action versions and read-only repository permissions.

## Contributing

Issues and pull requests are welcome. Please keep scripts read-only by default, add `SupportsShouldProcess` to anything that changes state, add or update a test, and keep tenant-specific values out of examples (use `contoso.onmicrosoft.com` and similar placeholders).

## License

MIT, see [LICENSE](LICENSE). This project is not affiliated with or endorsed by Microsoft. Microsoft and Entra are trademarks of the Microsoft group of companies.
