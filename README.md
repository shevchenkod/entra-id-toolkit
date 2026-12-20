# entra-id-toolkit

A small set of PowerShell 7 scripts for running a Microsoft Entra ID tenant: a read-only security audit, a PIM eligibility report, self-activation of eligible roles, and a Conditional Access export that fits into Git.

The scripts were written from scratch for general use. They grew out of the routine checks that come up when you look after Entra ID for several organizations: who has no MFA, which accounts are dead, who holds which role, which app secrets are about to expire, and what the Conditional Access policies actually say.

No tenant data, identifiers or credentials are stored in this repository. Everything is read from your own tenant at run time.

## What is in the box

| Script | Purpose | Changes the tenant? |
| --- | --- | --- |
| `scripts/Get-EntraSecurityReport.ps1` | Audit: MFA registration, stale accounts, guests, role assignments, app credentials, Conditional Access summary. CSV files and `summary.md`. | No |
| `scripts/Get-PimEligibilityReport.ps1` | Who is eligible or active for which directory role, with expiry dates. | No |
| `scripts/Request-PimRoleActivation.ps1` | Self-activate one of your own eligible roles with a justification and duration. | Yes, only your own activation. `-WhatIf` supported. |
| `scripts/Export-ConditionalAccessPolicies.ps1` | One stable JSON file per Conditional Access policy, ready for Git. | No (writes local files) |
| `scripts/lib/Common.ps1` | Shared helpers, dot-sourced by the scripts. | No |

Background notes live in `docs/`:

- [docs/conditional-access-baseline.md](docs/conditional-access-baseline.md) – a practical baseline and how to roll it out safely.
- [docs/pim-practices.md](docs/pim-practices.md) – eligible instead of permanent, approvals, durations and alerts.

## Requirements

- PowerShell 7.2 or newer (`pwsh`).
- Microsoft Graph PowerShell SDK v2 modules. Install only what is needed:

```powershell
Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Reports, `
    Microsoft.Graph.Applications, Microsoft.Graph.Identity.Governance, Microsoft.Graph.Identity.SignIns `
    -Scope CurrentUser
```

- An account that can consent to the delegated permissions below, or an administrator who has granted consent for the "Microsoft Graph Command Line Tools" application.
- Licensing: sign-in activity needs Microsoft Entra ID P1. PIM eligibility needs Entra ID P2 or Microsoft Entra ID Governance. Without them the scripts skip the affected part and say so.

## Permissions (least privilege)

All scripts use delegated permissions and request only what they need. Reports ask for read scopes only.

| Script | Graph permissions |
| --- | --- |
| `Get-EntraSecurityReport.ps1` | `User.Read.All`, `AuditLog.Read.All`, `RoleManagement.Read.Directory`, `Application.Read.All`, `Policy.Read.All`, `Directory.Read.All` |
| `Get-PimEligibilityReport.ps1` | `RoleManagement.Read.Directory`, `Directory.Read.All` |
| `Request-PimRoleActivation.ps1` | `RoleEligibilitySchedule.Read.Directory`, `RoleAssignmentSchedule.ReadWrite.Directory` |
| `Export-ConditionalAccessPolicies.ps1` | `Policy.Read.All` |

The signed-in account also needs a suitable Entra role. For the reports, Global Reader covers everything; Security Reader plus Reports Reader is enough for most of it. For activation, the account must already be eligible for the role it asks for. The scripts never grant anyone new access.

## Quick start

```powershell
git clone https://github.com/shevchenkod/entra-id-toolkit.git
cd entra-id-toolkit

# 1. Full audit, output goes to a timestamped folder
./scripts/Get-EntraSecurityReport.ps1 -TenantId contoso.onmicrosoft.com

# 2. Who can do what in PIM
./scripts/Get-PimEligibilityReport.ps1 | Format-Table Role, Principal, State, End, DaysToExpiry

# 3. Activate a role you are eligible for (dry run first)
./scripts/Request-PimRoleActivation.ps1 -ListEligible
./scripts/Request-PimRoleActivation.ps1 -RoleName 'User Administrator' `
    -Justification 'Password reset for locked-out user' -DurationMinutes 60 -WhatIf

# 4. Snapshot Conditional Access into a folder you keep in Git
./scripts/Export-ConditionalAccessPolicies.ps1 -OutputPath ./ca-export -IncludeNamedLocations
```

Every script has full help: `Get-Help ./scripts/Get-EntraSecurityReport.ps1 -Full`.

## Audit flow

```mermaid
flowchart TD
    A[Connect-MgGraph - read-only scopes] --> B[Load users and sign-in activity]
    B --> C[MFA registration report]
    B --> D[Stale accounts and guests]
    A --> E[Role assignments - active and eligible]
    A --> F[App secrets and certificates]
    A --> G[Conditional Access policies]
    C --> H[CSV files]
    D --> H
    E --> H
    F --> H
    G --> H
    H --> I[summary.md with counts and heuristic checks]
```

Each section runs on its own. If one fails, for example because of a missing license, it is reported under "Skipped sections" in `summary.md` and the rest of the report is still produced.

## What the audit reports

| File | Content |
| --- | --- |
| `users-without-mfa.csv` | Enabled accounts with no MFA method registered, administrators first. |
| `stale-accounts.csv` | Accounts with no sign-in for `-StaleDays` (default 90), or never signed in and older than that. |
| `guest-accounts.csv` | All guests with invitation state and last activity. |
| `role-assignments.csv` | Active and eligible directory role assignments, permanent or time-bound, with an MFA flag for users. |
| `app-credentials.csv` | Application (and, with a switch, service principal) secrets and certificates that are expired or expire within `-CredentialWarningDays` (default 30). |
| `conditional-access-summary.csv` | Every policy with state, included and excluded users, groups and roles, apps, client types and grant controls. |
| `summary.md` | Counts per check plus a few heuristic checks on Conditional Access. |

The Conditional Access checks in the summary (legacy authentication blocked, MFA for all users, MFA for administrators) look at the shape of the policies only. They are a prompt to look closer, not proof that a policy works. Use the What If tool and the sign-in logs to confirm.

## Safety notes

- The reports are read-only. They request read scopes and never write to the tenant.
- `Request-PimRoleActivation.ps1` supports `-WhatIf` and `-Confirm`. Lookups still run under `-WhatIf`, the activation request does not.
- `Export-ConditionalAccessPolicies.ps1 -RemoveStale` deletes local files only, and also supports `-WhatIf`.
- CSV cells that start with `=`, `+`, `-` or `@` are prefixed with an apostrophe, so a hostile display name cannot run as a spreadsheet formula.
- Report folders contain real names and addresses from your tenant. Treat them as confidential. The `.gitignore` excludes the default report folder names and `*.csv`.
- No secrets are stored or accepted on the command line. Authentication is interactive (device code or browser). For unattended runs use an app registration with a certificate and the matching application permissions, and keep the certificate in a vault.
- Sign-in activity is a best-effort signal. Accounts used only by services or by rarely used break-glass procedures can look stale. Review the list before disabling anything.

## Repository layout

```text
entra-id-toolkit/
  scripts/
    Get-EntraSecurityReport.ps1
    Get-PimEligibilityReport.ps1
    Request-PimRoleActivation.ps1
    Export-ConditionalAccessPolicies.ps1
    lib/Common.ps1
  docs/
    conditional-access-baseline.md
    pim-practices.md
```

## Contributing

Issues and pull requests are welcome. Please keep scripts read-only by default, add `SupportsShouldProcess` to anything that changes state, and keep tenant-specific values out of examples (use `contoso.onmicrosoft.com` and similar placeholders).

## License

MIT, see [LICENSE](LICENSE). This project is not affiliated with or endorsed by Microsoft. Microsoft and Entra are trademarks of the Microsoft group of companies.
