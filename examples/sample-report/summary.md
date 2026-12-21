# Entra ID security report

- Generated (UTC): 2026-12-21 00:35
- Tenant: 00000000-0000-0000-0000-00000000c0de
- Signed in as: `auditor@contoso.onmicrosoft.com`
- Dormant threshold: 90 days; credential warning window: 30 days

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

"Unavailable" means the check could not run, not that nothing was found. See the section below for the reason.
Heuristic checks look at the shape of Conditional Access policies only. Confirm real coverage with the What If tool and the sign-in logs.
Accounts with no successful sign-in recorded have unknown activity; verify them before disabling anything.

## Files

- app-credentials.csv
- conditional-access-summary.csv
- dormant-accounts.csv
- guest-accounts.csv
- role-assignments.csv
- users-without-mfa.csv

CSV files are only written for checks that returned rows.
