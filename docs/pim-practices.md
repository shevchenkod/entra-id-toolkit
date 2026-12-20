# Privileged Identity Management practices

How to use Microsoft Entra Privileged Identity Management (PIM) so that privileged access is rare, short and traceable. The ideas are simple; most of the work is making them the default.

Licensing note: PIM for directory roles needs Microsoft Entra ID P2 or Microsoft Entra ID Governance.

## Principles

1. **Eligible, not permanent.** Nobody holds a privileged role all day. People are eligible, and they activate a role when they need it, for as long as they need it.
2. **Least privilege.** Pick the narrowest role that does the job. Global Administrator is rarely the answer. Look for a service-specific role (Exchange Administrator, User Administrator, Helpdesk Administrator, and so on).
3. **Separate accounts.** Administrators use a dedicated admin account for privileged work, cloud-only, with no mailbox and no licenses beyond what is needed. The daily account has no admin roles.
4. **Every activation is explained.** A justification, and a ticket number where you have a ticket system.
5. **Review on a schedule, with a named reviewer.** Each privileged role has an owner (a person or a team lead, not a shared mailbox) who confirms the eligible list every quarter for the top roles and every six months for the rest. See "Access reviews" below.

## Permanent assignments: the exceptions

Keep permanent active assignments to a minimum.

- Two break-glass accounts hold permanent Global Administrator. See the break-glass notes in [conditional-access-baseline.md](conditional-access-baseline.md).
- Everything else is eligible. Service principals and some automation roles may need active assignments; keep them documented and time-bound where the platform allows.
- Keep the number of Global Administrators low: a handful of eligible people and the two emergency accounts. More is rarely needed.

`Get-PimEligibilityReport.ps1 -State Active` followed by `Where-Object Permanent` lists the permanent active assignments. Treat each row as a question: why is this not eligible?

## Role settings

Configure the PIM role settings per role, and tighten them for the most powerful roles.

| Setting | Typical value | Highest-privilege roles |
| --- | --- | --- |
| Maximum activation duration | 4 to 8 hours | 1 to 2 hours |
| Require MFA on activation | Yes | Yes, with a phishing-resistant authentication strength |
| Require justification | Yes | Yes |
| Require ticket information | Where a ticket system exists | Yes |
| Require approval | No | Yes, with two approvers who are not the requester |
| Eligible assignment expiry | 6 to 12 months, renewed on review | 6 months |
| Notifications on activation | To the role owners | To the security contact and the role owners |

Roles that deserve approval and short durations: Global Administrator, Privileged Role Administrator, Privileged Authentication Administrator, Security Administrator, Conditional Access Administrator, Exchange Administrator, Application Administrator and Cloud Application Administrator (they can add credentials to apps that hold powerful permissions).

Choose durations by how long the task takes. A shorter default also reduces the harm of a stolen session. Users can ask for less than the maximum; the script `Request-PimRoleActivation.ps1 -DurationMinutes` does exactly that.

## Eligibility through groups

For teams, use role-assignable groups and make the group eligible, then manage membership of the group. Benefits: one place to review, easier onboarding and offboarding, and an audit trail for membership. Keep these groups protected: only owners who are themselves reviewed should be able to change them.

## Activation in practice

- Check what you are eligible for: `./scripts/Request-PimRoleActivation.ps1 -ListEligible`.
- Activate with a clear reason: `./scripts/Request-PimRoleActivation.ps1 -RoleName 'Exchange Administrator' -Justification 'Mail flow rule change, ticket 1234' -DurationMinutes 60`.
- Dry run with `-WhatIf` to see what would be requested.
- When approval is required, the status stays at pending until an approver acts. The role is not active until then.
- Sign out and back in after activation if a portal still shows the old permissions. Tokens carry role claims.
- Deactivate when you are done instead of waiting for expiry.

## Alerts and monitoring

Turn on and read the built-in PIM alerts, and add your own.

- Built-in alerts worth keeping: roles assigned outside PIM, too many Global Administrators, roles that are not used, potential stale accounts in privileged roles.
- Send the Entra audit log to a workspace and alert on: activation of Global Administrator or Privileged Role Administrator, changes to PIM role settings, permanent assignments created, sign-ins of the break-glass accounts.
- Alert when someone is made eligible for a high-privilege role, not only when they activate.
- Review activations monthly. Look for patterns: the same person activating the same role every day suggests the role belongs in their normal work, or that the process is wrong.

## Access reviews

Schedule recurring access reviews for privileged roles, quarterly for the top roles and twice a year for the rest. The role owner or the person's manager reviews. Auto-apply the result: removing access should not depend on someone remembering to do it. Include guests and service principals in the scope.

## Quick checklist

- [ ] Two break-glass accounts, tested, monitored, excluded from Conditional Access.
- [ ] No permanent active assignments except break-glass and documented exceptions.
- [ ] Separate admin accounts for people who hold roles.
- [ ] Maximum duration and MFA on activation set per role; approval for the highest roles.
- [ ] Eligibility expires and is renewed through an access review.
- [ ] PIM alerts enabled; audit log sent to a workspace with alert rules.
- [ ] A report of who is eligible and who is active, produced regularly and kept for comparison.

## Reports from this toolkit

- `Get-PimEligibilityReport.ps1` – the current picture, with expiry dates. Run it monthly and keep the CSV.
- `Get-PimEligibilityReport.ps1 -ExpiringWithinDays 30` – assignments that will expire soon, so renewals are planned and not discovered.
- `Get-EntraSecurityReport.ps1` – includes role assignments with an MFA flag, so privileged users without a registered MFA method stand out.
