# Conditional Access baseline

A practical starting set of Conditional Access policies for a typical Microsoft 365 or Azure tenant. It is a baseline, not a certification checklist: adapt it to your licensing, your users and the applications you run.

Licensing note: Conditional Access needs Microsoft Entra ID P1. Risk-based policies need P2. Device compliance needs Microsoft Intune (or another compliance partner). Without P1, use Security Defaults instead and do not mix the two.

## Before you create anything

### Break-glass accounts

Create two emergency access accounts before the first policy exists.

- Cloud-only accounts on the `onmicrosoft.com` domain, not synced from on-premises and not tied to a person.
- Permanent Global Administrator. They are the only accounts that should keep a permanent assignment.
- Authenticate with phishing-resistant methods (FIDO2 security keys) or a certificate. MFA is now mandatory for the Entra and Azure admin portals, so a password alone no longer works there. Keep the keys in two separate physical locations.
- Excluded from every Conditional Access policy, through one dedicated group named for what it is. Review the group membership regularly.
- Monitored. Send every sign-in of these accounts to an alert (Log Analytics or Sentinel alert rule). A sign-in should be rare and should always be explained.
- Tested at least every 90 days, and after any change to Conditional Access or authentication methods: sign in, confirm the role, sign out, write down the date.

### Naming and ownership

Use a stable naming scheme, for example `CA001 - Block legacy authentication - All users`. The number gives you an order to talk about, the rest says what it does. Put the owner and the reason in the policy description.

### Know the starting point

Run `scripts/Get-EntraSecurityReport.ps1` and `scripts/Export-ConditionalAccessPolicies.ps1` first and keep the result as your baseline. Later changes then show up as a diff.

Handle the export as confidential. It contains tenant identifiers, user and group IDs, exclusions (including your emergency accounts) and named locations with corporate IP ranges. If you keep it in Git, use a separate private repository with restricted access, never a public one and never this toolkit's repository.

## The baseline

| Id | Policy | Users | Apps | Control | License |
| --- | --- | --- | --- | --- | --- |
| CA001 | Block legacy authentication | All users | All cloud apps | Block, client types Exchange ActiveSync and Other clients | P1 |
| CA002 | MFA for administrators | Directory roles (all privileged roles) | All cloud apps | Require authentication strength, phishing-resistant where possible | P1 |
| CA003 | MFA for all users | All users | All cloud apps | Require MFA | P1 |
| CA004 | MFA for guests | Guest and external users | All cloud apps | Require MFA | P1 |
| CA005 | Protect security info registration | All users | User action: register security information | Require MFA, or a trusted location, or Temporary Access Pass | P1 |
| CA006 | Sign-in risk | All users | All cloud apps | Require MFA at medium and high risk | P2 |
| CA007 | User risk | All users | All cloud apps | Require secure password change at high risk | P2 |
| CA008 | Compliant device for administrators | Directory roles | All cloud apps | Require compliant or hybrid joined device | P1 and Intune |
| CA009 | Compliant device for sensitive apps | Selected groups | Selected apps | Require compliant device | P1 and Intune |
| CA010 | Block unwanted countries | All users | All cloud apps | Block when location is in the named location list (optional) | P1 |

Exclude the break-glass group from all of them. Add other exclusions only with a written reason and an end date.

### Notes per policy

- CA001: legacy protocols (POP, IMAP, SMTP AUTH, older Office clients) cannot do MFA, so a single password is the only barrier. Check the sign-in logs for legacy use for a few weeks first and move those clients before you block.
- CA002: select directory roles, not a list of people. New administrators are then covered the day they get a role. Prefer an authentication strength that requires phishing-resistant methods; keep a documented exception path.
- CA003: this is the policy with the most impact on users. Roll it out by group, not all at once. Pair it with a registration campaign so people have a method before enforcement.
- CA004: if partner tenants run MFA already, consider trusting their MFA claims through cross-tenant access settings instead of asking twice.
- CA005: stops an attacker with a stolen password from registering their own MFA method. Allow registration from the corporate network or with a Temporary Access Pass for new starters. Report-only mode does not evaluate user actions such as registering security information, so this policy cannot be previewed that way. Pilot it separately: enable it for a small group of IT staff first, with the emergency accounts excluded, and test a registration before widening the scope.
- CA006 and CA007: let the service react to leaked credentials and unusual sign-ins. Start by requiring MFA and password change, and do not block unless you have an unlock process.
- CA008 and CA009: begin with administrators and a short list of applications. "All users, all apps, compliant device" without an exception path is a common way to lock everyone out.
- CA010: geographic blocking is cheap noise reduction, not a security boundary. Travellers and VPN users will need an exception route.

### Service accounts and workload identities

Do not exclude accounts that are called "service accounts" without looking at them. Where possible, move them to workload identities (managed identities, app registrations with certificates) which are controlled with their own policies. Where a legacy account must stay, scope the exception to specific apps and locations, and review it every quarter.

## Rollout: report-only first

Every new policy goes through the same steps.

1. Create the policy in **report-only** mode (state `enabledForReportingButNotEnforced`). This does not work for policies that target user actions (CA005); use a pilot group for those.
2. Let it collect sign-ins for at least two weeks, longer if the user base has seasonal patterns.
3. Review the results in the sign-in logs (the Report-only tab per sign-in) and in the Conditional Access Insights and Reporting workbook. Look for users who would have been blocked and ask why.
4. Test with the What If tool for typical and edge cases: guest, admin, mobile, legacy client, off-network.
5. Enable for a pilot group. Keep it small and include IT staff.
6. Enable for everyone. Keep the break-glass exclusion.
7. Export the policies again and record the change with the reason (in your private change log or private repository).

Changes to an existing policy follow the same path: clone it in report-only mode, compare, then switch over.

## Common mistakes

- Locking out the whole tenant with a policy that targets all users and all apps with a grant that nobody can satisfy. Report-only mode and the break-glass group are the defence.
- Using Security Defaults and Conditional Access together. Turn Security Defaults off when you move to policies, and have CA001 to CA003 ready first.
- Excluding large groups "for now" and never coming back. Exclusions should be small, owned and dated.
- Forgetting that policies evaluate per sign-in, not per user. A user who works from a trusted network may never see MFA prompts that a user on a mobile network sees every day.
- Treating report-only as the final state. A policy that is report-only protects nobody.

## Checking it with this toolkit

- `Get-EntraSecurityReport.ps1` lists every policy with its state and exclusions, counts policies with exclusions, and checks whether a legacy-authentication block and an MFA policy for all users and for administrators exist.
- `Export-ConditionalAccessPolicies.ps1` produces stable JSON so you can review changes as a diff in a private repository.
- `Get-PimEligibilityReport.ps1` shows which roles CA002 and CA008 need to cover.
