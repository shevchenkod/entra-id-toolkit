#Requires -Version 7.2
#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Reports, Microsoft.Graph.Applications, Microsoft.Graph.Identity.Governance, Microsoft.Graph.Identity.SignIns

<#
.SYNOPSIS
    Read-only Microsoft Entra ID security audit with CSV output and a Markdown summary.

.DESCRIPTION
    Collects the following and writes one CSV per topic plus summary.md into the output folder:

      - Users without MFA registration (enabled accounts, admins listed first)
      - Stale accounts (no sign-in for N days, or never signed in and older than N days)
      - Guest accounts
      - Directory role assignments, active and eligible (PIM), with an MFA flag per user
      - Application (and optionally service principal) secrets and certificates that are expired or expiring
      - Conditional Access policies summary: state, included and excluded users, groups and roles

    The script never changes anything in the tenant. If one section fails (for example because a license is
    missing) it is skipped with a warning and the remaining sections still run.

    Required delegated Graph permissions (all read-only):
      User.Read.All, AuditLog.Read.All, RoleManagement.Read.Directory, Application.Read.All,
      Policy.Read.All, Directory.Read.All

    The signed-in account also needs a directory role that can read this data, for example Global Reader
    (plus Reports Reader for the registration report). Sign-in activity needs Microsoft Entra ID P1.

.PARAMETER OutputPath
    Folder for the report files. Created when missing. Default: a timestamped folder in the current directory.

.PARAMETER StaleDays
    An enabled account with no sign-in for this many days is reported as stale. Default 90.

.PARAMETER CredentialWarningDays
    Secrets and certificates that expire within this many days are reported as ExpiringSoon. Default 30.

.PARAMETER IncludeServicePrincipalCredentials
    Also check secrets and certificates on service principals (for example SAML signing certificates).

.PARAMETER IncludeDisabledUsers
    Include disabled accounts in the stale accounts list. By default only enabled accounts are listed.

.PARAMETER TenantId
    Optional tenant ID or verified domain, for example contoso.onmicrosoft.com.

.EXAMPLE
    ./Get-EntraSecurityReport.ps1

    Runs the full audit with defaults and writes a timestamped folder next to the current directory.

.EXAMPLE
    ./Get-EntraSecurityReport.ps1 -TenantId contoso.onmicrosoft.com -StaleDays 60 -IncludeServicePrincipalCredentials -OutputPath ./reports/monthly

.OUTPUTS
    A summary object with the output path and the finding counts. Details are in the CSV files.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path (Get-Location) ('entra-security-report-{0:yyyyMMdd-HHmmss}' -f (Get-Date))),

    [ValidateRange(1, 3650)]
    [int]$StaleDays = 90,

    [ValidateRange(1, 365)]
    [int]$CredentialWarningDays = 30,

    [switch]$IncludeServicePrincipalCredentials,

    [switch]$IncludeDisabledUsers,

    [ValidatePattern('^[0-9A-Za-z][0-9A-Za-z.\-]*$')]
    [string]$TenantId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'lib/Common.ps1')

#region Helpers

function Invoke-ReportSection {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][scriptblock]$Action
    )

    Write-Information -InformationAction Continue "[..] $Name"
    try {
        & $Action
    }
    catch {
        Write-Warning "Section '$Name' skipped: $($_.Exception.Message)"
        $script:SkippedSections.Add("$Name - $($_.Exception.Message)")
    }
}

function Get-LastActivity {
    param([Parameter(Mandatory)]$User)

    $activity = $User.SignInActivity
    if ($null -eq $activity) { return $null }

    $candidates = @(
        @(
            $activity.LastSignInDateTime
            $activity.LastNonInteractiveSignInDateTime
            $activity.LastSuccessfulSignInDateTime
        ) | Where-Object { $null -ne $_ }
    )

    if ($candidates.Count -eq 0) { return $null }
    return ($candidates | Measure-Object -Maximum).Maximum
}

function Format-Date {
    param($Value)
    if ($null -eq $Value) { return '' }
    return ([datetime]$Value).ToUniversalTime().ToString('yyyy-MM-dd')
}

function Get-CredentialRow {
    param(
        [Parameter(Mandatory)]$Owner,
        [Parameter(Mandatory)][string]$OwnerType,
        [Parameter(Mandatory)][datetime]$Now,
        [Parameter(Mandatory)][int]$WarningDays
    )

    $credentials = @()
    foreach ($secret in $Owner.PasswordCredentials) { $credentials += [pscustomobject]@{ Kind = 'Secret'; Item = $secret } }
    foreach ($certificate in $Owner.KeyCredentials) { $credentials += [pscustomobject]@{ Kind = 'Certificate'; Item = $certificate } }

    foreach ($credential in $credentials) {
        $end = $credential.Item.EndDateTime
        if ($null -eq $end) { continue }
        $days = [int][math]::Floor(([datetime]$end).ToUniversalTime().Subtract($Now).TotalDays)
        $status = if ($days -lt 0) { 'Expired' } elseif ($days -le $WarningDays) { 'ExpiringSoon' } else { 'Valid' }

        [pscustomobject][ordered]@{
            OwnerType      = $OwnerType
            DisplayName    = $Owner.DisplayName
            AppId          = $Owner.AppId
            CredentialType = $credential.Kind
            CredentialName = $credential.Item.DisplayName
            Start          = Format-Date $credential.Item.StartDateTime
            End            = Format-Date $end
            DaysToExpiry   = $days
            Status         = $status
        }
    }
}

function Resolve-DirectoryName {
    # Resolves user and group object IDs to display names in batches (read-only getByIds call).
    param([string[]]$Id)

    $names = @{}
    $unique = @($Id | Where-Object { $_ -match '^[0-9a-fA-F-]{36}$' } | Select-Object -Unique)
    for ($offset = 0; $offset -lt $unique.Count; $offset += 500) {
        $chunk = @($unique[$offset..([math]::Min($offset + 499, $unique.Count - 1))])
        $body = @{ ids = $chunk; types = @('user', 'group') } | ConvertTo-Json -Compress
        $response = Invoke-MgGraphRequest -Method POST -Uri 'v1.0/directoryObjects/getByIds' -Body $body -ContentType 'application/json'
        foreach ($object in $response.value) {
            $kind = ([string]$object['@odata.type']) -replace '^#microsoft\.graph\.', ''
            $names[$object.id] = "$($object.displayName) [$kind]"
        }
    }
    return $names
}

function Get-PolicyShape {
    # Flattens the grant controls of a Conditional Access policy for simple pattern checks.
    param([Parameter(Mandatory)]$Policy)

    $grant = $Policy.GrantControls
    $controls = [System.Collections.Generic.List[string]]::new()
    if ($grant) {
        foreach ($control in $grant.BuiltInControls) { $controls.Add([string]$control) }
        if (Get-OptionalProperty (Get-OptionalProperty $grant 'AuthenticationStrength') 'Id') { $controls.Add('authenticationStrength') }
    }

    [pscustomobject]@{
        Controls = $controls.ToArray()
        Operator = if ($grant) { [string]$grant.Operator } else { '' }
        HasMfa   = ($controls.Contains('mfa') -or $controls.Contains('authenticationStrength'))
        Blocks   = $controls.Contains('block')
    }
}

function Format-IdList {
    param([string[]]$Value, [hashtable]$Names)

    if (-not $Value) { return '' }
    ($Value | ForEach-Object { if ($Names.ContainsKey($_)) { $Names[$_] } else { $_ } }) -join '; '
}

#endregion

#region Connect

$requiredScopes = @(
    'User.Read.All'
    'AuditLog.Read.All'
    'RoleManagement.Read.Directory'
    'Application.Read.All'
    'Policy.Read.All'
    'Directory.Read.All'
)
$context = Connect-ToolkitGraph -Scopes $requiredScopes -TenantId $TenantId

$OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null

$now = [datetime]::UtcNow
$staleCutoff = $now.AddDays(-$StaleDays)
$script:SkippedSections = [System.Collections.Generic.List[string]]::new()
$includeDisabled = $IncludeDisabledUsers.IsPresent
$includeServicePrincipals = $IncludeServicePrincipalCredentials.IsPresent

$counts = [ordered]@{}
$notes = [System.Collections.Generic.List[string]]::new()

#endregion

#region Users (loaded once, reused by several sections)

$users = @()
$signInActivityAvailable = $true
Invoke-ReportSection -Name 'Loading users' -Action {
    $properties = 'id', 'displayName', 'userPrincipalName', 'mail', 'userType', 'accountEnabled',
        'createdDateTime', 'externalUserState'
    try {
        $script:users = @(Get-MgUser -All -Property ($properties + 'signInActivity'))
    }
    catch {
        Write-Warning "Sign-in activity could not be read (needs Microsoft Entra ID P1): $($_.Exception.Message)"
        $script:signInActivityAvailable = $false
        $script:users = @(Get-MgUser -All -Property $properties)
    }
}
$userById = @{}
foreach ($user in $users) { $userById[$user.Id] = $user }

#endregion

#region MFA registration

$mfaById = @{}
$noMfaRows = @()
Invoke-ReportSection -Name 'MFA registration' -Action {
    $details = @(Get-MgReportAuthenticationMethodUserRegistrationDetail -All)
    foreach ($detail in $details) { $script:mfaById[$detail.Id] = [bool]$detail.IsMfaRegistered }

    $script:noMfaRows = @(
        $details |
            Where-Object {
                -not $_.IsMfaRegistered -and
                (-not $script:userById.ContainsKey($_.Id) -or $script:userById[$_.Id].AccountEnabled)
            } |
            Sort-Object -Property @{ Expression = { -not $_.IsAdmin } }, UserPrincipalName |
            ForEach-Object {
                [pscustomobject][ordered]@{
                    UserPrincipalName = $_.UserPrincipalName
                    DisplayName       = $_.UserDisplayName
                    UserType          = $_.UserType
                    IsAdmin           = [bool]$_.IsAdmin
                    IsMfaCapable      = [bool]$_.IsMfaCapable
                    MethodsRegistered = ($_.MethodsRegistered -join '; ')
                }
            }
    )
    $null = Export-ToolkitCsv -Rows $script:noMfaRows -Path (Join-Path $OutputPath 'users-without-mfa.csv')
}
$counts['Enabled users without MFA registration'] = $noMfaRows.Count
$counts['Administrators without MFA registration'] = @($noMfaRows | Where-Object { $_.IsAdmin }).Count

#endregion

#region Stale accounts and guests

$staleRows = @()
$guestRows = @()
Invoke-ReportSection -Name 'Stale accounts and guests' -Action {
    $staleCandidates = @()
    if ($script:signInActivityAvailable) { $staleCandidates = $script:users }
    else { $script:notes.Add('Stale account check skipped: sign-in activity is not available in this tenant.') }

    $script:staleRows = @(
        foreach ($user in $staleCandidates) {
            if (-not $script:includeDisabled -and -not $user.AccountEnabled) { continue }
            $last = Get-LastActivity -User $user
            $neverSignedIn = $null -eq $last
            $isStale = if ($neverSignedIn) {
                $null -ne $user.CreatedDateTime -and $user.CreatedDateTime.ToUniversalTime() -lt $script:staleCutoff
            }
            else {
                $last.ToUniversalTime() -lt $script:staleCutoff
            }
            if (-not $isStale) { continue }

            [pscustomobject][ordered]@{
                UserPrincipalName = $user.UserPrincipalName
                DisplayName       = $user.DisplayName
                UserType          = $user.UserType
                AccountEnabled    = [bool]$user.AccountEnabled
                Created           = Format-Date $user.CreatedDateTime
                LastActivity      = Format-Date $last
                NeverSignedIn     = $neverSignedIn
                DaysInactive      = if ($neverSignedIn) { '' } else { [int][math]::Floor($script:now.Subtract($last.ToUniversalTime()).TotalDays) }
            }
        }
    )
    $null = Export-ToolkitCsv -Rows $script:staleRows -Path (Join-Path $OutputPath 'stale-accounts.csv')

    $script:guestRows = @(
        foreach ($user in $script:users) {
            if ($user.UserType -ne 'Guest') { continue }
            $last = Get-LastActivity -User $user
            [pscustomobject][ordered]@{
                UserPrincipalName = $user.UserPrincipalName
                DisplayName       = $user.DisplayName
                Mail              = $user.Mail
                AccountEnabled    = [bool]$user.AccountEnabled
                InvitationState   = $user.ExternalUserState
                Created           = Format-Date $user.CreatedDateTime
                LastActivity      = Format-Date $last
            }
        }
    )
    $null = Export-ToolkitCsv -Rows $script:guestRows -Path (Join-Path $OutputPath 'guest-accounts.csv')
}
$counts["Stale accounts (no sign-in for $StaleDays days)"] = if ($signInActivityAvailable) { $staleRows.Count } else { 'n/a' }
$counts['Guest accounts'] = $guestRows.Count
$counts['Guest invitations still pending'] = @($guestRows | Where-Object { $_.InvitationState -eq 'PendingAcceptance' }).Count

#endregion

#region Role assignments (active and eligible)

$roleRows = @()
Invoke-ReportSection -Name 'Directory role assignments' -Action {
    $script:roleRows = @(
        Get-RoleScheduleRow -State All |
            Sort-Object -Property Role, State, Principal |
            ForEach-Object {
                $mfa = if ($_.PrincipalType -eq 'user' -and $script:mfaById.ContainsKey($_.PrincipalId)) { $script:mfaById[$_.PrincipalId] } else { '' }
                $_ | Select-Object -Property *, @{ Name = 'MfaRegistered'; Expression = { $mfa } }
            }
    )
    $null = Export-ToolkitCsv -Rows $script:roleRows -Path (Join-Path $OutputPath 'role-assignments.csv')
}
$activeRoles = @($roleRows | Where-Object { $_.State -eq 'Active' })
$counts['Role assignments, active'] = $activeRoles.Count
$counts['Role assignments, eligible'] = @($roleRows | Where-Object { $_.State -eq 'Eligible' }).Count
$counts['Active role assignments without an end date'] = @($activeRoles | Where-Object { $_.Permanent -and $_.AssignmentType -eq 'Assigned' }).Count
$counts['Active Global Administrator assignments'] = @($activeRoles | Where-Object { $_.Role -eq 'Global Administrator' }).Count
$counts['Users holding a role without MFA registration'] = @($roleRows | Where-Object { $_.PrincipalType -eq 'user' -and $_.MfaRegistered -is [bool] -and -not $_.MfaRegistered }).Count

#endregion

#region Application credentials

$credentialRows = @()
$validCredentials = 0
Invoke-ReportSection -Name 'Application secrets and certificates' -Action {
    $all = [System.Collections.Generic.List[object]]::new()
    $properties = 'id', 'appId', 'displayName', 'passwordCredentials', 'keyCredentials'

    foreach ($app in Get-MgApplication -All -Property $properties) {
        foreach ($row in Get-CredentialRow -Owner $app -OwnerType 'Application' -Now $script:now -WarningDays $CredentialWarningDays) { $all.Add($row) }
    }
    if ($script:includeServicePrincipals) {
        foreach ($sp in Get-MgServicePrincipal -All -Property $properties) {
            foreach ($row in Get-CredentialRow -Owner $sp -OwnerType 'ServicePrincipal' -Now $script:now -WarningDays $CredentialWarningDays) { $all.Add($row) }
        }
    }

    $script:validCredentials = @($all | Where-Object { $_.Status -eq 'Valid' }).Count
    $script:credentialRows = @($all | Where-Object { $_.Status -ne 'Valid' } | Sort-Object -Property DaysToExpiry)
    $null = Export-ToolkitCsv -Rows $script:credentialRows -Path (Join-Path $OutputPath 'app-credentials.csv')
}
$counts['Credentials expired'] = @($credentialRows | Where-Object { $_.Status -eq 'Expired' }).Count
$counts["Credentials expiring within $CredentialWarningDays days"] = @($credentialRows | Where-Object { $_.Status -eq 'ExpiringSoon' }).Count
$counts['Credentials valid (not listed)'] = $validCredentials

#endregion

#region Conditional Access

$caRows = @()
Invoke-ReportSection -Name 'Conditional Access policies' -Action {
    $policies = @(Get-MgIdentityConditionalAccessPolicy -All)

    $roleNames = @{}
    foreach ($definition in Get-MgRoleManagementDirectoryRoleDefinition -All) { $roleNames[$definition.Id] = $definition.DisplayName }

    $ids = foreach ($policy in $policies) {
        $policy.Conditions.Users.IncludeUsers
        $policy.Conditions.Users.ExcludeUsers
        $policy.Conditions.Users.IncludeGroups
        $policy.Conditions.Users.ExcludeGroups
    }
    $names = Resolve-DirectoryName -Id @($ids)

    $stateLabel = @{ enabled = 'on'; disabled = 'off'; enabledForReportingButNotEnforced = 'report-only' }
    $shapes = @{}
    foreach ($policy in $policies) { $shapes[$policy.Id] = Get-PolicyShape -Policy $policy }

    $script:caRows = @(
        foreach ($policy in $policies) {
            $scope = $policy.Conditions.Users
            $shape = $shapes[$policy.Id]
            $state = [string]$policy.State

            [pscustomobject][ordered]@{
                Name            = $policy.DisplayName
                State           = if ($stateLabel.ContainsKey($state)) { $stateLabel[$state] } else { $state }
                Modified        = Format-Date $policy.ModifiedDateTime
                IncludeUsers    = Format-IdList -Value $scope.IncludeUsers -Names $names
                ExcludeUsers    = Format-IdList -Value $scope.ExcludeUsers -Names $names
                IncludeGroups   = Format-IdList -Value $scope.IncludeGroups -Names $names
                ExcludeGroups   = Format-IdList -Value $scope.ExcludeGroups -Names $names
                IncludeRoles    = Format-IdList -Value $scope.IncludeRoles -Names $roleNames
                ExcludeRoles    = Format-IdList -Value $scope.ExcludeRoles -Names $roleNames
                Applications    = ($policy.Conditions.Applications.IncludeApplications -join '; ')
                ClientAppTypes  = ($policy.Conditions.ClientAppTypes -join '; ')
                Grant           = ($shape.Controls -join " $($shape.Operator) ").Trim()
                ExclusionsCount = @($scope.ExcludeUsers).Count + @($scope.ExcludeGroups).Count + @($scope.ExcludeRoles).Count
            }
        }
    )
    $null = Export-ToolkitCsv -Rows @($script:caRows | Sort-Object -Property State, Name) -Path (Join-Path $OutputPath 'conditional-access-summary.csv')

    # Heuristic checks. They look at policy shape only and cannot prove a policy is effective.
    $enabled = @($policies | Where-Object { [string]$_.State -eq 'enabled' })
    $allUsers = @($enabled | Where-Object { $_.Conditions.Users.IncludeUsers -contains 'All' })
    $legacyBlock = @($allUsers | Where-Object {
            $types = @($_.Conditions.ClientAppTypes)
            ($types -contains 'exchangeActiveSync') -and ($types -contains 'other') -and $shapes[$_.Id].Blocks
        })
    $mfaAll = @($allUsers | Where-Object {
            ($_.Conditions.Applications.IncludeApplications -contains 'All') -and $shapes[$_.Id].HasMfa
        })
    $mfaAdmins = @($enabled | Where-Object {
            @($_.Conditions.Users.IncludeRoles).Count -gt 0 -and $shapes[$_.Id].HasMfa
        })

    $script:counts['Conditional Access policies: on'] = $enabled.Count
    $script:counts['Conditional Access policies: report-only'] = @($policies | Where-Object { [string]$_.State -eq 'enabledForReportingButNotEnforced' }).Count
    $script:counts['Conditional Access policies: off'] = @($policies | Where-Object { [string]$_.State -eq 'disabled' }).Count
    $script:counts['Conditional Access policies with exclusions'] = @($script:caRows | Where-Object { $_.ExclusionsCount -gt 0 }).Count
    $script:counts['Heuristic: legacy authentication blocked for all users'] = if ($legacyBlock.Count -gt 0) { 'yes' } else { 'NOT FOUND' }
    $script:counts['Heuristic: MFA for all users and all apps'] = if ($mfaAll.Count -gt 0) { 'yes' } else { 'NOT FOUND' }
    $script:counts['Heuristic: MFA for administrator roles'] = if ($mfaAdmins.Count -gt 0 -or $mfaAll.Count -gt 0) { 'yes' } else { 'NOT FOUND' }
}

#endregion

#region Summary

$summary = [System.Collections.Generic.List[string]]::new()
$summary.Add('# Entra ID security report')
$summary.Add('')
$summary.Add("- Generated (UTC): $($now.ToString('yyyy-MM-dd HH:mm'))")
$summary.Add("- Tenant: $($context.TenantId)")
$summary.Add("- Signed in as: $($context.Account)")
$summary.Add("- Stale threshold: $StaleDays days; credential warning window: $CredentialWarningDays days")
$summary.Add('')
$summary.Add('| Check | Result |')
$summary.Add('| --- | --- |')
foreach ($key in $counts.Keys) { $summary.Add("| $($key.Trim()) | $($counts[$key]) |") }
$summary.Add('')
$summary.Add('Heuristic checks look at the shape of Conditional Access policies only. Confirm real coverage with the What If tool and the sign-in logs.')

if ($notes.Count -gt 0) {
    $summary.Add('')
    $summary.Add('## Notes')
    $summary.Add('')
    foreach ($item in $notes) { $summary.Add("- $item") }
}

if ($script:SkippedSections.Count -gt 0) {
    $summary.Add('')
    $summary.Add('## Skipped sections')
    $summary.Add('')
    foreach ($item in $script:SkippedSections) { $summary.Add("- $item") }
}

$summary.Add('')
$summary.Add('## Files')
$summary.Add('')
foreach ($file in Get-ChildItem -LiteralPath $OutputPath -Filter '*.csv' | Sort-Object Name) { $summary.Add("- $($file.Name)") }

$summaryPath = Join-Path $OutputPath 'summary.md'
Set-Content -LiteralPath $summaryPath -Value $summary -Encoding utf8

Write-Information -InformationAction Continue ''
Write-Information -InformationAction Continue ($summary -join [Environment]::NewLine)
Write-Information -InformationAction Continue ''
Write-Information -InformationAction Continue "Report written to: $OutputPath"

[pscustomobject]@{
    OutputPath      = $OutputPath
    SummaryPath     = $summaryPath
    SkippedSections = $script:SkippedSections.ToArray()
    Counts          = [pscustomobject]$counts
}

#endregion
