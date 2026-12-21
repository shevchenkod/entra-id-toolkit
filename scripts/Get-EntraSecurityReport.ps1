#Requires -Version 7.2

<#
.SYNOPSIS
    Read-only Microsoft Entra ID security audit with CSV output and a Markdown summary.

.DESCRIPTION
    Collects the following and writes one CSV per topic plus summary.md into a new, timestamped run folder:

      - Users without MFA registration (enabled accounts, admins listed first)
      - Dormant accounts: last successful sign-in older than N days, plus accounts with no successful
        sign-in recorded at all (reported separately as unknown activity)
      - Guest accounts
      - Directory role assignments, active and eligible (PIM), with an MFA flag per user
      - Application (and optionally service principal) secrets and certificates that are expired or expiring
      - Conditional Access policies summary: state, included and excluded users, groups, roles, applications and locations

    The script never changes anything in the tenant. If one check fails (for example because a license is
    missing) it is reported as "Unavailable" in the summary, never as zero, and the remaining checks still run.
    CSV files are only created for checks that returned rows.

    Every run writes to its own folder, so results of earlier runs are never mixed with new ones.

    Required delegated Graph permissions (all read-only):
      User.Read.All, AuditLog.Read.All, RoleManagement.Read.Directory, Application.Read.All,
      Policy.Read.All, Directory.Read.All

    The signed-in account also needs a directory role that can read this data, for example Global Reader
    (plus Reports Reader for the registration report). Sign-in activity needs Microsoft Entra ID P1.

    Sign-in activity notes: lastSuccessfulSignInDateTime is used because failed attempts (for example password
    spraying) must not make a dormant account look active. The value is only available for activity after
    it was introduced; accounts without a value are listed as "NoSuccessfulSignInRecorded" and need a manual check.

.PARAMETER OutputPath
    Parent folder for report runs. The script creates entra-security-report-<timestamp> inside it.
    Default: the current directory. The report contains real names and addresses; store it privately.

.PARAMETER StaleDays
    An enabled account whose last successful sign-in is older than this many days is reported. Default 90.

.PARAMETER CredentialWarningDays
    Secrets and certificates that expire within this many days are reported as ExpiringSoon. Default 30.

.PARAMETER IncludeServicePrincipalCredentials
    Also check secrets and certificates on service principals (for example SAML signing certificates).

.PARAMETER IncludeDisabledUsers
    Include disabled accounts in the dormant accounts list. By default only enabled accounts are listed.

.PARAMETER TenantId
    Optional tenant ID (GUID) or verified domain, for example contoso.onmicrosoft.com. A GUID is verified
    against the tenant of the Graph session before anything is read.

.EXAMPLE
    ./Get-EntraSecurityReport.ps1

    Runs the full audit with defaults and writes a timestamped folder in the current directory.

.EXAMPLE
    ./Get-EntraSecurityReport.ps1 -TenantId contoso.onmicrosoft.com -StaleDays 60 -IncludeServicePrincipalCredentials -OutputPath ./reports

.OUTPUTS
    A summary object with the run folder and the check results. Details are in the CSV files.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = (Get-Location).Path,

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
    # Runs one check. A failure is recorded and reported, and never stops the other checks.
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][scriptblock]$Action,
        [string[]]$Requires = @()
    )

    foreach ($dependency in $Requires) {
        if ($script:SectionStatus[$dependency] -ne 'OK') {
            $script:SectionStatus[$Name] = 'Failed'
            $script:SkippedSections.Add("$Name - needs '$dependency', which was unavailable")
            return
        }
    }

    Write-Information -InformationAction Continue "[..] $Name"
    try {
        & $Action
        $script:SectionStatus[$Name] = 'OK'
    }
    catch {
        $script:SectionStatus[$Name] = 'Failed'
        Write-Warning "Check '$Name' unavailable: $($_.Exception.Message)"
        $script:SkippedSections.Add("$Name - $($_.Exception.Message)")
    }
}

function Test-SectionOk {
    param([Parameter(Mandatory)][string]$Name)
    return ($script:SectionStatus.ContainsKey($Name) -and $script:SectionStatus[$Name] -eq 'OK')
}

function Write-CheckResult {
    # Stores a result for the summary, or "Unavailable" when any check it depends on did not run.
    param(
        [Parameter(Mandatory)][string]$Label,
        [Parameter(Mandatory)][string[]]$Section,
        [Parameter(Mandatory)][scriptblock]$Value
    )

    $allOk = $true
    foreach ($name in $Section) { if (-not (Test-SectionOk $name)) { $allOk = $false } }
    $script:counts[$Label] = if ($allOk) { & $Value } else { 'Unavailable' }
}

function Get-LastSuccessfulSignIn {
    param([Parameter(Mandatory)]$User)

    $activity = $User.SignInActivity
    if ($null -eq $activity) { return $null }
    return $activity.LastSuccessfulSignInDateTime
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
        $body = @{ ids = $chunk; types = @('user', 'group', 'servicePrincipal') } | ConvertTo-Json -Compress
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

function Get-PolicyScope {
    # Normalises who and what a Conditional Access policy targets. Workload identity policies have no
    # "Users" condition (they use clientApplications), so every part is read defensively.
    param([Parameter(Mandatory)]$Policy)

    $conditions = $Policy.Conditions
    $users = Get-OptionalProperty $conditions 'Users'
    $workload = Get-OptionalProperty $conditions 'ClientApplications'
    $applications = Get-OptionalProperty $conditions 'Applications'
    $locations = Get-OptionalProperty $conditions 'Locations'
    $list = { param($Value) , @(@($Value) | Where-Object { $null -ne $_ }) }

    $includeSp = & $list (Get-OptionalProperty $workload 'IncludeServicePrincipals')
    [pscustomobject]@{
        Target                    = if ($includeSp.Count -gt 0) { 'WorkloadIdentities' } else { 'Users' }
        IncludeUsers              = & $list (Get-OptionalProperty $users 'IncludeUsers')
        ExcludeUsers              = & $list (Get-OptionalProperty $users 'ExcludeUsers')
        IncludeGroups             = & $list (Get-OptionalProperty $users 'IncludeGroups')
        ExcludeGroups             = & $list (Get-OptionalProperty $users 'ExcludeGroups')
        IncludeRoles              = & $list (Get-OptionalProperty $users 'IncludeRoles')
        ExcludeRoles              = & $list (Get-OptionalProperty $users 'ExcludeRoles')
        IncludeWorkloadIdentities = $includeSp
        ExcludeWorkloadIdentities = & $list (Get-OptionalProperty $workload 'ExcludeServicePrincipals')
        IncludeApplications       = & $list (Get-OptionalProperty $applications 'IncludeApplications')
        ExcludeApplications       = & $list (Get-OptionalProperty $applications 'ExcludeApplications')
        ExcludeLocations          = & $list (Get-OptionalProperty $locations 'ExcludeLocations')
        ClientAppTypes            = & $list (Get-OptionalProperty $conditions 'ClientAppTypes')
    }
}

function Format-IdList {
    param([string[]]$Value, [hashtable]$Names)

    if (-not $Value) { return '' }
    ($Value | ForEach-Object { if ($Names.ContainsKey($_)) { $Names[$_] } else { $_ } }) -join '; '
}

#endregion

#region Connect

Assert-ToolkitCommand -Name 'Connect-MgGraph', 'Get-MgContext', 'Get-MgUser', 'Get-MgReportAuthenticationMethodUserRegistrationDetail',
'Get-MgRoleManagementDirectoryRoleAssignmentSchedule', 'Get-MgRoleManagementDirectoryRoleEligibilitySchedule',
'Get-MgRoleManagementDirectoryRoleDefinition', 'Get-MgApplication', 'Get-MgServicePrincipal',
'Get-MgIdentityConditionalAccessPolicy', 'Invoke-MgGraphRequest'

$requiredScopes = @(
    'User.Read.All'
    'AuditLog.Read.All'
    'RoleManagement.Read.Directory'
    'Application.Read.All'
    'Policy.Read.All'
    'Directory.Read.All'
)
$context = Connect-ToolkitGraph -Scopes $requiredScopes -TenantId $TenantId

$now = [datetime]::UtcNow
$parent = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$runFolder = Join-Path $parent ('entra-security-report-{0:yyyyMMdd-HHmmss}' -f $now)
if (Test-Path -LiteralPath $runFolder) { throw "Run folder already exists: $runFolder. Wait a second and try again." }
New-Item -ItemType Directory -Path $runFolder -Force | Out-Null

$staleCutoff = $now.AddDays(-$StaleDays)
$script:SkippedSections = [System.Collections.Generic.List[string]]::new()
$script:SectionStatus = @{}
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
    $null = Export-ToolkitCsv -Rows $script:noMfaRows -Path (Join-Path $script:runFolder 'users-without-mfa.csv')
}
Write-CheckResult -Label 'Enabled users without MFA registration' -Section 'MFA registration' -Value { $noMfaRows.Count }
Write-CheckResult -Label 'Administrators without MFA registration' -Section 'MFA registration' -Value { @($noMfaRows | Where-Object { $_.IsAdmin }).Count }

#endregion

#region Dormant accounts

$staleRows = @()
Invoke-ReportSection -Name 'Dormant accounts' -Requires 'Loading users' -Action {
    if (-not $script:signInActivityAvailable) { throw 'sign-in activity is not available in this tenant (needs Microsoft Entra ID P1)' }

    $script:staleRows = @(
        foreach ($user in $script:users) {
            if (-not $script:includeDisabled -and -not $user.AccountEnabled) { continue }
            $last = Get-LastSuccessfulSignIn -User $user

            if ($null -ne $last) {
                if ($last.ToUniversalTime() -ge $script:staleCutoff) { continue }
                $category = 'Stale'
            }
            else {
                # No successful sign-in recorded: unknown activity, not proof of inactivity. Only older accounts are listed.
                if ($null -eq $user.CreatedDateTime -or $user.CreatedDateTime.ToUniversalTime() -ge $script:staleCutoff) { continue }
                $category = 'NoSuccessfulSignInRecorded'
            }

            [pscustomobject][ordered]@{
                UserPrincipalName        = $user.UserPrincipalName
                DisplayName              = $user.DisplayName
                UserType                 = $user.UserType
                AccountEnabled           = [bool]$user.AccountEnabled
                Created                  = Format-Date $user.CreatedDateTime
                LastSuccessfulSignIn     = Format-Date $last
                Category                 = $category
                DaysSinceSuccessfulSignIn = if ($null -ne $last) { [int][math]::Floor($script:now.Subtract($last.ToUniversalTime()).TotalDays) } else { '' }
            }
        }
    )
    $null = Export-ToolkitCsv -Rows $script:staleRows -Path (Join-Path $script:runFolder 'dormant-accounts.csv')
}
Write-CheckResult -Label "Accounts with last successful sign-in older than $StaleDays days" -Section 'Dormant accounts' -Value { @($staleRows | Where-Object { $_.Category -eq 'Stale' }).Count }
Write-CheckResult -Label "Accounts older than $StaleDays days with no successful sign-in recorded (unknown activity)" -Section 'Dormant accounts' -Value { @($staleRows | Where-Object { $_.Category -eq 'NoSuccessfulSignInRecorded' }).Count }

#endregion

#region Guests

$guestRows = @()
Invoke-ReportSection -Name 'Guest accounts' -Requires 'Loading users' -Action {
    $script:guestRows = @(
        foreach ($user in $script:users) {
            if ($user.UserType -ne 'Guest') { continue }
            [pscustomobject][ordered]@{
                UserPrincipalName    = $user.UserPrincipalName
                DisplayName          = $user.DisplayName
                Mail                 = $user.Mail
                AccountEnabled       = [bool]$user.AccountEnabled
                InvitationState      = $user.ExternalUserState
                Created              = Format-Date $user.CreatedDateTime
                LastSuccessfulSignIn = Format-Date (Get-LastSuccessfulSignIn -User $user)
            }
        }
    )
    $null = Export-ToolkitCsv -Rows $script:guestRows -Path (Join-Path $script:runFolder 'guest-accounts.csv')
}
Write-CheckResult -Label 'Guest accounts' -Section 'Guest accounts' -Value { $guestRows.Count }
Write-CheckResult -Label 'Guest invitations still pending' -Section 'Guest accounts' -Value { @($guestRows | Where-Object { $_.InvitationState -eq 'PendingAcceptance' }).Count }

#endregion

#region Role assignments (active and eligible)

$activeRows = @()
$eligibleRows = @()
Invoke-ReportSection -Name 'Active role assignments' -Action {
    $script:activeRows = @(Get-RoleScheduleRow -State Active)
}
Invoke-ReportSection -Name 'Eligible role assignments' -Action {
    $script:eligibleRows = @(Get-RoleScheduleRow -State Eligible -FailOnEligibleError)
}
$mfaKnown = Test-SectionOk 'MFA registration'
$roleRows = @(
    foreach ($row in @($activeRows) + @($eligibleRows)) {
        $mfa = if ($mfaKnown -and $row.PrincipalType -eq 'user' -and $mfaById.ContainsKey($row.PrincipalId)) { $mfaById[$row.PrincipalId] } else { '' }
        $row | Select-Object -Property *, @{ Name = 'MfaRegistered'; Expression = { $mfa } }
    }
)
$roleRows = @($roleRows | Sort-Object -Property Role, State, Principal)
if ($roleRows.Count -gt 0) { $null = Export-ToolkitCsv -Rows $roleRows -Path (Join-Path $runFolder 'role-assignments.csv') }

Write-CheckResult -Label 'Role assignments, active' -Section 'Active role assignments' -Value { $activeRows.Count }
Write-CheckResult -Label 'Role assignments, eligible' -Section 'Eligible role assignments' -Value { $eligibleRows.Count }
Write-CheckResult -Label 'Active role assignments without an end date' -Section 'Active role assignments' -Value {
    @($activeRows | Where-Object { $_.Permanent -and $_.AssignmentType -eq 'Assigned' }).Count
}
Write-CheckResult -Label 'Distinct principals with an active Global Administrator assignment' -Section 'Active role assignments' -Value {
    @($activeRows | Where-Object { $_.Role -eq 'Global Administrator' } | Select-Object -ExpandProperty PrincipalId -Unique).Count
}
Write-CheckResult -Label 'Distinct users holding a role (active or eligible) without MFA registration' -Section 'MFA registration', 'Active role assignments', 'Eligible role assignments' -Value {
    @($roleRows | Where-Object { $_.PrincipalType -eq 'user' -and $_.MfaRegistered -is [bool] -and -not $_.MfaRegistered } |
            Select-Object -ExpandProperty PrincipalId -Unique).Count
}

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
    $null = Export-ToolkitCsv -Rows $script:credentialRows -Path (Join-Path $script:runFolder 'app-credentials.csv')
}
Write-CheckResult -Label 'Credentials expired' -Section 'Application secrets and certificates' -Value { @($credentialRows | Where-Object { $_.Status -eq 'Expired' }).Count }
Write-CheckResult -Label "Credentials expiring within $CredentialWarningDays days" -Section 'Application secrets and certificates' -Value { @($credentialRows | Where-Object { $_.Status -eq 'ExpiringSoon' }).Count }
Write-CheckResult -Label 'Credentials valid (not listed)' -Section 'Application secrets and certificates' -Value { $validCredentials }

#endregion

#region Conditional Access

$caRows = @()
$caHeuristics = @{}
Invoke-ReportSection -Name 'Conditional Access policies' -Action {
    $policies = @(Get-MgIdentityConditionalAccessPolicy -All)

    $roleNames = @{}
    try {
        foreach ($definition in Get-MgRoleManagementDirectoryRoleDefinition -All) { $roleNames[$definition.Id] = $definition.DisplayName }
    }
    catch {
        Write-Warning "Role names could not be resolved; role IDs are shown instead: $($_.Exception.Message)"
    }

    $scopes = @{}
    foreach ($policy in $policies) { $scopes[$policy.Id] = Get-PolicyScope -Policy $policy }

    $ids = foreach ($policy in $policies) {
        $scope = $scopes[$policy.Id]
        $scope.IncludeUsers; $scope.ExcludeUsers; $scope.IncludeGroups; $scope.ExcludeGroups
        $scope.IncludeWorkloadIdentities; $scope.ExcludeWorkloadIdentities
    }
    $names = @{}
    try {
        $names = Resolve-DirectoryName -Id @($ids)
    }
    catch {
        Write-Warning "Names could not be resolved; object IDs are shown instead: $($_.Exception.Message)"
    }

    $stateLabel = @{ enabled = 'on'; disabled = 'off'; enabledForReportingButNotEnforced = 'report-only' }
    $shapes = @{}
    foreach ($policy in $policies) { $shapes[$policy.Id] = Get-PolicyShape -Policy $policy }

    $script:caRows = @(
        foreach ($policy in $policies) {
            $scope = $scopes[$policy.Id]
            $shape = $shapes[$policy.Id]
            $state = [string]$policy.State

            [pscustomobject][ordered]@{
                Name                      = $policy.DisplayName
                State                     = if ($stateLabel.ContainsKey($state)) { $stateLabel[$state] } else { $state }
                Target                    = $scope.Target
                Modified                  = Format-Date $policy.ModifiedDateTime
                IncludeUsers              = Format-IdList -Value $scope.IncludeUsers -Names $names
                ExcludeUsers              = Format-IdList -Value $scope.ExcludeUsers -Names $names
                IncludeGroups             = Format-IdList -Value $scope.IncludeGroups -Names $names
                ExcludeGroups             = Format-IdList -Value $scope.ExcludeGroups -Names $names
                IncludeRoles              = Format-IdList -Value $scope.IncludeRoles -Names $roleNames
                ExcludeRoles              = Format-IdList -Value $scope.ExcludeRoles -Names $roleNames
                IncludeWorkloadIdentities = Format-IdList -Value $scope.IncludeWorkloadIdentities -Names $names
                ExcludeWorkloadIdentities = Format-IdList -Value $scope.ExcludeWorkloadIdentities -Names $names
                Applications              = ($scope.IncludeApplications -join '; ')
                ExcludeApplications       = ($scope.ExcludeApplications -join '; ')
                ExcludeLocations          = ($scope.ExcludeLocations -join '; ')
                ClientAppTypes            = ($scope.ClientAppTypes -join '; ')
                Grant                     = ($shape.Controls -join " $($shape.Operator) ").Trim()
                ExclusionsCount           = $scope.ExcludeUsers.Count + $scope.ExcludeGroups.Count + $scope.ExcludeRoles.Count + $scope.ExcludeWorkloadIdentities.Count +
                    $scope.ExcludeApplications.Count + $scope.ExcludeLocations.Count
            }
        }
    )
    $null = Export-ToolkitCsv -Rows @($script:caRows | Sort-Object -Property State, Name) -Path (Join-Path $script:runFolder 'conditional-access-summary.csv')

    # Heuristic checks. They look at the shape of user-targeted policies only (workload identity policies are
    # left out) and cannot prove a policy is effective.
    $enabled = @($policies | Where-Object { [string]$_.State -eq 'enabled' })
    $userPolicies = @($enabled | Where-Object { $scopes[$_.Id].Target -eq 'Users' })
    $allUsers = @($userPolicies | Where-Object { $scopes[$_.Id].IncludeUsers -contains 'All' })
    $legacyBlock = @($allUsers | Where-Object {
            $types = $scopes[$_.Id].ClientAppTypes
            ($types -contains 'exchangeActiveSync') -and ($types -contains 'other') -and $shapes[$_.Id].Blocks
        })
    $mfaAll = @($allUsers | Where-Object {
            ($scopes[$_.Id].IncludeApplications -contains 'All') -and $shapes[$_.Id].HasMfa
        })
    $mfaAdmins = @($userPolicies | Where-Object {
            $scopes[$_.Id].IncludeRoles.Count -gt 0 -and $shapes[$_.Id].HasMfa
        })

    $script:caHeuristics = @{
        On         = $enabled.Count
        ReportOnly = @($policies | Where-Object { [string]$_.State -eq 'enabledForReportingButNotEnforced' }).Count
        Off        = @($policies | Where-Object { [string]$_.State -eq 'disabled' }).Count
        Legacy     = if ($legacyBlock.Count -gt 0) { 'yes' } else { 'NOT FOUND' }
        MfaAll     = if ($mfaAll.Count -gt 0) { 'yes' } else { 'NOT FOUND' }
        MfaAdmins  = if ($mfaAdmins.Count -gt 0 -or $mfaAll.Count -gt 0) { 'yes' } else { 'NOT FOUND' }
    }
}
$ca = 'Conditional Access policies'
Write-CheckResult -Label 'Conditional Access policies: on' -Section $ca -Value { $caHeuristics.On }
Write-CheckResult -Label 'Conditional Access policies: report-only' -Section $ca -Value { $caHeuristics.ReportOnly }
Write-CheckResult -Label 'Conditional Access policies: off' -Section $ca -Value { $caHeuristics.Off }
Write-CheckResult -Label 'Conditional Access policies with exclusions' -Section $ca -Value { @($caRows | Where-Object { $_.ExclusionsCount -gt 0 }).Count }
Write-CheckResult -Label 'Heuristic: legacy authentication blocked for all users' -Section $ca -Value { $caHeuristics.Legacy }
Write-CheckResult -Label 'Heuristic: MFA for all users and all apps' -Section $ca -Value { $caHeuristics.MfaAll }
Write-CheckResult -Label 'Heuristic: MFA for administrator roles' -Section $ca -Value { $caHeuristics.MfaAdmins }

#endregion

#region Summary

$summary = [System.Collections.Generic.List[string]]::new()
$summary.Add('# Entra ID security report')
$summary.Add('')
$summary.Add("- Generated (UTC): $($now.ToString('yyyy-MM-dd HH:mm'))")
$summary.Add("- Tenant: $($context.TenantId)")
$summary.Add("- Signed in as: ``$($context.Account)``")
$summary.Add("- Dormant threshold: $StaleDays days; credential warning window: $CredentialWarningDays days")
$summary.Add('')
$summary.Add('| Check | Result |')
$summary.Add('| --- | --- |')
foreach ($key in $counts.Keys) { $summary.Add("| $key | $($counts[$key]) |") }
$summary.Add('')
$summary.Add('"Unavailable" means the check could not run, not that nothing was found. See the section below for the reason.')
$summary.Add('Heuristic checks look at the shape of Conditional Access policies only. Confirm real coverage with the What If tool and the sign-in logs.')
$summary.Add('Accounts with no successful sign-in recorded have unknown activity; verify them before disabling anything.')

if ($notes.Count -gt 0) {
    $summary.Add('')
    $summary.Add('## Notes')
    $summary.Add('')
    foreach ($item in $notes) { $summary.Add("- $item") }
}

if ($script:SkippedSections.Count -gt 0) {
    $summary.Add('')
    $summary.Add('## Unavailable checks')
    $summary.Add('')
    foreach ($item in $script:SkippedSections) { $summary.Add("- $item") }
}

$summary.Add('')
$summary.Add('## Files')
$summary.Add('')
foreach ($file in Get-ChildItem -LiteralPath $runFolder -Filter '*.csv' | Sort-Object Name) { $summary.Add("- $($file.Name)") }
$summary.Add('')
$summary.Add('CSV files are only written for checks that returned rows.')

$summaryPath = Join-Path $runFolder 'summary.md'
Set-Content -LiteralPath $summaryPath -Value $summary -Encoding utf8

Write-Information -InformationAction Continue ''
Write-Information -InformationAction Continue ($summary -join [Environment]::NewLine)
Write-Information -InformationAction Continue ''
Write-Information -InformationAction Continue "Report written to: $runFolder"

[pscustomobject]@{
    RunFolder          = $runFolder
    SummaryPath        = $summaryPath
    UnavailableChecks  = $script:SkippedSections.ToArray()
    Results            = [pscustomobject]$counts
}

#endregion
