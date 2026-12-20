#Requires -Version 7.2

<#
.SYNOPSIS
    Activates one of your own eligible Microsoft Entra directory roles (PIM self-activation).

.DESCRIPTION
    Looks up the eligible role assignments of the signed-in user, matches the role by display name and sends a
    roleAssignmentScheduleRequest with action selfActivate, a justification and a duration.

    The script only works on behalf of the signed-in user and only for roles that user is already eligible for.
    It cannot give anyone new permissions. Role settings in PIM (maximum duration, MFA on activation, approval,
    ticket requirement) are enforced by the service; their error messages are passed through.

    Lookups are read-only and also run under -WhatIf. Only the activation request itself is skipped by -WhatIf.

    Required delegated Graph permissions:
      User.Read (to find your own object ID), RoleEligibilitySchedule.Read.Directory,
      RoleAssignmentSchedule.ReadWrite.Directory

.PARAMETER RoleName
    Display name of the eligible role, for example "Exchange Administrator". Case-insensitive, exact match.

.PARAMETER Justification
    Reason for the activation, 10 to 500 characters. It is stored in the PIM audit log.

.PARAMETER DurationMinutes
    Requested activation time in minutes, 15 to 1440. Default 60. The role policy may allow less.

.PARAMETER TicketNumber
    Optional ticket reference. Requires -TicketSystem.

.PARAMETER TicketSystem
    Optional ticket system name. Requires -TicketNumber.

.PARAMETER DirectoryScopeId
    Only needed when you are eligible for the same role at several scopes. Default: the tenant-wide scope.

.PARAMETER ListEligible
    List your eligible roles and exit. Changes nothing.

.PARAMETER TenantId
    Optional tenant ID (GUID) or verified domain, for example contoso.onmicrosoft.com.

.EXAMPLE
    ./Request-PimRoleActivation.ps1 -ListEligible

.EXAMPLE
    ./Request-PimRoleActivation.ps1 -RoleName 'Exchange Administrator' -Justification 'Fix mail flow rule, change 1234' -DurationMinutes 90 -WhatIf

    Shows what would be requested without sending it.

.EXAMPLE
    ./Request-PimRoleActivation.ps1 -RoleName 'User Administrator' -Justification 'Password reset for locked-out user' -TicketSystem ServiceDesk -TicketNumber INC-1042

.OUTPUTS
    An object with the request ID, status, role, scope and requested duration.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium', DefaultParameterSetName = 'Activate')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Activate')]
    [ValidateNotNullOrEmpty()]
    [string]$RoleName,

    [Parameter(Mandatory, ParameterSetName = 'Activate')]
    [ValidateLength(10, 500)]
    [string]$Justification,

    [Parameter(ParameterSetName = 'Activate')]
    [ValidateRange(15, 1440)]
    [int]$DurationMinutes = 60,

    [Parameter(ParameterSetName = 'Activate')]
    [ValidateNotNullOrEmpty()]
    [string]$TicketNumber,

    [Parameter(ParameterSetName = 'Activate')]
    [ValidateNotNullOrEmpty()]
    [string]$TicketSystem,

    [Parameter(ParameterSetName = 'Activate')]
    [ValidateNotNullOrEmpty()]
    [string]$DirectoryScopeId,

    [Parameter(Mandatory, ParameterSetName = 'List')]
    [switch]$ListEligible,

    [ValidatePattern('^[0-9A-Za-z][0-9A-Za-z.\-]*$')]
    [string]$TenantId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'lib/Common.ps1')

if ($PSCmdlet.ParameterSetName -eq 'Activate' -and [bool]$TicketNumber -ne [bool]$TicketSystem) {
    throw 'Provide -TicketNumber and -TicketSystem together, or neither.'
}

$scopes = if ($ListEligible) {
    @('RoleEligibilitySchedule.Read.Directory')
}
else {
    @('User.Read', 'RoleEligibilitySchedule.Read.Directory', 'RoleAssignmentSchedule.ReadWrite.Directory')
}
Assert-ToolkitCommand -Name 'Connect-MgGraph', 'Get-MgContext', 'Invoke-MgGraphRequest',
'Invoke-MgFilterRoleManagementDirectoryRoleEligibilityScheduleByCurrentUser',
'Invoke-MgFilterRoleManagementDirectoryRoleAssignmentScheduleInstanceByCurrentUser',
'New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest'
$null = Connect-ToolkitGraph -Scopes $scopes -TenantId $TenantId -DelegatedOnly

# The ByCurrentUser function also returns eligibility that comes from group membership.
# It does not page; a single user rarely has more than a few dozen eligible roles.
$eligible = @(Invoke-MgFilterRoleManagementDirectoryRoleEligibilityScheduleByCurrentUser -On principal -ExpandProperty roleDefinition)

if ($ListEligible) {
    $eligible |
        ForEach-Object {
            $expiration = Get-OptionalProperty (Get-OptionalProperty $_ 'ScheduleInfo') 'Expiration'
            $end = Get-OptionalProperty $expiration 'EndDateTime'
            [pscustomobject][ordered]@{
                Role          = $_.RoleDefinition.DisplayName
                Scope         = $_.DirectoryScopeId
                EligibleUntil = if ($end) { ([datetime]$end).ToUniversalTime().ToString('yyyy-MM-dd') } else { 'no end date' }
            }
        } |
        Sort-Object -Property Role
    return
}

$candidates = @($eligible | Where-Object {
        $_.RoleDefinition.DisplayName -eq $RoleName -and
        (-not $DirectoryScopeId -or $_.DirectoryScopeId -eq $DirectoryScopeId)
    })

if ($candidates.Count -eq 0) {
    $available = ($eligible | ForEach-Object { $_.RoleDefinition.DisplayName } | Sort-Object -Unique) -join ', '
    throw "No eligible assignment found for role '$RoleName'. Eligible roles: $(if ($available) { $available } else { '(none)' })."
}
if ($candidates.Count -gt 1) {
    $scopeList = ($candidates | ForEach-Object { $_.DirectoryScopeId }) -join ', '
    throw "Role '$RoleName' is eligible at several scopes ($scopeList). Choose one with -DirectoryScopeId."
}
$assignment = $candidates[0]

$me = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/me?$select=id,userPrincipalName'

# Refuse early when the role is already active, instead of letting the service reject the request.
try {
    $active = @(Invoke-MgFilterRoleManagementDirectoryRoleAssignmentScheduleInstanceByCurrentUser -On principal)
    $alreadyActive = $active | Where-Object {
        $_.RoleDefinitionId -eq $assignment.RoleDefinitionId -and
        $_.DirectoryScopeId -eq $assignment.DirectoryScopeId -and
        (Get-OptionalProperty $_ 'AssignmentType') -eq 'Activated'
    }
    if ($alreadyActive) {
        Write-Warning "Role '$RoleName' is already active for this account. Nothing to do."
        return
    }
}
catch {
    Write-Verbose "Could not check for an existing activation: $($_.Exception.Message)"
}

$body = @{
    action           = 'selfActivate'
    principalId      = $me.id
    roleDefinitionId = $assignment.RoleDefinitionId
    directoryScopeId = $assignment.DirectoryScopeId
    justification    = $Justification
    scheduleInfo     = @{
        startDateTime = [datetime]::UtcNow
        expiration    = @{
            type     = 'afterDuration'
            duration = [System.Xml.XmlConvert]::ToString([timespan]::FromMinutes($DurationMinutes))
        }
    }
}
if ($TicketNumber) {
    $body.ticketInfo = @{ ticketNumber = $TicketNumber; ticketSystem = $TicketSystem }
}
Write-Verbose ($body | ConvertTo-Json -Depth 5)

$target = "role '$RoleName' at scope '$($assignment.DirectoryScopeId)' for $($me.userPrincipalName)"
if (-not $PSCmdlet.ShouldProcess($target, "Self-activate for $DurationMinutes minutes")) { return }

try {
    $request = New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest -BodyParameter $body
}
catch {
    $message = $_.Exception.Message
    if ($message -match 'RoleAssignmentExists') {
        throw "The role is already active. $message"
    }
    if ($message -match 'MultiFactor|AcrsValidation|claims') {
        throw "The role policy requires stronger authentication. Sign in again (Disconnect-MgGraph, then re-run) and complete MFA. $message"
    }
    throw
}

[pscustomobject][ordered]@{
    RequestId       = $request.Id
    Status          = $request.Status
    Role            = $RoleName
    Scope           = $assignment.DirectoryScopeId
    DurationMinutes = $DurationMinutes
    Note            = if ($request.Status -like '*Approval*') { 'Waiting for approval. The role is not active yet.' } else { '' }
}
