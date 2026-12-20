#Requires -Version 7.2

<#
.SYNOPSIS
    Read-only report of who is eligible or active for which Microsoft Entra directory role, with expiry dates.

.DESCRIPTION
    Combines two Graph collections:
      - roleEligibilitySchedules  (eligible, must be activated through PIM)
      - roleAssignmentSchedules   (active: permanent assignments and time-bound activations)

    Each row has the role, the principal, the state, how the access was granted (Direct or via Group), the
    scope, start and end date, and the days left until expiry. Permanent active assignments are the ones to
    review first: they bypass the activation step that PIM is meant to enforce.

    Eligible assignments need Microsoft Entra ID P2 or Governance licensing. Without it only active
    assignments are returned and a warning is shown.

    Required delegated Graph permissions (read-only):
      RoleManagement.Read.Directory, Directory.Read.All

.PARAMETER State
    All (default), Eligible or Active.

.PARAMETER RoleName
    One or more role names. Wildcards are allowed, for example '*Administrator'.

.PARAMETER ExpiringWithinDays
    Only rows that have an end date within this many days (expired rows are included).

.PARAMETER OutputPath
    Optional CSV file path. Rows are always written to the pipeline as well.

.PARAMETER TenantId
    Optional tenant ID (GUID) or verified domain, for example contoso.onmicrosoft.com.

.EXAMPLE
    ./Get-PimEligibilityReport.ps1 | Format-Table Role, Principal, State, End, DaysToExpiry

.EXAMPLE
    ./Get-PimEligibilityReport.ps1 -State Active -RoleName 'Global Administrator' | Where-Object Permanent

    Lists permanent Global Administrators.

.EXAMPLE
    ./Get-PimEligibilityReport.ps1 -ExpiringWithinDays 30 -OutputPath ./pim-expiring.csv

.OUTPUTS
    One object per assignment.
#>
[CmdletBinding()]
param(
    [ValidateSet('All', 'Eligible', 'Active')]
    [string]$State = 'All',

    [string[]]$RoleName,

    [ValidateRange(1, 3650)]
    [int]$ExpiringWithinDays,

    [ValidatePattern('\.csv$')]
    [string]$OutputPath,

    [ValidatePattern('^[0-9A-Za-z][0-9A-Za-z.\-]*$')]
    [string]$TenantId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'lib/Common.ps1')

Assert-ToolkitCommand -Name 'Connect-MgGraph', 'Get-MgContext', 'Get-MgRoleManagementDirectoryRoleAssignmentSchedule', 'Get-MgRoleManagementDirectoryRoleEligibilitySchedule'
$null = Connect-ToolkitGraph -Scopes @('RoleManagement.Read.Directory', 'Directory.Read.All') -TenantId $TenantId

$rows = @(Get-RoleScheduleRow -State $State)

if ($RoleName) {
    $rows = @($rows | Where-Object {
            $role = $_.Role
            $RoleName | Where-Object { $role -like $_ }
        })
}
if ($PSBoundParameters.ContainsKey('ExpiringWithinDays')) {
    $rows = @($rows | Where-Object { -not $_.Permanent -and $_.DaysToExpiry -le $ExpiringWithinDays })
}

$rows = @($rows | Sort-Object -Property Role, State, Principal)

if ($OutputPath) {
    $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    if (Export-ToolkitCsv -Rows $rows -Path $resolved) {
        Write-Information -InformationAction Continue "CSV written to: $resolved"
    }
    else {
        Write-Information -InformationAction Continue 'No rows matched; no CSV written.'
    }
}

$eligibleCount = @($rows | Where-Object { $_.State -eq 'Eligible' }).Count
$activeCount = @($rows | Where-Object { $_.State -eq 'Active' }).Count
$permanentActive = @($rows | Where-Object { $_.State -eq 'Active' -and $_.AssignmentType -eq 'Assigned' -and $_.Permanent }).Count
Write-Information -InformationAction Continue ("{0} rows: {1} eligible, {2} active ({3} active and permanent)." -f $rows.Count, $eligibleCount, $activeCount, $permanentActive)

$rows
