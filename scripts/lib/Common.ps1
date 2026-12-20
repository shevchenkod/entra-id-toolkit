# Shared helpers for the entra-id-toolkit scripts. Dot-source this file; it is not meant to be run directly.
#
#   . (Join-Path $PSScriptRoot 'lib/Common.ps1')
#
# Nothing in this file changes state in the tenant.

Set-StrictMode -Version Latest

function Connect-ToolkitGraph {
    <#
    .SYNOPSIS
        Connects to Microsoft Graph with the requested scopes, reusing an existing session when it already has them.
    .PARAMETER Scopes
        Delegated permission names (or app roles when an app-only session is already open).
    .PARAMETER TenantId
        Optional tenant ID or verified domain, for example contoso.onmicrosoft.com.
    .PARAMETER DelegatedOnly
        Fail when the session is app-only (needed for actions on behalf of the signed-in user).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string[]]$Scopes,
        [string]$TenantId,
        [switch]$DelegatedOnly
    )

    $context = Get-MgContext
    $needsConnect = $true

    if ($context) {
        $missing = @($Scopes | Where-Object { $_ -notin $context.Scopes })
        $sameTenant = [string]::IsNullOrWhiteSpace($TenantId) -or
            $TenantId -eq $context.TenantId -or
            $context.Account -like "*@$TenantId"
        $needsConnect = ($missing.Count -gt 0) -or -not $sameTenant

        if ($needsConnect -and $context.AuthType -eq 'AppOnly') {
            throw "The current app-only session lacks required permissions: $($missing -join ', ')."
        }
    }

    if ($needsConnect) {
        $connectParams = @{ Scopes = $Scopes; NoWelcome = $true }
        if (-not [string]::IsNullOrWhiteSpace($TenantId)) { $connectParams.TenantId = $TenantId }
        Connect-MgGraph @connectParams | Out-Null
        $context = Get-MgContext
    }

    if ($DelegatedOnly -and $context.AuthType -ne 'Delegated') {
        throw 'This script acts on behalf of the signed-in user and needs a delegated session (interactive sign-in).'
    }

    return $context
}

function Get-OptionalProperty {
    <#
    .SYNOPSIS
        Returns a property value or $null when the object does not have that property (safe under strict mode).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()]$InputObject,
        [Parameter(Mandatory)][string]$Name
    )

    if ($null -eq $InputObject) { return $null }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($property) { return $property.Value }
    return $null
}

function Get-PrincipalInfo {
    <#
    .SYNOPSIS
        Flattens an expanded directory object (user, group, service principal) into type, name and UPN.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]$Principal,
        [string]$PrincipalId
    )

    $info = [ordered]@{ Type = 'unknown'; DisplayName = $PrincipalId; UserPrincipalName = '' }
    if ($null -eq $Principal) { return [pscustomobject]$info }

    $additional = Get-OptionalProperty -InputObject $Principal -Name 'AdditionalProperties'
    if ($additional -and $additional.ContainsKey('@odata.type')) {
        $info.Type = ([string]$additional['@odata.type']) -replace '^#microsoft\.graph\.', ''
    }
    if ($additional -and $additional.ContainsKey('displayName')) {
        $info.DisplayName = [string]$additional['displayName']
    }
    if ($additional -and $additional.ContainsKey('userPrincipalName')) {
        $info.UserPrincipalName = [string]$additional['userPrincipalName']
    }
    return [pscustomobject]$info
}

function ConvertTo-ScheduleRow {
    <#
    .SYNOPSIS
        Converts one PIM schedule object (eligibility or assignment) into a flat report row.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Schedule,
        [Parameter(Mandatory)][ValidateSet('Eligible', 'Active')][string]$State,
        [Parameter(Mandatory)][datetime]$Now
    )

    $principal = Get-PrincipalInfo -Principal (Get-OptionalProperty $Schedule 'Principal') -PrincipalId $Schedule.PrincipalId
    $roleDefinition = Get-OptionalProperty $Schedule 'RoleDefinition'
    $roleName = if ($roleDefinition) { $roleDefinition.DisplayName } else { $Schedule.RoleDefinitionId }

    $scheduleInfo = Get-OptionalProperty $Schedule 'ScheduleInfo'
    $expiration = Get-OptionalProperty $scheduleInfo 'Expiration'
    $end = Get-OptionalProperty $expiration 'EndDateTime'
    $start = Get-OptionalProperty $scheduleInfo 'StartDateTime'
    $permanent = $null -eq $end

    $assignmentType = Get-OptionalProperty $Schedule 'AssignmentType'
    if (-not $assignmentType) { $assignmentType = $State }

    [pscustomobject][ordered]@{
        Role              = $roleName
        PrincipalType     = $principal.Type
        Principal         = $principal.DisplayName
        UserPrincipalName = $principal.UserPrincipalName
        PrincipalId       = $Schedule.PrincipalId
        State             = $State
        AssignmentType    = $assignmentType
        MemberType        = Get-OptionalProperty $Schedule 'MemberType'
        Scope             = $Schedule.DirectoryScopeId
        Start             = if ($start) { ([datetime]$start).ToUniversalTime().ToString('yyyy-MM-dd') } else { '' }
        End               = if ($end) { ([datetime]$end).ToUniversalTime().ToString('yyyy-MM-dd') } else { '' }
        Permanent         = $permanent
        DaysToExpiry      = if ($end) { [int][math]::Floor(([datetime]$end).ToUniversalTime().Subtract($Now).TotalDays) } else { $null }
    }
}

function Get-RoleScheduleRow {
    <#
    .SYNOPSIS
        Reads eligible and active directory role schedules and returns flat rows.
    .DESCRIPTION
        Eligibility needs Microsoft Entra ID P2 or Governance licensing. When the tenant has no such license the
        eligible part is skipped with a warning and the active assignments are still returned.
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('All', 'Eligible', 'Active')][string]$State = 'All'
    )

    $now = [datetime]::UtcNow
    $rows = [System.Collections.Generic.List[object]]::new()

    if ($State -in 'All', 'Active') {
        foreach ($schedule in Get-MgRoleManagementDirectoryRoleAssignmentSchedule -All -ExpandProperty 'principal,roleDefinition') {
            $rows.Add((ConvertTo-ScheduleRow -Schedule $schedule -State Active -Now $now))
        }
    }

    if ($State -in 'All', 'Eligible') {
        try {
            foreach ($schedule in Get-MgRoleManagementDirectoryRoleEligibilitySchedule -All -ExpandProperty 'principal,roleDefinition') {
                $rows.Add((ConvertTo-ScheduleRow -Schedule $schedule -State Eligible -Now $now))
            }
        }
        catch {
            Write-Warning "Eligible assignments could not be read (is PIM licensed in this tenant?): $($_.Exception.Message)"
        }
    }

    return $rows.ToArray()
}

function Export-ToolkitCsv {
    <#
    .SYNOPSIS
        Writes rows to a UTF-8 CSV file and neutralises spreadsheet formula injection in text cells.
    .DESCRIPTION
        Display names and other tenant data are attacker-influenced. A cell that starts with = + - or @ is
        prefixed with an apostrophe so Excel does not evaluate it.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows,
        [Parameter(Mandatory)][string]$Path
    )

    if ($Rows.Count -eq 0) { return $false }

    $safeRows = foreach ($row in $Rows) {
        $copy = [ordered]@{}
        foreach ($property in $row.PSObject.Properties) {
            $value = $property.Value
            if ($value -is [string] -and $value -match '^[=+\-@]') { $value = "'" + $value }
            $copy[$property.Name] = $value
        }
        [pscustomobject]$copy
    }
    $safeRows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding utf8
    return $true
}
