# Shared helpers for the Pester tests. Dot-source from BeforeAll.
#
# The tests never talk to a tenant. Graph cmdlets are replaced with Pester mocks. When the Microsoft Graph
# SDK is not installed (for example on a CI runner), simple stub functions are defined so that the mocks have
# something to replace.

$script:GraphCommandNames = @(
    'Connect-MgGraph', 'Get-MgContext', 'Get-MgUser', 'Get-MgReportAuthenticationMethodUserRegistrationDetail',
    'Get-MgRoleManagementDirectoryRoleAssignmentSchedule', 'Get-MgRoleManagementDirectoryRoleEligibilitySchedule',
    'Get-MgRoleManagementDirectoryRoleDefinition', 'Get-MgApplication', 'Get-MgServicePrincipal',
    'Get-MgIdentityConditionalAccessPolicy', 'Get-MgIdentityConditionalAccessNamedLocation', 'Invoke-MgGraphRequest',
    'Invoke-MgFilterRoleManagementDirectoryRoleEligibilityScheduleByCurrentUser',
    'Invoke-MgFilterRoleManagementDirectoryRoleAssignmentScheduleInstanceByCurrentUser',
    'New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest'
)

foreach ($name in $script:GraphCommandNames) {
    if (-not (Get-Command -Name $name -ErrorAction SilentlyContinue)) {
        Set-Item -Path "function:global:$name" -Value {
            param(
                [switch]$All, [switch]$NoWelcome, $Property, $ExpandProperty, $Filter, $BodyParameter, $On,
                $Method, $Uri, $Body, $ContentType, $Scopes, $TenantId, $OutputType
            )
        }
    }
}

$script:RepoRoot = Split-Path -Parent $PSScriptRoot
$script:ScriptsPath = Join-Path $script:RepoRoot 'scripts'

function New-TestGuid { [guid]::NewGuid().ToString() }

function New-TestContext {
    param([string]$TenantId = (New-TestGuid), [string[]]$Scopes = @(), [string]$AuthType = 'Delegated')
    [pscustomobject]@{ Scopes = $Scopes; AuthType = $AuthType; TenantId = $TenantId; Account = 'tester@contoso.onmicrosoft.com' }
}

function New-TestUser {
    param(
        [string]$Id,
        [string]$Name = 'Test User',
        [string]$UserType = 'Member',
        [bool]$Enabled = $true,
        [datetime]$Created = ([datetime]::UtcNow.AddDays(-400)),
        $LastSuccessful = $null,
        $LastAny = $null,
        [string]$InvitationState = $null,
        [switch]$NoSignInActivity
    )
    $activity = if ($NoSignInActivity) { $null } else {
        [pscustomobject]@{
            LastSignInDateTime               = $LastAny
            LastNonInteractiveSignInDateTime = $null
            LastSuccessfulSignInDateTime     = $LastSuccessful
        }
    }
    [pscustomobject]@{
        Id = $Id; DisplayName = $Name; UserPrincipalName = "$($Name -replace '\W', '').$Id@contoso.onmicrosoft.com"
        Mail = $null; UserType = $UserType; AccountEnabled = $Enabled; CreatedDateTime = $Created
        ExternalUserState = $InvitationState; SignInActivity = $activity
    }
}

function New-TestMfaDetail {
    param([string]$Id, [bool]$Registered, [bool]$IsAdmin = $false)
    [pscustomobject]@{
        Id = $Id; IsMfaRegistered = $Registered; IsAdmin = $IsAdmin; IsMfaCapable = $Registered
        UserPrincipalName = "$Id@contoso.onmicrosoft.com"; UserDisplayName = $Id; UserType = 'member'
        MethodsRegistered = @(if ($Registered) { 'microsoftAuthenticatorPush' })
    }
}

function New-TestSchedule {
    param(
        [string]$PrincipalId, [string]$Role, [string]$PrincipalType = 'user', [string]$PrincipalName = 'Someone',
        [string]$AssignmentType = $null, $End = $null, [string]$Scope = '/'
    )
    $additional = [System.Collections.Generic.Dictionary[string, object]]::new()
    $additional['@odata.type'] = "#microsoft.graph.$PrincipalType"
    $additional['displayName'] = $PrincipalName
    $schedule = [ordered]@{
        PrincipalId = $PrincipalId; RoleDefinitionId = "def-$Role"; DirectoryScopeId = $Scope; MemberType = 'Direct'
        Principal = [pscustomobject]@{ AdditionalProperties = $additional }
        RoleDefinition = [pscustomobject]@{ DisplayName = $Role }
        ScheduleInfo = [pscustomobject]@{ StartDateTime = $null; Expiration = [pscustomobject]@{ EndDateTime = $End } }
    }
    if ($AssignmentType) { $schedule['AssignmentType'] = $AssignmentType }
    [pscustomobject]$schedule
}

function New-TestPolicy {
    param([string]$Id, [string]$Name, [hashtable]$Body)
    $policy = [pscustomobject]@{ Id = $Id; DisplayName = $Name; State = 'enabled' }
    $json = $Body | ConvertTo-Json -Depth 10 -Compress
    $policy | Add-Member -MemberType ScriptMethod -Name ToJsonString -Value { $json }.GetNewClosure()
    $policy
}

function Import-ScriptFunction {
    # Defines one function from a script file without running the script (for unit tests of helpers).
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name)

    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
    $function = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $Name }, $true) | Select-Object -First 1
    if (-not $function) { throw "Function $Name not found in $Path" }
    Set-Item -Path "function:global:$Name" -Value ([scriptblock]::Create($function.Body.Extent.Text.Trim('{', '}')))
}
