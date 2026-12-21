<#
.SYNOPSIS
    Runs Get-EntraSecurityReport.ps1 against a synthetic tenant, so you can see the output without a tenant.

.DESCRIPTION
    The Microsoft Graph cmdlets the report uses are replaced with functions that return a fixed, made-up
    "Contoso" tenant: 30 users, guests, privileged roles, app credentials and five Conditional Access
    policies. Nothing connects to Microsoft Graph. The report script itself runs unchanged.

    The sample in examples/sample-report/ was produced with this script.

.EXAMPLE
    ./examples/Invoke-DemoReport.ps1 -OutputPath ./demo-output
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'The Graph stand-ins accept the parameters the report passes and ignore them.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'New-Demo* only build in-memory objects.')]
[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path (Get-Location).Path 'demo-output')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($MyInvocation.InvocationName -eq '.') {
    throw 'Run this script, do not dot-source it: the Graph stand-ins would stay in your session.'
}

$now = [datetime]::UtcNow
$domain = 'contoso.onmicrosoft.com'

function New-DemoUser {
    param([string]$Id, [string]$Name, [string]$Type = 'Member', [int]$CreatedDaysAgo = 400,
        $LastSuccessDaysAgo = 1, $LastAnyDaysAgo = $null, [string]$Invitation = $null, [bool]$Enabled = $true)
    $success = if ($null -ne $LastSuccessDaysAgo) { $now.AddDays(-$LastSuccessDaysAgo) } else { $null }
    $any = if ($null -ne $LastAnyDaysAgo) { $now.AddDays(-$LastAnyDaysAgo) } else { $success }
    [pscustomobject]@{
        Id = $Id; DisplayName = $Name; UserPrincipalName = "$Id@$domain"; Mail = "$Id@$domain"
        UserType = $Type; AccountEnabled = $Enabled; CreatedDateTime = $now.AddDays(-$CreatedDaysAgo)
        ExternalUserState = $Invitation
        SignInActivity = [pscustomobject]@{
            LastSignInDateTime = $any; LastNonInteractiveSignInDateTime = $null; LastSuccessfulSignInDateTime = $success
        }
    }
}

$demoUsers = @(
    1..22 | ForEach-Object { New-DemoUser -Id ('user{0:d2}' -f $_) -Name ('Staff Member {0:d2}' -f $_) -LastSuccessDaysAgo ($_ % 9) }
    New-DemoUser -Id 'admin.anna' -Name 'Anna Admin' -LastSuccessDaysAgo 0
    New-DemoUser -Id 'admin.ben' -Name 'Ben Admin' -LastSuccessDaysAgo 3
    New-DemoUser -Id 'breakglass01' -Name 'Emergency Access 01' -LastSuccessDaysAgo $null -CreatedDaysAgo 700
    New-DemoUser -Id 'former.sales' -Name 'Former Sales Lead' -LastSuccessDaysAgo 210 -LastAnyDaysAgo 2
    New-DemoUser -Id 'old.intern' -Name 'Old Intern Account' -LastSuccessDaysAgo 150
    New-DemoUser -Id 'partner.guest' -Name 'Partner Consultant' -Type 'Guest' -LastSuccessDaysAgo 12 -Invitation 'Accepted'
    New-DemoUser -Id 'auditor.guest' -Name 'External Auditor' -Type 'Guest' -LastSuccessDaysAgo $null -Invitation 'PendingAcceptance' -CreatedDaysAgo 40
    New-DemoUser -Id 'vendor.guest' -Name '=Vendor Support' -Type 'Guest' -LastSuccessDaysAgo 95 -Invitation 'Accepted'
)

$noMfa = @('user07', 'user15', 'former.sales', 'admin.ben', 'old.intern')
$demoMfa = foreach ($u in $demoUsers | Where-Object { $_.UserType -eq 'Member' }) {
    $registered = $u.Id -notin $noMfa
    [pscustomobject]@{
        Id = $u.Id; IsMfaRegistered = $registered; IsMfaCapable = $registered; IsAdmin = $u.Id -like 'admin.*'
        UserPrincipalName = $u.UserPrincipalName; UserDisplayName = $u.DisplayName; UserType = 'member'
        MethodsRegistered = @(if ($registered) { 'microsoftAuthenticatorPush' })
    }
}

function New-DemoSchedule {
    param([string]$PrincipalId, [string]$PrincipalName, [string]$Role, [string]$AssignmentType = $null, $EndDaysAhead = $null)
    $additional = [System.Collections.Generic.Dictionary[string, object]]::new()
    $additional['@odata.type'] = '#microsoft.graph.user'
    $additional['displayName'] = $PrincipalName
    $end = if ($null -ne $EndDaysAhead) { $now.AddDays($EndDaysAhead) } else { $null }
    $schedule = [ordered]@{
        PrincipalId = $PrincipalId; RoleDefinitionId = "def-$Role"; DirectoryScopeId = '/'; MemberType = 'Direct'
        Principal = [pscustomobject]@{ AdditionalProperties = $additional }
        RoleDefinition = [pscustomobject]@{ DisplayName = $Role }
        ScheduleInfo = [pscustomobject]@{ StartDateTime = $null; Expiration = [pscustomobject]@{ EndDateTime = $end } }
    }
    if ($AssignmentType) { $schedule['AssignmentType'] = $AssignmentType }
    [pscustomobject]$schedule
}

$demoActive = @(
    New-DemoSchedule -PrincipalId 'admin.anna' -PrincipalName 'Anna Admin' -Role 'Global Administrator' -AssignmentType 'Assigned'
    New-DemoSchedule -PrincipalId 'breakglass01' -PrincipalName 'Emergency Access 01' -Role 'Global Administrator' -AssignmentType 'Assigned'
    New-DemoSchedule -PrincipalId 'admin.ben' -PrincipalName 'Ben Admin' -Role 'Global Administrator' -AssignmentType 'Assigned'
    New-DemoSchedule -PrincipalId 'admin.ben' -PrincipalName 'Ben Admin' -Role 'Exchange Administrator' -AssignmentType 'Assigned' -EndDaysAhead 5
)
$demoEligible = @(
    New-DemoSchedule -PrincipalId 'admin.anna' -PrincipalName 'Anna Admin' -Role 'Security Administrator' -EndDaysAhead 180
    New-DemoSchedule -PrincipalId 'user03' -PrincipalName 'Staff Member 03' -Role 'User Administrator' -EndDaysAhead 90
    New-DemoSchedule -PrincipalId 'user15' -PrincipalName 'Staff Member 15' -Role 'Helpdesk Administrator'
)

function New-DemoCredential { param([string]$Name, [int]$EndDaysAhead) [pscustomobject]@{ DisplayName = $Name; StartDateTime = $now.AddDays(-300); EndDateTime = $now.AddDays($EndDaysAhead) } }
$demoApps = @(
    [pscustomobject]@{ Id = 'app-1'; AppId = '11111111-1111-1111-1111-111111111111'; DisplayName = 'HR Sync'
        PasswordCredentials = @(New-DemoCredential -Name 'sync-secret' -EndDaysAhead -12); KeyCredentials = @() }
    [pscustomobject]@{ Id = 'app-2'; AppId = '22222222-2222-2222-2222-222222222222'; DisplayName = 'Invoice Portal'
        PasswordCredentials = @(New-DemoCredential -Name 'prod' -EndDaysAhead 9); KeyCredentials = @(New-DemoCredential -Name 'signing-cert' -EndDaysAhead 240) }
    [pscustomobject]@{ Id = 'app-3'; AppId = '33333333-3333-3333-3333-333333333333'; DisplayName = 'Backup Reader'
        PasswordCredentials = @(New-DemoCredential -Name 'reader' -EndDaysAhead 400); KeyCredentials = @() }
)

function New-DemoPolicy {
    param([string]$Id, [string]$Name, [string]$State, [hashtable]$Users, [string[]]$ClientAppTypes = @('all'),
        [string[]]$Controls, [int]$ModifiedDaysAgo = 30)
    $u = @{ IncludeUsers = @(); ExcludeUsers = @(); IncludeGroups = @(); ExcludeGroups = @(); IncludeRoles = @(); ExcludeRoles = @() }
    foreach ($k in $Users.Keys) { $u[$k] = $Users[$k] }
    [pscustomobject]@{
        Id = $Id; DisplayName = $Name; State = $State; ModifiedDateTime = $now.AddDays(-$ModifiedDaysAgo)
        Conditions = [pscustomobject]@{
            Users = [pscustomobject]$u
            Applications = [pscustomobject]@{ IncludeApplications = @('All') }
            ClientAppTypes = $ClientAppTypes; ClientApplications = $null
        }
        GrantControls = [pscustomobject]@{ BuiltInControls = $Controls; Operator = 'OR'; AuthenticationStrength = $null }
    }
}
$demoPolicies = @(
    New-DemoPolicy -Id 'ca-001' -Name 'CA001 Block legacy authentication' -State 'enabled' -Users @{ IncludeUsers = @('All'); ExcludeUsers = @('breakglass01') } -ClientAppTypes @('exchangeActiveSync', 'other') -Controls @('block') -ModifiedDaysAgo 200
    New-DemoPolicy -Id 'ca-002' -Name 'CA002 Require MFA for administrators' -State 'enabled' -Users @{ IncludeRoles = @('62e90394-69f5-4237-9190-012177145e10'); ExcludeUsers = @('breakglass01') } -Controls @('mfa') -ModifiedDaysAgo 120
    New-DemoPolicy -Id 'ca-003' -Name 'CA003 Require MFA for all users' -State 'enabledForReportingButNotEnforced' -Users @{ IncludeUsers = @('All'); ExcludeUsers = @('breakglass01'); ExcludeGroups = @('grp-mfa-pilot-exempt') } -Controls @('mfa') -ModifiedDaysAgo 6
    New-DemoPolicy -Id 'ca-004' -Name 'CA004 Require compliant device for admins' -State 'disabled' -Users @{ IncludeRoles = @('62e90394-69f5-4237-9190-012177145e10') } -Controls @('compliantDevice') -ModifiedDaysAgo 400
    New-DemoPolicy -Id 'ca-005' -Name 'CA005 Block guests from admin portals' -State 'enabled' -Users @{ IncludeUsers = @('GuestsOrExternalUsers') } -Controls @('block') -ModifiedDaysAgo 60
)

# Stand-ins for the Microsoft Graph cmdlets. Functions take precedence over cmdlets of the same name, so they
# are defined in this script's scope only (never global) and are visible to the report script through the call chain.
$standInNames = @(
    'Connect-MgGraph', 'Get-MgContext', 'Get-MgUser', 'Get-MgReportAuthenticationMethodUserRegistrationDetail',
    'Get-MgRoleManagementDirectoryRoleAssignmentSchedule', 'Get-MgRoleManagementDirectoryRoleEligibilitySchedule',
    'Get-MgRoleManagementDirectoryRoleDefinition', 'Get-MgApplication', 'Get-MgServicePrincipal',
    'Get-MgIdentityConditionalAccessPolicy', 'Invoke-MgGraphRequest'
)
function Connect-MgGraph { param([switch]$NoWelcome, $Scopes, $TenantId) }
function Get-MgContext { [pscustomobject]@{ TenantId = '00000000-0000-0000-0000-00000000c0de'; Account = "auditor@$domain"; AuthType = 'Delegated'
        Scopes = @('User.Read.All', 'AuditLog.Read.All', 'RoleManagement.Read.Directory', 'Application.Read.All', 'Policy.Read.All', 'Directory.Read.All') } }
function Get-MgUser { param([switch]$All, $Property, $Filter) $demoUsers }
function Get-MgReportAuthenticationMethodUserRegistrationDetail { param([switch]$All, $Property, $Filter) $demoMfa }
function Get-MgRoleManagementDirectoryRoleAssignmentSchedule { param([switch]$All, $Property, $ExpandProperty, $Filter) $demoActive }
function Get-MgRoleManagementDirectoryRoleEligibilitySchedule { param([switch]$All, $Property, $ExpandProperty, $Filter) $demoEligible }
function Get-MgRoleManagementDirectoryRoleDefinition { param([switch]$All, $Property, $Filter)
    [pscustomobject]@{ Id = '62e90394-69f5-4237-9190-012177145e10'; DisplayName = 'Global Administrator' } }
function Get-MgApplication { param([switch]$All, $Property, $Filter) $demoApps }
function Get-MgServicePrincipal { param([switch]$All, $Property, $Filter) }
function Get-MgIdentityConditionalAccessPolicy { param([switch]$All, $Property, $Filter) $demoPolicies }
function Invoke-MgGraphRequest { param($Method, $Uri, $Body, $ContentType, $OutputType)
    @{ value = @(
            @{ id = 'breakglass01'; displayName = 'Emergency Access 01'; '@odata.type' = '#microsoft.graph.user' }
            @{ id = 'grp-mfa-pilot-exempt'; displayName = 'MFA pilot exemptions'; '@odata.type' = '#microsoft.graph.group' }
        ) } }

$report = Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts/Get-EntraSecurityReport.ps1'
try {
    & $report -OutputPath $OutputPath
}
finally {
    # Nothing is defined in global scope, so a normal run leaves no trace. This is the safety net for the
    # stand-ins and demo data, on success and on error: they must never shadow the real Graph cmdlets.
    foreach ($name in $standInNames) { Remove-Item -LiteralPath "function:$name" -ErrorAction SilentlyContinue }
    Remove-Variable -Name demoUsers, demoMfa, demoActive, demoEligible, demoApps, demoPolicies -ErrorAction SilentlyContinue
}
