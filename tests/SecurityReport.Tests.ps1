BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:ReportScript = Join-Path $script:ScriptsPath 'Get-EntraSecurityReport.ps1'

    function Invoke-Report {
        param([string]$Parent = (Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))))
        & $script:ReportScript -OutputPath $Parent -WarningAction SilentlyContinue 6>$null
    }
}

Describe 'Get-EntraSecurityReport.ps1' {
    BeforeEach {
        $testTenant = New-TestGuid
        $recent = [datetime]::UtcNow.AddDays(-2)
        $old = [datetime]::UtcNow.AddDays(-300)

        $testUsers = @(
            New-TestUser -Id 'active' -Name 'Active User' -LastSuccessful $recent -LastAny $recent
            New-TestUser -Id 'spray' -Name 'Sprayed User' -LastSuccessful $old -LastAny $recent
            New-TestUser -Id 'never' -Name 'Never Signed In' -Created ([datetime]::UtcNow.AddDays(-200))
            New-TestUser -Id 'newbie' -Name 'New Account' -Created ([datetime]::UtcNow.AddDays(-5))
            New-TestUser -Id 'guest' -Name '=Evil Guest' -UserType Guest -LastSuccessful $recent -InvitationState 'PendingAcceptance'
            New-TestUser -Id 'admin' -Name 'Admin User' -LastSuccessful $recent
        )
        $testMfa = @(
            New-TestMfaDetail -Id 'active' -Registered $true
            New-TestMfaDetail -Id 'spray' -Registered $false
            New-TestMfaDetail -Id 'admin' -Registered $false -IsAdmin $true
        )
        $testActive = @(
            New-TestSchedule -PrincipalId 'admin' -Role 'Global Administrator' -PrincipalName 'Admin User' -AssignmentType 'Assigned'
            New-TestSchedule -PrincipalId 'admin' -Role 'User Administrator' -PrincipalName 'Admin User' -AssignmentType 'Assigned'
        )
        $testEligible = @(
            New-TestSchedule -PrincipalId 'admin' -Role 'Exchange Administrator' -PrincipalName 'Admin User' -End ([datetime]::UtcNow.AddDays(20))
        )

        Mock Get-MgContext { New-TestContext -TenantId $testTenant -Scopes @('User.Read.All', 'AuditLog.Read.All', 'RoleManagement.Read.Directory', 'Application.Read.All', 'Policy.Read.All', 'Directory.Read.All') }
        Mock Connect-MgGraph { }
        Mock Get-MgUser { $testUsers }
        Mock Get-MgReportAuthenticationMethodUserRegistrationDetail { $testMfa }
        Mock Get-MgRoleManagementDirectoryRoleAssignmentSchedule { $testActive }
        Mock Get-MgRoleManagementDirectoryRoleEligibilitySchedule { $testEligible }
        Mock Get-MgRoleManagementDirectoryRoleDefinition { }
        Mock Get-MgApplication {
            [pscustomobject]@{
                Id = 'a'; AppId = 'app'; DisplayName = 'Old app'
                PasswordCredentials = @([pscustomobject]@{ DisplayName = 's'; StartDateTime = $null; EndDateTime = [datetime]::UtcNow.AddDays(-3) })
                KeyCredentials = @()
            }
        }
        Mock Get-MgServicePrincipal { }
        Mock Get-MgIdentityConditionalAccessPolicy { }
        Mock Invoke-MgGraphRequest { @{ value = @() } }
    }

    It 'writes into a new timestamped run folder inside the output path' {
        $result = Invoke-Report
        (Split-Path -Leaf $result.RunFolder) | Should -Match '^entra-security-report-\d{8}-\d{6}$'
        (Split-Path -Parent $result.RunFolder) | Should -BeLike "$TestDrive*"
        Test-Path (Join-Path $result.RunFolder 'summary.md') | Should -BeTrue
        $result.UnavailableChecks | Should -BeNullOrEmpty
    }

    It 'lists dormant accounts by last SUCCESSFUL sign-in and keeps unknown activity separate' {
        $result = Invoke-Report
        $rows = Import-Csv (Join-Path $result.RunFolder 'dormant-accounts.csv')
        ($rows | Where-Object { $_.Category -eq 'Stale' }).DisplayName | Should -Be 'Sprayed User'
        ($rows | Where-Object { $_.Category -eq 'NoSuccessfulSignInRecorded' }).DisplayName | Should -Be 'Never Signed In'
        $rows.DisplayName | Should -Not -Contain 'New Account'
        $rows.DisplayName | Should -Not -Contain 'Active User'
    }

    It 'counts privileged users once, not once per assignment' {
        $result = Invoke-Report
        $result.Results.'Distinct principals with an active Global Administrator assignment' | Should -Be 1
        $result.Results.'Distinct users holding a role (active or eligible) without MFA registration' | Should -Be 1
        $result.Results.'Role assignments, active' | Should -Be 2
    }

    It 'neutralises spreadsheet formulas in exported names' {
        $result = Invoke-Report
        (Get-Content (Join-Path $result.RunFolder 'guest-accounts.csv') -Raw) | Should -Match "'=Evil Guest"
        $result.Results.'Guest invitations still pending' | Should -Be 1
    }

    It 'reports a failed MFA check as Unavailable, never as zero' {
        Mock Get-MgReportAuthenticationMethodUserRegistrationDetail { throw 'Forbidden' }
        $result = Invoke-Report
        $result.Results.'Enabled users without MFA registration' | Should -Be 'Unavailable'
        $result.Results.'Administrators without MFA registration' | Should -Be 'Unavailable'
        $result.UnavailableChecks | Should -Contain 'MFA registration - Forbidden'
        Test-Path (Join-Path $result.RunFolder 'users-without-mfa.csv') | Should -BeFalse
        (Get-Content (Join-Path $result.RunFolder 'summary.md') -Raw) | Should -Match 'Enabled users without MFA registration \| Unavailable'
        # Other checks still ran.
        $result.Results.'Guest accounts' | Should -Be 1
    }

    It 'reports dormant accounts as Unavailable when sign-in activity needs a license that is missing' {
        Mock Get-MgUser { if ($Property -contains 'signInActivity') { throw 'Requires Microsoft Entra ID P1' } else { $testUsers } }
        $result = Invoke-Report
        $result.Results."Accounts with last successful sign-in older than 90 days" | Should -Be 'Unavailable'
        $result.Results.'Guest accounts' | Should -Be 1
    }

    It 'reports user-based checks as Unavailable when users cannot be loaded at all' {
        Mock Get-MgUser { throw 'Boom' }
        $result = Invoke-Report
        $result.Results.'Guest accounts' | Should -Be 'Unavailable'
        $result.Results."Accounts with last successful sign-in older than 90 days" | Should -Be 'Unavailable'
        $result.Results.'Credentials expired' | Should -Be 1
    }

    It 'reports eligible assignments as Unavailable when PIM licensing is missing' {
        Mock Get-MgRoleManagementDirectoryRoleEligibilitySchedule { throw 'not licensed' }
        $result = Invoke-Report
        $result.Results.'Role assignments, eligible' | Should -Be 'Unavailable'
        $result.Results.'Role assignments, active' | Should -Be 2
    }

    It 'keeps each run separate: a later run without findings does not inherit the earlier CSV' {
        $parent = Join-Path $TestDrive 'shared'
        $first = Invoke-Report -Parent $parent
        Test-Path (Join-Path $first.RunFolder 'users-without-mfa.csv') | Should -BeTrue

        $testMfa = @(New-TestMfaDetail -Id 'active' -Registered $true)
        Start-Sleep -Milliseconds 1100
        $second = Invoke-Report -Parent $parent
        $second.RunFolder | Should -Not -Be $first.RunFolder
        Test-Path (Join-Path $second.RunFolder 'users-without-mfa.csv') | Should -BeFalse
        $second.Results.'Enabled users without MFA registration' | Should -Be 0
    }

    It 'stops when the session belongs to a different tenant than the requested GUID' {
        { & $script:ReportScript -OutputPath $TestDrive -TenantId (New-TestGuid) 6>$null } | Should -Throw '*was requested*'
    }
}
