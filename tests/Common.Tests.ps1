BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    . (Join-Path $script:ScriptsPath 'lib/Common.ps1')
}

Describe 'ConvertTo-ScheduleRow' {
    It 'marks an assignment without end date as permanent' {
        $row = ConvertTo-ScheduleRow -Schedule (New-TestSchedule -PrincipalId 'p1' -Role 'User Administrator' -AssignmentType 'Assigned') -State Active -Now ([datetime]::UtcNow)
        $row.Permanent | Should -BeTrue
        $row.DaysToExpiry | Should -BeNullOrEmpty
        $row.Role | Should -Be 'User Administrator'
        $row.PrincipalType | Should -Be 'user'
    }

    It 'calculates days to expiry for a time-bound eligible assignment' {
        $now = [datetime]::UtcNow
        $row = ConvertTo-ScheduleRow -Schedule (New-TestSchedule -PrincipalId 'p1' -Role 'Helpdesk Administrator' -End $now.AddDays(10.5)) -State Eligible -Now $now
        $row.Permanent | Should -BeFalse
        $row.DaysToExpiry | Should -Be 10
        $row.AssignmentType | Should -Be 'Eligible'
    }

    It 'survives a principal that could not be expanded' {
        $schedule = New-TestSchedule -PrincipalId 'gone' -Role 'Reader'
        $schedule.Principal = $null
        $row = ConvertTo-ScheduleRow -Schedule $schedule -State Active -Now ([datetime]::UtcNow)
        $row.PrincipalType | Should -Be 'unknown'
        $row.Principal | Should -Be 'gone'
    }
}

Describe 'Export-ToolkitCsv' {
    It 'prefixes cells that a spreadsheet could run as a formula' {
        $path = Join-Path $TestDrive 'rows.csv'
        $rows = @([pscustomobject]@{ Name = '=HYPERLINK("http://example.invalid")'; Other = 'plain' }, [pscustomobject]@{ Name = '@cmd'; Other = '-1+1' })
        Export-ToolkitCsv -Rows $rows -Path $path | Should -BeTrue
        $content = Get-Content -LiteralPath $path -Raw
        $content | Should -Match "'=HYPERLINK"
        $content | Should -Match "'@cmd"
        $content | Should -Match "'-1\+1"
    }

    It 'writes nothing and returns false for an empty result' {
        $path = Join-Path $TestDrive 'empty.csv'
        Export-ToolkitCsv -Rows @() -Path $path | Should -BeFalse
        Test-Path $path | Should -BeFalse
    }
}

Describe 'Connect-ToolkitGraph' {
    BeforeEach {
        $testTenant = New-TestGuid
        Mock Connect-MgGraph { }
    }

    It 'reuses a session that has the scopes and belongs to the requested tenant GUID' {
        Mock Get-MgContext { New-TestContext -TenantId $testTenant -Scopes @('User.Read.All') }
        $null = Connect-ToolkitGraph -Scopes 'User.Read.All' -TenantId $testTenant.ToUpperInvariant()
        Should -Invoke Connect-MgGraph -Times 0
    }

    It 'does not reuse a session that belongs to another tenant' {
        $testOther = New-TestGuid
        $testState = @{ calls = 0 }
        Mock Get-MgContext {
            $testState.calls++
            if ($testState.calls -eq 1) { New-TestContext -TenantId $testOther -Scopes @('User.Read.All') } else { New-TestContext -TenantId $testTenant -Scopes @('User.Read.All') }
        }
        $null = Connect-ToolkitGraph -Scopes 'User.Read.All' -TenantId $testTenant
        Should -Invoke Connect-MgGraph -Times 1 -ParameterFilter { $TenantId -eq $testTenant }
    }

    It 'fails when the new session still belongs to a different tenant' {
        Mock Get-MgContext { New-TestContext -TenantId (New-TestGuid) -Scopes @('User.Read.All') }
        { Connect-ToolkitGraph -Scopes 'User.Read.All' -TenantId $testTenant } | Should -Throw '*was requested*'
    }

    It 'asks for a new sign-in when only a domain name is given, because it cannot be matched to the session' {
        Mock Get-MgContext { New-TestContext -Scopes @('User.Read.All') }
        $null = Connect-ToolkitGraph -Scopes 'User.Read.All' -TenantId 'contoso.onmicrosoft.com'
        Should -Invoke Connect-MgGraph -Times 1
    }

    It 'refuses an app-only session that lacks permissions' {
        Mock Get-MgContext { New-TestContext -Scopes @() -AuthType 'AppOnly' }
        { Connect-ToolkitGraph -Scopes 'User.Read.All' } | Should -Throw '*app-only*'
    }

    It 'refuses a non-delegated session when delegated access is required' {
        Mock Get-MgContext { New-TestContext -Scopes @('User.Read') -AuthType 'AppOnly' }
        { Connect-ToolkitGraph -Scopes 'User.Read' -DelegatedOnly } | Should -Throw '*delegated*'
    }
}

Describe 'Get-RoleScheduleRow' {
    BeforeEach {
        Mock Get-MgRoleManagementDirectoryRoleAssignmentSchedule { New-TestSchedule -PrincipalId 'p1' -Role 'Global Administrator' -AssignmentType 'Assigned' }
        Mock Get-MgRoleManagementDirectoryRoleEligibilitySchedule { throw 'tenant is not licensed for PIM' }
    }

    It 'warns and keeps the active rows when eligibility cannot be read' {
        $rows = @(Get-RoleScheduleRow -State All -WarningAction SilentlyContinue)
        $rows.Count | Should -Be 1
        $rows[0].State | Should -Be 'Active'
    }

    It 'throws when the caller asks to fail on eligibility errors' {
        { Get-RoleScheduleRow -State Eligible -FailOnEligibleError } | Should -Throw '*not licensed*'
    }
}

Describe 'Assert-ToolkitCommand' {
    It 'names the missing command' {
        { Assert-ToolkitCommand -Name 'Get-DefinitelyNotInstalledCommand' } | Should -Throw '*Get-DefinitelyNotInstalledCommand*'
    }
}
