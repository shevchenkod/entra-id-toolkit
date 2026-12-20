BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:ActivationScript = Join-Path $script:ScriptsPath 'Request-PimRoleActivation.ps1'
    $script:ReportScript = Join-Path $script:ScriptsPath 'Get-PimEligibilityReport.ps1'
}

Describe 'Request-PimRoleActivation.ps1' {
    BeforeEach {
        $testTenant = New-TestGuid
        $testState = @{ connected = $false }
        Mock Get-MgContext {
            if ($testState.connected) {
                New-TestContext -TenantId $testTenant -Scopes @('User.Read', 'RoleEligibilitySchedule.Read.Directory', 'RoleAssignmentSchedule.ReadWrite.Directory')
            }
            else {
                New-TestContext -TenantId $testTenant -Scopes @()
            }
        }
        Mock Connect-MgGraph { $testState.connected = $true }
        Mock Invoke-MgGraphRequest { @{ id = 'me-id'; userPrincipalName = 'tester@contoso.onmicrosoft.com' } }
        Mock Invoke-MgFilterRoleManagementDirectoryRoleEligibilityScheduleByCurrentUser {
            [pscustomobject]@{
                RoleDefinitionId = 'def-user-admin'; DirectoryScopeId = '/'
                RoleDefinition = [pscustomobject]@{ DisplayName = 'User Administrator' }
                ScheduleInfo = $null
            }
        }
        Mock Invoke-MgFilterRoleManagementDirectoryRoleAssignmentScheduleInstanceByCurrentUser { @() }
        Mock New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest { [pscustomobject]@{ Id = 'request-1'; Status = 'Provisioned' } }
    }

    It 'asks for User.Read together with the PIM scopes' {
        $null = & $script:ActivationScript -RoleName 'User Administrator' -Justification 'Reset a locked account' 6>$null
        Should -Invoke Connect-MgGraph -Times 1 -ParameterFilter {
            ($Scopes -contains 'User.Read') -and ($Scopes -contains 'RoleAssignmentSchedule.ReadWrite.Directory')
        }
    }

    It 'sends a selfActivate request with the requested duration' {
        $result = & $script:ActivationScript -RoleName 'user administrator' -Justification 'Reset a locked account' -DurationMinutes 90 -TicketSystem 'Desk' -TicketNumber 'INC-1' 6>$null
        $result.Status | Should -Be 'Provisioned'
        # With the SDK installed the hashtable is converted to the SDK model (properties, TimeSpan duration);
        # without it the hashtable is passed through. The filter accepts both.
        Should -Invoke New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest -Times 1 -ParameterFilter {
            $duration = $BodyParameter.ScheduleInfo.Expiration.Duration
            $span = if ($duration -is [timespan]) { $duration } else { [System.Xml.XmlConvert]::ToTimeSpan([string]$duration) }
            $BodyParameter.Action -eq 'selfActivate' -and
            $BodyParameter.PrincipalId -eq 'me-id' -and
            $BodyParameter.RoleDefinitionId -eq 'def-user-admin' -and
            $span.TotalMinutes -eq 90 -and
            $BodyParameter.TicketInfo.TicketNumber -eq 'INC-1'
        }
    }

    It 'sends nothing under -WhatIf' {
        $null = & $script:ActivationScript -RoleName 'User Administrator' -Justification 'Reset a locked account' -WhatIf *>$null
        Should -Invoke New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest -Times 0
    }

    It 'lists the eligible roles when the requested one is not available' {
        { & $script:ActivationScript -RoleName 'Global Administrator' -Justification 'Not eligible for this' } | Should -Throw '*Eligible roles: User Administrator*'
        Should -Invoke New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest -Times 0
    }

    It 'does not activate a role that is already active' {
        Mock Invoke-MgFilterRoleManagementDirectoryRoleAssignmentScheduleInstanceByCurrentUser {
            [pscustomobject]@{ RoleDefinitionId = 'def-user-admin'; DirectoryScopeId = '/'; AssignmentType = 'Activated' }
        }
        $null = & $script:ActivationScript -RoleName 'User Administrator' -Justification 'Reset a locked account' -WarningAction SilentlyContinue 6>$null
        Should -Invoke New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest -Times 0
    }

    It 'requires ticket number and ticket system together' {
        { & $script:ActivationScript -RoleName 'User Administrator' -Justification 'Reset a locked account' -TicketNumber 'INC-1' } | Should -Throw '*together*'
    }

    It 'rejects a justification that is too short' {
        { & $script:ActivationScript -RoleName 'User Administrator' -Justification 'short' } | Should -Throw
    }
}

Describe 'Get-PimEligibilityReport.ps1' {
    BeforeEach {
        $testTenant = New-TestGuid
        Mock Get-MgContext { New-TestContext -TenantId $testTenant -Scopes @('RoleManagement.Read.Directory', 'Directory.Read.All') }
        Mock Connect-MgGraph { }
        Mock Get-MgRoleManagementDirectoryRoleAssignmentSchedule {
            New-TestSchedule -PrincipalId 'p1' -Role 'Global Administrator' -PrincipalName 'Permanent Admin' -AssignmentType 'Assigned'
        }
        Mock Get-MgRoleManagementDirectoryRoleEligibilitySchedule {
            New-TestSchedule -PrincipalId 'p2' -Role 'Exchange Administrator' -PrincipalName 'Soon Expiring' -End ([datetime]::UtcNow.AddDays(10))
            New-TestSchedule -PrincipalId 'p3' -Role 'Exchange Administrator' -PrincipalName 'Later' -End ([datetime]::UtcNow.AddDays(200))
        }
    }

    It 'returns active and eligible rows' {
        $rows = @(& $script:ReportScript 6>$null)
        $rows.Count | Should -Be 3
    }

    It 'filters by state and role name wildcard' {
        $rows = @(& $script:ReportScript -State Eligible -RoleName 'Exchange*' 6>$null)
        $rows.Count | Should -Be 2
        $rows.State | Should -Not -Contain 'Active'
    }

    It 'shows only assignments that expire within the window' {
        $rows = @(& $script:ReportScript -ExpiringWithinDays 30 6>$null)
        $rows.Count | Should -Be 1
        $rows[0].Principal | Should -Be 'Soon Expiring'
    }

    It 'writes a CSV when asked' {
        $path = Join-Path $TestDrive 'pim.csv'
        $null = & $script:ReportScript -OutputPath $path 6>$null
        (Import-Csv $path).Count | Should -Be 3
    }
}
