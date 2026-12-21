BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:DemoScript = Join-Path $script:RepoRoot 'examples/Invoke-DemoReport.ps1'

    $script:StandInNames = @(
        'Connect-MgGraph', 'Get-MgContext', 'Get-MgUser', 'Get-MgReportAuthenticationMethodUserRegistrationDetail',
        'Get-MgRoleManagementDirectoryRoleAssignmentSchedule', 'Get-MgRoleManagementDirectoryRoleEligibilitySchedule',
        'Get-MgRoleManagementDirectoryRoleDefinition', 'Get-MgApplication', 'Get-MgServicePrincipal',
        'Get-MgIdentityConditionalAccessPolicy', 'Invoke-MgGraphRequest'
    )

    function Get-DemoLeaks {
        # Everything the demo could leave behind: its own helper functions, global variables, and a changed
        # definition of any Graph command (the real cmdlet, or a test stub when the SDK is not installed).
        [pscustomobject]@{
            DemoFunctions   = @(Get-Command -CommandType Function -Name 'New-Demo*' -ErrorAction SilentlyContinue)
            GlobalVariables = @(Get-Variable -Scope Global -Name 'demo*' -ErrorAction SilentlyContinue)
            Graph           = @($script:StandInNames | ForEach-Object {
                    $command = Get-Command -Name $_ -ErrorAction SilentlyContinue | Select-Object -First 1
                    '{0}|{1}|{2}' -f $_, $command.CommandType, $(if ($command.ScriptBlock) { $command.ScriptBlock.GetHashCode() } else { $command.Source })
                })
        }
    }
}

Describe 'examples/Invoke-DemoReport.ps1' {
    It 'leaves no stand-in functions or demo variables in the session after a successful run' {
        $before = Get-DemoLeaks
        $out = Join-Path $TestDrive 'demo-ok'

        $result = & $script:DemoScript -OutputPath $out 6>$null 3>$null
        $result.UnavailableChecks | Should -BeNullOrEmpty
        Test-Path (Join-Path $result.RunFolder 'summary.md') | Should -BeTrue

        $after = Get-DemoLeaks
        $after.DemoFunctions | Should -HaveCount 0
        $after.GlobalVariables | Should -HaveCount 0
        $after.Graph | Should -Be $before.Graph
        foreach ($name in $script:StandInNames) {
            # A function with this name may exist only if it was there before (the test stubs), never the demo's.
            $now = Get-Command -Name $name -CommandType Function -ErrorAction SilentlyContinue
            if ($now) { "$($now.ScriptBlock)" | Should -Not -Match 'demo(Users|Mfa|Active|Eligible|Apps|Policies)' }
        }
    }

    It 'leaves no stand-in functions or demo variables in the session when the report fails' {
        $before = Get-DemoLeaks
        $blocker = Join-Path $TestDrive 'not-a-folder'
        Set-Content -LiteralPath $blocker -Value 'x'

        { & $script:DemoScript -OutputPath (Join-Path $blocker 'child') 6>$null 3>$null } | Should -Throw

        $after = Get-DemoLeaks
        $after.DemoFunctions | Should -HaveCount 0
        $after.GlobalVariables | Should -HaveCount 0
        $after.Graph | Should -Be $before.Graph
    }

    It 'refuses to be dot-sourced, which would leave the stand-ins in the caller session' {
        { . $script:DemoScript -OutputPath (Join-Path $TestDrive 'demo-dot') } | Should -Throw '*do not dot-source*'
        (Get-DemoLeaks).DemoFunctions | Should -HaveCount 0
    }
}
