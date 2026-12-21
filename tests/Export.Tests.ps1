BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    $script:ExportScript = Join-Path $script:ScriptsPath 'Export-ConditionalAccessPolicies.ps1'
    $script:Supported = $PSVersionTable.PSVersion -ge [version]'7.4'
}

Describe 'Export-ConditionalAccessPolicies.ps1' -Skip:(-not ($PSVersionTable.PSVersion -ge [version]'7.4')) {
    BeforeEach {
        $testTenant = New-TestGuid
        $testOut = Join-Path $TestDrive ('export-' + [guid]::NewGuid().ToString('N'))
        $testPolicies = @(
            New-TestPolicy -Id 'aaaaaaaa1' -Name 'CA001 Block legacy' -Body @{
                id = 'aaaaaaaa1'; displayName = 'CA001 Block legacy'; state = 'enabled'
                conditions = @{ users = @{ includeUsers = @('All'); excludeUsers = @('zzz', 'aaa') }; clientAppTypes = @('other', 'exchangeActiveSync') }
                modifiedDateTime = '2026-01-02T03:04:05.1234567Z'
            }
            New-TestPolicy -Id 'bbbbbbbb2' -Name 'CA002 Admin MFA' -Body @{ id = 'bbbbbbbb2'; displayName = 'CA002 Admin MFA'; state = 'disabled' }
        )
        Mock Get-MgContext { New-TestContext -TenantId $testTenant -Scopes @('Policy.Read.All') }
        Mock Connect-MgGraph { }
        Mock Get-MgIdentityConditionalAccessPolicy { $testPolicies }
        Mock Get-MgIdentityConditionalAccessNamedLocation { }
    }

    It 'writes one stable, sorted JSON file per policy' {
        $null = & $script:ExportScript -OutputPath $testOut 6>$null
        $file = Get-ChildItem (Join-Path $testOut 'policies') -Filter 'ca001-*.json'
        $file | Should -HaveCount 1
        $json = Get-Content $file.FullName -Raw
        $json.IndexOf('"clientAppTypes"') | Should -BeLessThan $json.IndexOf('"users"')
        $json.IndexOf('"aaa"') | Should -BeLessThan $json.IndexOf('"zzz"')
        $json | Should -Match '2026-01-02T03:04:05.1234567Z'
    }

    It 'produces identical output on a second run' {
        $null = & $script:ExportScript -OutputPath $testOut 6>$null
        $first = Get-ChildItem (Join-Path $testOut 'policies') -Filter '*.json' | Sort-Object Name | ForEach-Object { (Get-FileHash $_.FullName).Hash }
        $null = & $script:ExportScript -OutputPath $testOut 6>$null
        $second = Get-ChildItem (Join-Path $testOut 'policies') -Filter '*.json' | Sort-Object Name | ForEach-Object { (Get-FileHash $_.FullName).Hash }
        $second | Should -Be $first
    }

    It 'creates and changes nothing under -WhatIf' {
        $null = & $script:ExportScript -OutputPath $testOut -IncludeNamedLocations -WhatIf *>$null
        Test-Path $testOut | Should -BeFalse
    }

    It 'removes only files its own earlier run exported' {
        $null = & $script:ExportScript -OutputPath $testOut 6>$null
        $folder = Join-Path $testOut 'policies'
        Set-Content -LiteralPath (Join-Path $folder 'my-notes.json') -Value '{}'

        $testPolicies = @($testPolicies[0])
        $null = & $script:ExportScript -OutputPath $testOut -RemoveStale 6>$null

        (Get-ChildItem $folder -Filter 'ca002-*.json') | Should -BeNullOrEmpty
        Test-Path (Join-Path $folder 'my-notes.json') | Should -BeTrue
        (Get-ChildItem $folder -Filter 'ca001-*.json') | Should -HaveCount 1
    }

    It 'deletes nothing without a manifest from an earlier run' {
        $folder = Join-Path $testOut 'policies'
        New-Item -ItemType Directory -Path $folder | Out-Null
        Set-Content -LiteralPath (Join-Path $folder 'unrelated__12345678.json') -Value '{}'
        $null = & $script:ExportScript -OutputPath $testOut -RemoveStale 6>$null
        Test-Path (Join-Path $folder 'unrelated__12345678.json') | Should -BeTrue
    }

    It 'keeps stale files under -RemoveStale -WhatIf' {
        $null = & $script:ExportScript -OutputPath $testOut 6>$null
        $testPolicies = @($testPolicies[0])
        $null = & $script:ExportScript -OutputPath $testOut -RemoveStale -WhatIf *>$null
        (Get-ChildItem (Join-Path $testOut 'policies') -Filter 'ca002-*.json') | Should -HaveCount 1
    }

    It 'refuses a folder that holds an export of another tenant and deletes nothing' {
        $null = & $script:ExportScript -OutputPath $testOut 6>$null
        $folder = Join-Path $testOut 'policies'
        $before = @(Get-ChildItem $folder -Filter '*.json' -Force).Name

        $testTenant = New-TestGuid
        $testPolicies = @()
        { & $script:ExportScript -OutputPath $testOut -RemoveStale 6>$null } | Should -Throw '*another tenant*'
        { & $script:ExportScript -OutputPath $testOut 6>$null } | Should -Throw '*another tenant*'
        @(Get-ChildItem $folder -Filter '*.json' -Force).Name | Should -Be $before
    }

    It 'skips -RemoveStale when an old manifest records no tenant' {
        $null = & $script:ExportScript -OutputPath $testOut 6>$null
        $folder = Join-Path $testOut 'policies'
        $manifestPath = Join-Path $folder '.entra-toolkit-manifest.json'
        $old = Get-Content $manifestPath -Raw | ConvertFrom-Json
        @{ files = @($old.files) } | ConvertTo-Json | Set-Content $manifestPath

        $testPolicies = @($testPolicies[0])
        $null = & $script:ExportScript -OutputPath $testOut -RemoveStale -WarningAction SilentlyContinue 6>$null
        (Get-ChildItem $folder -Filter 'ca002-*.json') | Should -HaveCount 1
        (Get-Content $manifestPath -Raw | ConvertFrom-Json).tenantId | Should -Be $testTenant
    }

    It 'does not adopt the files of an old manifest without a tenant, so a later -RemoveStale never deletes them' {
        $null = & $script:ExportScript -OutputPath $testOut 6>$null
        $folder = Join-Path $testOut 'policies'
        $manifestPath = Join-Path $folder '.entra-toolkit-manifest.json'
        $old = Get-Content $manifestPath -Raw | ConvertFrom-Json
        @{ files = @($old.files) } | ConvertTo-Json | Set-Content $manifestPath

        # First run (current tenant) writes only ca001; ca002 stays on disk but must not become "owned".
        $testPolicies = @($testPolicies[0])
        $warnings = $null
        $null = & $script:ExportScript -OutputPath $testOut -RemoveStale -WarningVariable warnings -WarningAction SilentlyContinue 6>$null
        ($warnings -join ' ') | Should -Match 'does not record a tenant'
        $manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
        $manifest.tenantId | Should -Be $testTenant
        $manifest.files | Should -HaveCount 1
        $manifest.files[0] | Should -BeLike 'ca001-*.json'

        # Second run now has a tenant in the manifest, so -RemoveStale is allowed, but ca002 was never adopted.
        $null = & $script:ExportScript -OutputPath $testOut -RemoveStale 6>$null
        (Get-ChildItem $folder -Filter 'ca002-*.json') | Should -HaveCount 1
        (Get-ChildItem $folder -Filter 'ca001-*.json') | Should -HaveCount 1
    }
}

Describe 'Get-NextManifestFile' -Skip:(-not ($PSVersionTable.PSVersion -ge [version]'7.4')) {
    BeforeAll {
        Import-ScriptFunction -Path $script:ExportScript -Name 'Get-NextManifestFile'
    }

    It 'does not take ownership of a file whose write was skipped' {
        # "unrelated.json" exists on disk, is the name of a current policy, but the overwrite was declined.
        $next = Get-NextManifestFile -Previous @('ours.json') -Written @('new.json') -Removed @()
        $next | Should -Contain 'ours.json'
        $next | Should -Contain 'new.json'
        $next | Should -Not -Contain 'unrelated.json'
    }

    It 'drops files that were removed' {
        Get-NextManifestFile -Previous @('a.json', 'b.json') -Written @() -Removed @('a.json') | Should -Be @('b.json')
    }

    It 'handles empty input' {
        @(Get-NextManifestFile).Count | Should -Be 0
    }
}
