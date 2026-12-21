#Requires -Version 7.4

<#
.SYNOPSIS
    Exports Conditional Access policies to one JSON file each, for review and version control.

.DESCRIPTION
    Reads all Conditional Access policies (and optionally named locations) and writes them as stable,
    sorted JSON: keys are ordered alphabetically and lists of plain values are sorted, so a Git diff shows
    real policy changes only. File names are "<slug>__<first 8 characters of the id>.json", so renaming a
    policy changes the file name but never collides with another policy.

    The tenant is only read. Every local write (folders, JSON files, the manifest, deletions) goes through
    ShouldProcess, so -WhatIf creates and changes nothing.

    Each folder gets a small manifest file (.entra-toolkit-manifest.json) that lists the files this script
    wrote and the tenant ID it belongs to. -RemoveStale deletes only files that an earlier run of this script
    wrote and that no longer match a policy. Other files in the folder are never touched. A folder that holds
    an export of another tenant is refused, so use one output folder per tenant.

    IMPORTANT: the output contains tenant identifiers, group and user IDs, exclusions and named locations
    (corporate IP ranges). Keep it in a private repository or a private location, never in a public one.

    Requires PowerShell 7.4 or newer (uses System.Text.Json node APIs from .NET 8).

    Required delegated Graph permission (read-only):
      Policy.Read.All

.PARAMETER OutputPath
    Target folder. Policies go to <OutputPath>/policies, named locations to <OutputPath>/named-locations.

.PARAMETER IncludeNamedLocations
    Also export named locations, which policies refer to by ID.

.PARAMETER RemoveStale
    Delete files listed in the previous run's manifest that no longer match a policy (or named location).

.PARAMETER TenantId
    Optional tenant ID (GUID) or verified domain, for example contoso.onmicrosoft.com.

.EXAMPLE
    ./Export-ConditionalAccessPolicies.ps1 -OutputPath ./ca-export -IncludeNamedLocations

.EXAMPLE
    ./Export-ConditionalAccessPolicies.ps1 -OutputPath ./ca-export -RemoveStale -WhatIf

    Shows which files would be written and which old files would be removed, without touching the disk.

.OUTPUTS
    One object per policy or named location with its name, state, file path and whether it was written.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath,

    [switch]$IncludeNamedLocations,

    [switch]$RemoveStale,

    [ValidatePattern('^[0-9A-Za-z][0-9A-Za-z.\-]*$')]
    [string]$TenantId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'lib/Common.ps1')

$script:ManifestName = '.entra-toolkit-manifest.json'

function ConvertTo-StableNode {
    # Recursively orders object keys and sorts arrays of plain strings (ordinal), so output is deterministic.
    # Works on System.Text.Json nodes so dates and numbers are copied exactly as the API returned them.
    param([AllowNull()][System.Text.Json.Nodes.JsonNode]$Node)

    if ($null -eq $Node) { return $null }

    if ($Node -is [System.Text.Json.Nodes.JsonObject]) {
        $keys = [string[]]@($Node | ForEach-Object { $_.Key })
        [array]::Sort($keys, [System.StringComparer]::Ordinal)
        $result = [System.Text.Json.Nodes.JsonObject]::new()
        foreach ($key in $keys) {
            [System.Text.Json.Nodes.JsonNode]$child = ConvertTo-StableNode -Node $Node[$key]
            $result.Add($key, $child)
        }
        return , $result
    }

    if ($Node -is [System.Text.Json.Nodes.JsonArray]) {
        $children = @($Node | ForEach-Object { ConvertTo-StableNode -Node $_ })
        $allStrings = $children.Count -gt 0
        foreach ($child in $children) {
            if ($child -isnot [System.Text.Json.Nodes.JsonValue] -or $child.GetValueKind() -ne [System.Text.Json.JsonValueKind]::String) { $allStrings = $false }
        }
        if ($allStrings) {
            $texts = [string[]]@($children | ForEach-Object { $_.GetValue[string]() })
            [array]::Sort($texts, [System.StringComparer]::Ordinal)
            $children = @($texts | ForEach-Object { [System.Text.Json.Nodes.JsonValue]::Create($_) })
        }
        $result = [System.Text.Json.Nodes.JsonArray]::new()
        foreach ($child in $children) { $result.Add([System.Text.Json.Nodes.JsonNode]$child) }
        return , $result
    }

    return $Node.DeepClone()
}

function Get-FileSlug {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Id)

    $slug = ($Name.ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-')
    if ($slug.Length -gt 60) { $slug = $slug.Substring(0, 60).Trim('-') }
    if (-not $slug) { $slug = 'unnamed' }
    $shortId = ($Id -replace '[^0-9a-zA-Z]', '')
    $shortId = $shortId.Substring(0, [math]::Min(8, $shortId.Length))
    return "${slug}__$shortId.json"
}

function ConvertTo-StableJson {
    param([Parameter(Mandatory)]$Item)

    $options = [System.Text.Json.JsonSerializerOptions]::new()
    $options.WriteIndented = $true
    $options.Encoder = [System.Text.Encodings.Web.JavaScriptEncoder]::UnsafeRelaxedJsonEscaping

    $node = [System.Text.Json.Nodes.JsonNode]::Parse($Item.ToJsonString())
    return ((ConvertTo-StableNode -Node $node).ToJsonString($options)) + "`n"
}

function Get-PreviousManifest {
    param([Parameter(Mandatory)][string]$Folder)

    $result = [pscustomobject]@{ Exists = $false; Files = @(); TenantId = $null }
    $path = Join-Path $Folder $script:ManifestName
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $result }
    try {
        $manifest = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        $result.Exists = $true
        $result.Files = @($manifest.files | Where-Object { $_ })
        $result.TenantId = Get-OptionalProperty $manifest 'tenantId'
    }
    catch {
        Write-Warning "Ignoring unreadable manifest ${path}: $($_.Exception.Message)"
    }
    return $result
}

function Get-NextManifestFile {
    # Files this tool owns after a run: files it listed before that still exist and were not removed, plus
    # files it actually wrote now. A file whose write was skipped (declined prompt, -WhatIf) is never added,
    # so a file that was not ours cannot become eligible for -RemoveStale.
    param(
        [AllowEmptyCollection()][string[]]$Previous = @(),
        [AllowEmptyCollection()][string[]]$Written = @(),
        [AllowEmptyCollection()][string[]]$Removed = @()
    )

    return @(@($Previous) + @($Written) | Where-Object { $_ -and ($_ -notin $Removed) } | Sort-Object -Unique)
}

function Export-Collection {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Items,
        [Parameter(Mandatory)][string]$Folder,
        [Parameter(Mandatory)][string]$TenantGuid,
        [switch]$RemoveStale
    )

    $manifest = Get-PreviousManifest -Folder $Folder
    if ($manifest.TenantId -and ([string]$manifest.TenantId -ne $TenantGuid)) {
        throw "Folder '$Folder' holds an export from another tenant ($($manifest.TenantId)). Use a separate output folder for each tenant."
    }
    $allowRemove = [bool]$RemoveStale
    $adoptPrevious = $true
    if ($manifest.Exists -and -not $manifest.TenantId) {
        # An old manifest without a tenant could belong to any tenant. Do not adopt its files: only files this
        # run writes become owned by the current tenant, and nothing is deleted.
        $adoptPrevious = $false
        if ($allowRemove) {
            Write-Warning "The manifest in '$Folder' does not record a tenant, so -RemoveStale is skipped and its files are not adopted. Files written by this run are recorded for tenant $TenantGuid."
        }
        $allowRemove = $false
    }

    $current = [System.Collections.Generic.List[string]]::new()
    $written = [System.Collections.Generic.List[string]]::new()
    $utf8 = [System.Text.UTF8Encoding]::new($false)

    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) {
        if ($PSCmdlet.ShouldProcess($Folder, 'Create folder')) {
            New-Item -ItemType Directory -Path $Folder -Force | Out-Null
        }
    }

    foreach ($item in $Items) {
        $fileName = Get-FileSlug -Name ([string]$item.DisplayName) -Id ([string]$item.Id)
        $path = Join-Path $Folder $fileName
        $current.Add($fileName)
        $done = $false
        if ($PSCmdlet.ShouldProcess($path, 'Write JSON file')) {
            [System.IO.File]::WriteAllText($path, (ConvertTo-StableJson -Item $item), $utf8)
            $written.Add($fileName)
            $done = $true
        }

        [pscustomobject][ordered]@{
            Name    = $item.DisplayName
            State   = Get-OptionalProperty $item 'State'
            File    = $path
            Written = $done
        }
    }

    $removed = [System.Collections.Generic.List[string]]::new()
    if ($allowRemove) {
        foreach ($name in $manifest.Files) {
            if ($current.Contains($name)) { continue }
            if ($name -ne [System.IO.Path]::GetFileName($name) -or $name -notlike '*.json') { continue }
            $stale = Join-Path $Folder $name
            if (-not (Test-Path -LiteralPath $stale -PathType Leaf)) { continue }
            if ($PSCmdlet.ShouldProcess($stale, 'Remove file exported earlier that no longer exists in the tenant')) {
                Remove-Item -LiteralPath $stale
                $removed.Add($name)
            }
        }
    }

    $stillThere = if ($adoptPrevious) {
        @($manifest.Files | Where-Object { Test-Path -LiteralPath (Join-Path $Folder $_) -PathType Leaf })
    }
    else { @() }
    $files = Get-NextManifestFile -Previous $stillThere -Written $written.ToArray() -Removed $removed.ToArray()
    $manifestPath = Join-Path $Folder $script:ManifestName
    if ($PSCmdlet.ShouldProcess($manifestPath, 'Write manifest of exported files')) {
        $content = [ordered]@{ tenantId = $TenantGuid; files = @($files) } | ConvertTo-Json
        [System.IO.File]::WriteAllText($manifestPath, $content + "`n", $utf8)
    }
}

Assert-ToolkitCommand -Name 'Connect-MgGraph', 'Get-MgContext', 'Get-MgIdentityConditionalAccessPolicy', 'Get-MgIdentityConditionalAccessNamedLocation'
$context = Connect-ToolkitGraph -Scopes @('Policy.Read.All') -TenantId $TenantId
$tenantGuid = [string]$context.TenantId

$OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)

$policies = @(Get-MgIdentityConditionalAccessPolicy -All)
Export-Collection -Items $policies -Folder (Join-Path $OutputPath 'policies') -TenantGuid $tenantGuid -RemoveStale:$RemoveStale
Write-Information -InformationAction Continue "Processed $($policies.Count) Conditional Access policies for $(Join-Path $OutputPath 'policies')"

if ($IncludeNamedLocations) {
    $locations = @(Get-MgIdentityConditionalAccessNamedLocation -All)
    Export-Collection -Items $locations -Folder (Join-Path $OutputPath 'named-locations') -TenantGuid $tenantGuid -RemoveStale:$RemoveStale
    Write-Information -InformationAction Continue "Processed $($locations.Count) named locations for $(Join-Path $OutputPath 'named-locations')"
}

Write-Information -InformationAction Continue 'Reminder: this export contains tenant identifiers, exclusions and IP ranges. Store it privately.'
