#Requires -Version 7.2
#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Identity.SignIns

<#
.SYNOPSIS
    Exports Conditional Access policies to one JSON file each, for review and version control.

.DESCRIPTION
    Reads all Conditional Access policies (and optionally named locations) and writes them as stable,
    sorted JSON: keys are ordered alphabetically and lists of plain values are sorted, so a Git diff shows
    real policy changes only. File names are "<slug>__<first 8 characters of the id>.json", so renaming a
    policy changes the file name but never collides with another policy.

    The tenant is only read. Local files are written to the output folder. With -RemoveStale, JSON files of
    policies that no longer exist are deleted from that folder (supports -WhatIf and -Confirm).

    Required delegated Graph permission (read-only):
      Policy.Read.All

.PARAMETER OutputPath
    Target folder. Policies go to <OutputPath>/policies, named locations to <OutputPath>/named-locations.

.PARAMETER IncludeNamedLocations
    Also export named locations, which policies refer to by ID.

.PARAMETER RemoveStale
    Delete exported files that no longer match a policy (or named location) in the tenant.

.PARAMETER TenantId
    Optional tenant ID or verified domain, for example contoso.onmicrosoft.com.

.EXAMPLE
    ./Export-ConditionalAccessPolicies.ps1 -OutputPath ./ca-export -IncludeNamedLocations

.EXAMPLE
    ./Export-ConditionalAccessPolicies.ps1 -OutputPath ./ca-export -RemoveStale -WhatIf

    Shows which old files would be removed.

.OUTPUTS
    One object per written file with the policy name, state and file path.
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

function Write-StableJson {
    param([Parameter(Mandatory)]$Item, [Parameter(Mandatory)][string]$Path)

    $options = [System.Text.Json.JsonSerializerOptions]::new()
    $options.WriteIndented = $true
    $options.Encoder = [System.Text.Encodings.Web.JavaScriptEncoder]::UnsafeRelaxedJsonEscaping

    $node = [System.Text.Json.Nodes.JsonNode]::Parse($Item.ToJsonString())
    $json = (ConvertTo-StableNode -Node $node).ToJsonString($options)
    [System.IO.File]::WriteAllText($Path, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}

function Export-Collection {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Items,
        [Parameter(Mandatory)][string]$Folder,
        [switch]$RemoveStale
    )

    New-Item -ItemType Directory -Path $Folder -Force -WhatIf:$false | Out-Null
    $written = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($item in $Items) {
        $fileName = Get-FileSlug -Name ([string]$item.DisplayName) -Id ([string]$item.Id)
        $path = Join-Path $Folder $fileName
        Write-StableJson -Item $item -Path $path
        $null = $written.Add($fileName)

        [pscustomobject][ordered]@{
            Name  = $item.DisplayName
            State = Get-OptionalProperty $item 'State'
            File  = $path
        }
    }

    if ($RemoveStale) {
        foreach ($file in Get-ChildItem -LiteralPath $Folder -Filter '*.json' -File) {
            if ($written.Contains($file.Name)) { continue }
            if ($PSCmdlet.ShouldProcess($file.FullName, 'Remove exported file that no longer exists in the tenant')) {
                Remove-Item -LiteralPath $file.FullName -WhatIf:$false -Confirm:$false
            }
        }
    }
}

$null = Connect-ToolkitGraph -Scopes @('Policy.Read.All') -TenantId $TenantId

$OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
New-Item -ItemType Directory -Path $OutputPath -Force -WhatIf:$false | Out-Null

$policies = @(Get-MgIdentityConditionalAccessPolicy -All)
Export-Collection -Items $policies -Folder (Join-Path $OutputPath 'policies') -RemoveStale:$RemoveStale
Write-Information -InformationAction Continue "Exported $($policies.Count) Conditional Access policies to $(Join-Path $OutputPath 'policies')"

if ($IncludeNamedLocations) {
    $locations = @(Get-MgIdentityConditionalAccessNamedLocation -All)
    Export-Collection -Items $locations -Folder (Join-Path $OutputPath 'named-locations') -RemoveStale:$RemoveStale
    Write-Information -InformationAction Continue "Exported $($locations.Count) named locations to $(Join-Path $OutputPath 'named-locations')"
}
