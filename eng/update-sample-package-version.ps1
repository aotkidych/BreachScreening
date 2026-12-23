[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$Tag,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$projectPath = Join-Path $repoRoot 'samples\BreachScreening.Password.AspNetCore.Identity.Mvc\BreachScreening.Password.AspNetCore.Identity.Mvc.csproj'

if ([string]::IsNullOrWhiteSpace($Tag)) {
    $tags = @(& git -C $repoRoot tag --points-at HEAD)
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not read git tags for HEAD.'
    }

    $versionTags = @($tags | Where-Object { $_ -match '^v\d+\.\d+\.\d+' })
    if ($versionTags.Count -eq 0) {
        throw "No v* tag found on HEAD. Create a tag first or pass -Tag 'v1.0.0'."
    }

    if ($versionTags.Count -gt 1) {
        throw "Multiple v* tags found on HEAD ($($versionTags -join ', ')). Pass -Tag explicitly."
    }

    $Tag = $versionTags[0]
}

if (-not $Tag.StartsWith('v')) {
    throw "Tag '$Tag' must start with 'v' (for example v1.0.0 or v1.0.0-preview.2)."
}

$version = $Tag.Substring(1)
if ($version -notmatch '^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$') {
    throw "Tag '$Tag' is not a valid SemVer version with a leading 'v'."
}

if (-not (Test-Path -LiteralPath $projectPath)) {
    throw "Sample project not found: $projectPath"
}

$bytes = [System.IO.File]::ReadAllBytes($projectPath)
$hasBom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
$text = [System.IO.File]::ReadAllText($projectPath)
$pattern = '<BreachScreeningPackageVersion>([^<]+)</BreachScreeningPackageVersion>'
$match = [System.Text.RegularExpressions.Regex]::Match($text, $pattern)
if (-not $match.Success) {
    throw 'Could not find <BreachScreeningPackageVersion> in the sample project.'
}

$currentVersion = $match.Groups[1].Value
if ($currentVersion -eq $version) {
    Write-Host "Sample package version is already $version."
    return
}

$updatedText = $text.Replace(
    "<BreachScreeningPackageVersion>$currentVersion</BreachScreeningPackageVersion>",
    "<BreachScreeningPackageVersion>$version</BreachScreeningPackageVersion>")

if ($DryRun -or -not $PSCmdlet.ShouldProcess($projectPath, "Update BreachScreeningPackageVersion from $currentVersion to $version")) {
    Write-Host "Would update sample package version: $currentVersion -> $version"
    return
}

$encoding = New-Object System.Text.UTF8Encoding($hasBom)
[System.IO.File]::WriteAllText($projectPath, $updatedText, $encoding)
Write-Host "Updated sample package version: $currentVersion -> $version"
