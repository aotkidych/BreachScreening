[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot

function Assert-ExitCode {
    param([string]$Step)
    if ($LASTEXITCODE -ne 0) {
        throw "$Step failed with exit code $LASTEXITCODE."
    }
}

function Test-HasVulnerabilities {
    param([Parameter(Mandatory)]$Node)
    if ($null -eq $Node) {
        return $false
    }

    if ($Node -is [System.Management.Automation.PSCustomObject]) {
        $vulnerabilitiesProperty = $Node.PSObject.Properties['vulnerabilities']
        if ($null -ne $vulnerabilitiesProperty) {
            $vulnerabilities = $vulnerabilitiesProperty.Value
            if ($null -ne $vulnerabilities -and @($vulnerabilities).Count -gt 0) {
                return $true
            }
        }

        foreach ($property in $Node.PSObject.Properties) {
            if (Test-HasVulnerabilities $property.Value) {
                return $true
            }
        }

        return $false
    }

    if ($Node -is [System.Collections.IEnumerable] -and $Node -isnot [string]) {
        foreach ($item in $Node) {
            if (Test-HasVulnerabilities $item) {
                return $true
            }
        }
    }

    return $false
}

try {
    dotnet restore BreachScreening.slnx
    Assert-ExitCode 'Restore'

    dotnet build BreachScreening.slnx --configuration Release --no-restore
    Assert-ExitCode 'Build'

    $coverageOutput = Join-Path $repoRoot 'artifacts\coverage'
    if (Test-Path $coverageOutput) {
        Remove-Item $coverageOutput -Recurse -Force
    }

    dotnet test BreachScreening.slnx --configuration Release --no-build --collect:"XPlat Code Coverage" --results-directory $coverageOutput
    Assert-ExitCode 'Test'

    & (Join-Path $PSScriptRoot 'check-coverage.ps1') -CoveragePath $coverageOutput
    Assert-ExitCode 'Coverage check'

    $trimOutput = Join-Path ([System.IO.Path]::GetTempPath()) 'breach-screening-trim'
    try {
        dotnet publish eng\trim-analysis\BreachScreening.TrimAnalysis.csproj --configuration Release --runtime win-x64 --self-contained true --output $trimOutput
        Assert-ExitCode 'Trim/AOT analysis'
    }
    finally {
        if (Test-Path $trimOutput) {
            Remove-Item $trimOutput -Recurse -Force
        }
    }

    $reportText = (& dotnet list BreachScreening.slnx package --vulnerable --include-transitive --no-restore --format json) -join [Environment]::NewLine
    Assert-ExitCode 'Vulnerability check'
    $report = $reportText | ConvertFrom-Json
    if (Test-HasVulnerabilities $report) {
        Write-Host $reportText
        throw 'Vulnerable NuGet packages were detected.'
    }

    if (Test-Path 'artifacts\packages') {
        Remove-Item 'artifacts\packages' -Recurse -Force
    }

    dotnet pack BreachScreening.slnx --configuration Release --no-build --output artifacts\packages
    Assert-ExitCode 'Pack'

    $packageVersion = ((& dotnet msbuild src\BreachScreening.Password\BreachScreening.Password.csproj -t:MinVer -getProperty:Version) -join '').Trim()
    Assert-ExitCode 'Resolve package version'

    $smokePackages = Join-Path ([System.IO.Path]::GetTempPath()) 'breach-screening-package-smoke-packages'
    $previousPackageVersion = $env:BreachScreeningPackageVersion
    $previousNuGetPackages = $env:NUGET_PACKAGES

    try {
        if (Test-Path $smokePackages) {
            Remove-Item $smokePackages -Recurse -Force
        }

        $env:BreachScreeningPackageVersion = $packageVersion
        $env:NUGET_PACKAGES = $smokePackages

        Push-Location 'eng\package-smoke'
        try {
            dotnet restore BreachScreening.PackageSmoke.slnx --configfile NuGet.config --no-cache
            Assert-ExitCode 'Smoke restore'

            dotnet run --project BreachScreening.PackageSmoke.csproj --configuration Release --no-restore
            Assert-ExitCode 'Smoke run'
        }
        finally {
            Pop-Location
        }
    }
    finally {
        if (Test-Path $smokePackages) {
            Remove-Item $smokePackages -Recurse -Force
        }

        if ($null -eq $previousPackageVersion) {
            Remove-Item Env:BreachScreeningPackageVersion -ErrorAction SilentlyContinue
        }
        else {
            $env:BreachScreeningPackageVersion = $previousPackageVersion
        }

        if ($null -eq $previousNuGetPackages) {
            Remove-Item Env:NUGET_PACKAGES -ErrorAction SilentlyContinue
        }
        else {
            $env:NUGET_PACKAGES = $previousNuGetPackages
        }
    }

    Write-Host 'Local CI checks passed.'
}
finally {
    Pop-Location
}
