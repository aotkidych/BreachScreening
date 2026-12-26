[CmdletBinding()]
param(
    [string]$CoveragePath = 'artifacts/coverage',
    [double]$MinimumLineCoverage = 97.0,
    [double]$MinimumBranchCoverage = 90.0
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $CoveragePath -PathType Container)) {
    throw "Coverage directory '$CoveragePath' was not found."
}

$coverageFiles = @(Get-ChildItem -LiteralPath $CoveragePath -Recurse -File -Filter 'coverage.cobertura.xml')
if ($coverageFiles.Count -eq 0) {
    throw "No coverage.cobertura.xml files were found under '$CoveragePath'."
}

$lines = @{}
$branches = @{}

foreach ($file in $coverageFiles) {
    [xml]$coverage = Get-Content -LiteralPath $file.FullName -Raw
    $classes = $coverage.SelectNodes('/coverage/packages/package/classes/class')

    foreach ($classNode in $classes) {
        $className = $classNode.GetAttribute('name')
        if (-not $className.StartsWith('BreachScreening.', [System.StringComparison]::Ordinal)) {
            continue
        }

        if ($className -match '\.Tests(\.|$)') {
            continue
        }

        if (-not $lines.ContainsKey($className)) {
            $lines[$className] = @{}
            $branches[$className] = @{}
        }

        $lineNodes = $classNode.SelectNodes('lines/line')
        foreach ($lineNode in $lineNodes) {
            $lineNumber = [int]$lineNode.GetAttribute('number')
            $hits = [int]$lineNode.GetAttribute('hits')

            if (-not $lines[$className].ContainsKey($lineNumber) -or
                $hits -gt $lines[$className][$lineNumber]) {
                $lines[$className][$lineNumber] = $hits
            }

            $conditionCoverage = $lineNode.GetAttribute('condition-coverage')
            if ($conditionCoverage -match '\((\d+)/(\d+)\)') {
                $covered = [int]$Matches[1]
                $total = [int]$Matches[2]
                if (-not $branches[$className].ContainsKey($lineNumber) -or
                    $covered -gt $branches[$className][$lineNumber].Covered) {
                    $branches[$className][$lineNumber] = @{
                        Covered = $covered
                        Total = $total
                    }
                }
            }
        }
    }
}

$totalLines = 0
$coveredLines = 0
$totalBranches = 0
$coveredBranches = 0

foreach ($className in $lines.Keys) {
    $totalLines += $lines[$className].Count
    $coveredLines += @($lines[$className].GetEnumerator() | Where-Object { $_.Value -gt 0 }).Count

    foreach ($branch in $branches[$className].Values) {
        $totalBranches += $branch.Total
        $coveredBranches += $branch.Covered
    }
}

if ($totalLines -eq 0) {
    throw "No BreachScreening product source lines were found in the coverage reports."
}

$lineCoverage = 100.0 * $coveredLines / $totalLines
$branchCoverage = if ($totalBranches -gt 0) { 100.0 * $coveredBranches / $totalBranches } else { 100.0 }

$lineSummary = [System.Globalization.CultureInfo]::InvariantCulture
$lineText = $lineCoverage.ToString('0.0', $lineSummary)
$branchText = $branchCoverage.ToString('0.0', $lineSummary)
Write-Host "Line coverage: $coveredLines/$totalLines ($lineText%), minimum $MinimumLineCoverage%"
Write-Host "Branch coverage: $coveredBranches/$totalBranches ($branchText%), minimum $MinimumBranchCoverage%"

if ($lineCoverage -lt $MinimumLineCoverage) {
    throw "Line coverage $lineText% is below the required minimum of $MinimumLineCoverage%."
}

if ($branchCoverage -lt $MinimumBranchCoverage) {
    throw "Branch coverage $branchText% is below the required minimum of $MinimumBranchCoverage%."
}
