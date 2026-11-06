param(
    [string]$CapturedReportsDirectory,
    [string]$EvidenceDirectory = '.validation/dependency-boundaries'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$policy = Get-Content (Join-Path $PSScriptRoot 'dependency-boundaries.json') -Raw | ConvertFrom-Json -AsHashtable
$evidence = [System.IO.Path]::GetFullPath((Join-Path $repoRoot $EvidenceDirectory))
New-Item -ItemType Directory -Force -Path $evidence | Out-Null
$failures = [System.Collections.Generic.List[string]]::new()
$result = [ordered]@{
    capturedUtc = [DateTime]::UtcNow.ToString('o')
    scope = 'Reviewed source hashes and feature sets only; not an advisory or call-graph proof'
    inputMode = if ($CapturedReportsDirectory) { 'captured' } else { 'fresh cargo tree' }
    lockSha256 = (Get-FileHash (Join-Path $repoRoot 'Cargo.lock') -Algorithm SHA256).Hash
    targets = @()
}

Push-Location $repoRoot
try {
    cargo metadata --locked --format-version 1 > (Join-Path $evidence 'metadata.json')
    if ($LASTEXITCODE -ne 0) { throw 'Boundary metadata collection failed.' }
    $metadata = Get-Content (Join-Path $evidence 'metadata.json') -Raw | ConvertFrom-Json -AsHashtable
    foreach ($target in $policy.targets) {
        $report = Join-Path $evidence "features-$target.txt"
        if ($CapturedReportsDirectory) {
            Copy-Item -LiteralPath (Join-Path $CapturedReportsDirectory "features-$target.txt") -Destination $report
        } else {
            cargo tree --locked --target $target --prefix none --format '{p}|{f}' -e normal,build > $report
            if ($LASTEXITCODE -ne 0) { throw "Feature collection failed for $target" }
        }
        $selected = @{}
        foreach ($line in Get-Content $report) {
            if ($line -notmatch '^([A-Za-z0-9_-]+) v([^ |]+).*\|([^|]*)$') { continue }
            $key = "$($Matches[1])@$($Matches[2])"
            $features = @($Matches[3] -replace ' \(\*\)$', '' -split ',' | Where-Object { $_ })
            $selected[$key] = @(@($selected[$key]) + $features | Where-Object { $_ } | Sort-Object -Unique)
        }
        foreach ($package in $policy.packages) {
            if ($package.targets -and $target -notin $package.targets) { continue }
            $key = "$($package.name)@$($package.version)"
            if (-not $selected.ContainsKey($key)) {
                $failures.Add("$target missing reviewed package $key")
            } elseif (@(Compare-Object @($package.features | Sort-Object) @($selected[$key] | Sort-Object)).Count) {
                $failures.Add("$target feature set changed for $key")
            }
        }
        $result.targets += @{ triple = $target; reportSha256 = (Get-FileHash $report -Algorithm SHA256).Hash }
    }
    foreach ($source in $policy.sources) {
        $packages = @($metadata.packages | Where-Object { $_.name -eq $source.package -and $_.version -eq $source.version })
        if ($packages.Count -ne 1) { $failures.Add("Reviewed source package missing/ambiguous: $($source.package)"); continue }
        $path = Join-Path (Split-Path $packages[0].manifest_path) $source.path
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            $failures.Add("Reviewed source file missing: $($source.package)/$($source.path)")
        } elseif ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $source.sha256) {
            $failures.Add("Reviewed source changed: $($source.package)/$($source.path)")
        }
    }
} finally {
    $result.failures = @($failures)
    $result | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $evidence 'summary.json')
    Pop-Location
}
if ($failures.Count) { throw ($failures -join [Environment]::NewLine) }
Write-Output 'Reviewed dependency feature/source boundaries match. Raw advisory gates remain separate.'
