$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
& (Join-Path $PSScriptRoot 'check-dependency-boundaries.ps1')
$boundaryRoot = Join-Path $repoRoot '.validation/dependency-boundaries'
$metadata = Get-Content (Join-Path $boundaryRoot 'metadata.json') -Raw | ConvertFrom-Json -AsHashtable
$boundary = Get-Content (Join-Path $boundaryRoot 'summary.json') -Raw | ConvertFrom-Json -AsHashtable
$output = Join-Path $repoRoot ".validation/distribution/$($boundary.lockSha256)"
New-Item -ItemType Directory -Force -Path $output | Out-Null
$selected = @{}
$targets = @{}
foreach ($target in $boundary.targets) {
    foreach ($line in Get-Content (Join-Path $boundaryRoot "features-$($target.triple).txt")) {
        if ($line -notmatch '^([A-Za-z0-9_-]+) v([^ |]+)') { continue }
        $key = "$($Matches[1])@$($Matches[2])"
        $selected[$key] = @{ name = $Matches[1]; version = $Matches[2] }
        $targets[$key] = @(@($targets[$key]) + $target.triple | Where-Object { $_ } | Sort-Object -Unique)
    }
}
$entries = @()
$gitRoots = @{}
foreach ($key in @($selected.Keys | Sort-Object)) {
    $choice = $selected[$key]
    $packages = @($metadata.packages | Where-Object { $_.name -eq $choice.name -and $_.version -eq $choice.version })
    if ($packages.Count -ne 1) { throw "Missing or ambiguous selected package: $key" }
    $package = $packages[0]
    $packageRoot = Split-Path $package.manifest_path
    $roots = @($packageRoot)
    if (-not $package.source) {
        $roots += $repoRoot
    } elseif ($package.source.StartsWith('git+')) {
        if (-not $gitRoots.ContainsKey($package.source)) {
            $gitRoot = & git -C $packageRoot rev-parse --show-toplevel
            if ($LASTEXITCODE -ne 0) { throw "Cannot locate Git license root for $key" }
            $gitRoots[$package.source] = $gitRoot.Trim()
        }
        $roots += $gitRoots[$package.source]
    }
    $files = @()
    foreach ($root in @($roots | Sort-Object -Unique)) {
        $files += @(Get-ChildItem -LiteralPath $root -File | Where-Object { $_.Name -match '^(LICEN[SC]E|COPYING|NOTICE|COPYRIGHT|UNLICENSE)([._-]|$)' })
        $reuseDirectory = Join-Path $root 'LICENSES'
        if (Test-Path -LiteralPath $reuseDirectory -PathType Container) {
            $files += @(Get-ChildItem -LiteralPath $reuseDirectory -File)
        }
    }
    if ($package.license_file) {
        $licensePath = if ([System.IO.Path]::IsPathRooted($package.license_file)) { $package.license_file } else {
            [System.IO.Path]::GetFullPath((Join-Path $packageRoot $package.license_file))
        }
        if (Test-Path -LiteralPath $licensePath -PathType Leaf) { $files += Get-Item -LiteralPath $licensePath }
    }
    $destination = Join-Path $output "licenses/$($package.name)-$($package.version)"
    New-Item -ItemType Directory -Force -Path $destination | Out-Null
    $licenseFiles = @()
    $index = 0
    foreach ($file in @($files | Sort-Object FullName -Unique)) {
        $index++
        $name = "$index-$($file.Name)"
        Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $destination $name)
        $licenseFiles += @{ path = "licenses/$($package.name)-$($package.version)/$name"; sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash }
    }
    $registryVcs = $null
    if (!$licenseFiles.Count -and $package.source -like 'registry+*') {
        $vcsFile = Join-Path $packageRoot '.cargo_vcs_info.json'
        if (Test-Path -LiteralPath $vcsFile -PathType Leaf) {
            $vcs = Get-Content -LiteralPath $vcsFile -Raw | ConvertFrom-Json -AsHashtable
            $registryVcs = @{ commit = $vcs.git.sha1; path = $vcs.path_in_vcs; dirty = [bool]$vcs.git.dirty }
        }
    }
    $entries += [ordered]@{
        name = $package.name; version = $package.version; source = $package.source
        repository = $package.repository; declaredLicense = $package.license
        targets = @($targets[$key]); copiedLicenseFiles = $licenseFiles
        registryVcsCandidate = $registryVcs
        textStatus = if ($licenseFiles.Count) { 'top-level texts collected; nested/assets still require review' } else { 'missing local top-level license text; resolve before distribution' }
    }
}
$missing = @($entries | Where-Object { $_.copiedLicenseFiles.Count -eq 0 } | ForEach-Object { "$($_.name)@$($_.version)" })
$inventory = [ordered]@{
    schemaVersion = 1; capturedUtc = [DateTime]::UtcNow.ToString('o')
    lockSha256 = $boundary.lockSha256; sourcePolicy = 'Normal/build dependencies for the three reviewed targets; not a complete corresponding-source bundle'
    packageCount = $entries.Count; packagesWithoutTopLevelTexts = $missing
    nativeAssetsStatus = 'OPEN: Skia third-party assets/binaries and nested native notices require release review'
    packages = $entries
}
$inventory | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $output 'inventory.json')
$notice = @('# Mestor third-party source and license inventory', '', "Lock SHA-256: $($boundary.lockSha256)", '',
    'Generated inventory of declared SPDX expressions and collected license texts. This is not a complete release notice or source bundle.', '',
    '| Package | Declared license | Collected top-level texts |', '| --- | --- | --- |')
$notice += $entries | ForEach-Object { "| $($_.name) $($_.version) | $($_.declaredLicense) | $($_.copiedLicenseFiles.Count) |" }
$notice | Set-Content (Join-Path $output 'THIRD_PARTY_NOTICES.md')
Write-Output "Inventory: $output/inventory.json"
Write-Output "Selected packages: $($entries.Count); missing top-level texts: $($missing.Count)"
Write-Output 'Release review remains required for missing/nested texts, native assets, and corresponding source.'
