$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$evidenceDir = Join-Path $repoRoot '.validation/dependencies'
New-Item -ItemType Directory -Force -Path $evidenceDir | Out-Null
$lockBefore = (Get-FileHash (Join-Path $repoRoot 'Cargo.lock') -Algorithm SHA256).Hash
$results = [ordered]@{
    capturedUtc = [DateTime]::UtcNow.ToString('o')
    lockSha256 = $lockBefore
    commands = [System.Collections.Generic.List[object]]::new()
}

function Invoke-CargoReport {
    param([string]$Name, [string[]]$CargoArguments, [switch]$AllowFindings)
    & cargo @CargoArguments 1> (Join-Path $evidenceDir $Name) 2> (Join-Path $evidenceDir "$Name.stderr.log")
    $code = $LASTEXITCODE
    $results.commands.Add([ordered]@{ arguments = $CargoArguments; report = $Name; exitCode = $code })
    if ($code -ne 0 -and -not $AllowFindings) {
        throw "cargo $($CargoArguments -join ' ') failed: $code. See $evidenceDir."
    }
}

Push-Location $repoRoot
try {
    $boundaryCode = 0
    try {
        & (Join-Path $PSScriptRoot 'check-dependency-boundaries.ps1') 1> (Join-Path $evidenceDir 'boundaries.txt') 2> (Join-Path $evidenceDir 'boundaries.stderr.log')
    } catch {
        $boundaryCode = 1
        $_.Exception.Message | Add-Content (Join-Path $evidenceDir 'boundaries.stderr.log')
    }
    $results.commands.Add([ordered]@{ arguments = @('check-dependency-boundaries.ps1'); report = 'boundaries.txt'; exitCode = $boundaryCode })
    # Continue collecting raw advisories even when the reviewed boundary changes.
    Invoke-CargoReport 'audit-version.txt' @('audit', '--version')
    Invoke-CargoReport 'deny-version.txt' @('deny', '--version')
    Invoke-CargoReport 'metadata.json' @('metadata', '--format-version', '1', '--locked')
    # Some upstream feature maps contain both `Default` and `default` keys.
    $metadata = Get-Content (Join-Path $evidenceDir 'metadata.json') -Raw | ConvertFrom-Json -AsHashtable
    $metadata.packages | ForEach-Object {
        [pscustomobject]@{ name = $_.name; version = $_.version; license = $_.license; source = $_.source; repository = $_.repository }
    } | Sort-Object name, version | Export-Csv (Join-Path $evidenceDir 'package-licenses.csv') -NoTypeInformation
    foreach ($target in @('x86_64-pc-windows-msvc', 'aarch64-linux-android', 'x86_64-linux-android')) {
        Invoke-CargoReport "features-$target.txt" @('tree', '--locked', '--target', $target, '-e', 'features')
        Invoke-CargoReport "packages-$target.txt" @('tree', '--locked', '--target', $target, '--prefix', 'none', '--format', '{p}')
        Invoke-CargoReport "metadata-$target.json" @('metadata', '--format-version', '1', '--locked', '--filter-platform', $target)
    }
    foreach ($package in @('rusqlite', 'libsqlite3-sys', 'rustls', 'rsa', 'paste', 'pin-utils', 'openssl-sys', 'native-tls')) {
        # Missing optional packages return nonzero; retain their diagnostics as evidence.
        Invoke-CargoReport "inverse-$package.txt" @('tree', '--locked', '--target', 'all', '-i', $package) -AllowFindings
    }
    foreach ($package in $metadata.packages | Where-Object name -eq 'crypto-bigint') {
        # Migration can leave an inactive old version in the lockfile. Query each
        # version explicitly so Cargo's ambiguity error cannot hide either path.
        $spec = "crypto-bigint@$($package.version)"
        Invoke-CargoReport "inverse-$spec.txt" @('tree', '--locked', '--target', 'all', '-i', $spec)
    }
    Invoke-CargoReport 'audit.json' @('audit', '--json') -AllowFindings
    Invoke-CargoReport 'deny.jsonl' @('deny', '--locked', '--format', 'json', 'check', 'advisories', 'licenses', 'sources') -AllowFindings
} finally {
    $results.lockUnchanged = $lockBefore -eq (Get-FileHash (Join-Path $repoRoot 'Cargo.lock') -Algorithm SHA256).Hash
    $results | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $evidenceDir 'summary.json')
    Pop-Location
}
if (-not $results.lockUnchanged) { throw 'Cargo.lock changed during validation.' }
$results.commands | ForEach-Object { Write-Output "$($_.report): exit $($_.exitCode)" }
if ($results.commands | Where-Object { $_.exitCode -ne 0 -and $_.report -in @('boundaries.txt', 'audit.json', 'deny.jsonl') }) {
    throw 'Dependency findings or boundary changes remain open. Inspect the boundary/audit/deny reports; this is not a passing gate.'
}
