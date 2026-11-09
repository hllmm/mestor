param(
    [Parameter(Mandatory)][string]$TrustRecord,
    [Parameter(Mandatory)][string]$Output,
    [switch]$Offline,
    [string]$SkiaArchiveDirectory
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$trust = (Resolve-Path -LiteralPath $TrustRecord).Path
$outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
if (Test-Path -LiteralPath $outputPath) { throw 'Choose a fresh output directory.' }
if ([bool]$Offline -ne [bool]$SkiaArchiveDirectory) {
    throw 'Supply Offline and SkiaArchiveDirectory together.'
}
$skiaPath = if ($Offline) { (Resolve-Path -LiteralPath $SkiaArchiveDirectory).Path }
$sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { Join-Path $env:LOCALAPPDATA 'Android/Sdk' }
$buildTools = Join-Path $sdk 'build-tools/35.0.0'
$zipalign = (Resolve-Path -LiteralPath (Join-Path $buildTools 'zipalign.exe')).Path
$apksigner = (Resolve-Path -LiteralPath (Join-Path $buildTools 'apksigner.bat')).Path
$previousTrust = $env:MESTOR_QA_TRUST_RECORD

Push-Location $repo
try {
    $revision = git rev-parse HEAD
    if ($LASTEXITCODE -ne 0) { throw 'Could not determine the source revision.' }
    $sourceChanges = @(git status --porcelain)
    if ($LASTEXITCODE -ne 0) { throw 'Could not determine working tree state.' }
    if ($sourceChanges.Count) { throw 'Package from a clean checkout of the intended revision.' }
    $lockHash = (Get-FileHash -LiteralPath Cargo.lock).Hash
    $trustHash = (Get-FileHash -LiteralPath $trust).Hash
    $env:MESTOR_QA_TRUST_RECORD = $trust

    $windowsArguments = @('build', '-p', 'mestor-platform-probe', '--bin', 'mestor-platform-probe-ui',
        '--features', 'messaging-qualification', '--locked', '--message-format=json-render-diagnostics')
    if ($Offline) { $windowsArguments += '--offline' }
    $windowsBuild = & cargo @windowsArguments
    if ($LASTEXITCODE -ne 0) { throw 'Windows qualification build failed.' }
    $executables = @($windowsBuild | ConvertFrom-Json | Where-Object {
        $_.reason -eq 'compiler-artifact' -and $_.target.name -eq 'mestor-platform-probe-ui' -and $_.executable
    } | ForEach-Object executable)
    if ($executables.Count -ne 1 -or $executables[0] -notlike '*.exe') {
        throw 'Expected one Windows qualification executable.'
    }

    & (Join-Path $PSScriptRoot 'build-android.ps1') -MessagingQualification -TrustRecord $trust `
        -Offline:$Offline -SkiaArchiveDirectory $skiaPath
    $apk = (Resolve-Path -LiteralPath 'apps/android/android/build/outputs/apk/debug/mestor-platform-probe-debug.apk').Path
    & $zipalign -c -P 16 4 $apk
    if ($LASTEXITCODE -ne 0) { throw 'APK alignment check failed.' }
    & $apksigner verify --verbose $apk
    if ($LASTEXITCODE -ne 0) { throw 'APK signature check failed.' }

    if ($lockHash -ne (Get-FileHash -LiteralPath Cargo.lock).Hash -or
        $trustHash -ne (Get-FileHash -LiteralPath $trust).Hash -or
        $revision -ne (git rev-parse HEAD) -or
        @(git status --porcelain).Count) {
        throw 'The source state, lockfile or trust record changed during packaging.'
    }
    $null = New-Item -ItemType Directory -Path $outputPath
    $windowsZip = Join-Path $outputPath 'mestor-windows-qualification.zip'
    $androidApk = Join-Path $outputPath 'mestor-android-qualification.apk'
    Compress-Archive -LiteralPath $executables[0] -DestinationPath $windowsZip
    Copy-Item -LiteralPath $apk -Destination $androidApk
    $files = foreach ($path in $windowsZip, $androidApk) {
        $file = Get-Item -LiteralPath $path
        [ordered]@{ file = $file.Name; bytes = $file.Length; sha256 = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() }
    }
    [ordered]@{
        scope = 'Private debug qualification'
        revision = $revision
        offline = [bool]$Offline
        cargoLockSha256 = $lockHash.ToLowerInvariant()
        publicTrustRecordSha256 = $trustHash.ToLowerInvariant()
        files = @($files)
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $outputPath 'artifacts.json')
    $files | ForEach-Object { "$($_.sha256)  $($_.file)" } |
        Set-Content -LiteralPath (Join-Path $outputPath 'SHA256SUMS')
    Write-Output "Private debug packages saved under $outputPath"
} finally {
    $env:MESTOR_QA_TRUST_RECORD = $previousTrust
    Pop-Location
}
