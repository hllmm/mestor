param(
    [Parameter(Mandatory)][string]$TrustRecord,
    [Parameter(Mandatory)][string]$Output,
    [switch]$OptimizedCandidate,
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
$aapt2 = (Resolve-Path -LiteralPath (Join-Path $buildTools 'aapt2.exe')).Path
$previousTrust = $env:MESTOR_QA_TRUST_RECORD
$profile = if ($OptimizedCandidate) { 'alpha-candidate' } else { 'dev' }
$features = if ($OptimizedCandidate) { 'alpha-candidate' } else { 'messaging-qualification' }
$variant = if ($OptimizedCandidate) { 'alphaCandidate' } else { 'debug' }
$scope = if ($OptimizedCandidate) { 'Private optimized alpha candidate' } else { 'Private debug qualification' }
$packageSuffix = if ($OptimizedCandidate) { 'candidate' } else { 'qualification' }
$expectedAndroidId = if ($OptimizedCandidate) { 'org.mestor.probe.candidate' } else { 'org.mestor.probe' }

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
        '--features', $features, '--profile', $profile, '--locked', '--message-format=json-render-diagnostics')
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
        -OptimizedCandidate:$OptimizedCandidate -Offline:$Offline -SkiaArchiveDirectory $skiaPath
    $apk = (Resolve-Path -LiteralPath "apps/android/android/build/outputs/apk/$variant/mestor-platform-probe-$variant.apk").Path
    $androidId = & $aapt2 dump packagename $apk
    if ($LASTEXITCODE -ne 0 -or $androidId -cne $expectedAndroidId) {
        throw 'APK application ID does not match the selected variant.'
    }
    $archive = [System.IO.Compression.ZipFile]::OpenRead($apk)
    try {
        foreach ($abi in 'arm64-v8a', 'x86_64') {
            $library = $archive.GetEntry("lib/$abi/libmestor_platform_probe.so")
            if (!$library -or !$library.Length) { throw "APK is missing the $abi native library." }
        }
    } finally {
        $archive.Dispose()
    }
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
    $windowsZip = Join-Path $outputPath "mestor-windows-$packageSuffix.zip"
    $androidApk = Join-Path $outputPath "mestor-android-$packageSuffix.apk"
    Compress-Archive -LiteralPath $executables[0] -DestinationPath $windowsZip
    Copy-Item -LiteralPath $apk -Destination $androidApk
    $files = foreach ($path in $windowsZip, $androidApk) {
        $file = Get-Item -LiteralPath $path
        [ordered]@{ file = $file.Name; bytes = $file.Length; sha256 = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() }
    }
    [ordered]@{
        scope = $scope
        cargoProfile = $profile
        androidApplicationId = $androidId
        revision = $revision
        offline = [bool]$Offline
        cargoLockSha256 = $lockHash.ToLowerInvariant()
        publicTrustRecordSha256 = $trustHash.ToLowerInvariant()
        files = @($files)
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $outputPath 'artifacts.json')
    $files | ForEach-Object { "$($_.sha256)  $($_.file)" } |
        Set-Content -LiteralPath (Join-Path $outputPath 'SHA256SUMS')
    Write-Output "$scope packages saved under $outputPath"
} finally {
    $env:MESTOR_QA_TRUST_RECORD = $previousTrust
    Pop-Location
}
