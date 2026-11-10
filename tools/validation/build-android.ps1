param(
    [switch]$NetworkQualification,
    [switch]$DeviceStorageQualification,
    [switch]$AccountQualification,
    [switch]$MessagingQualification,
    [switch]$OptimizedCandidate,
    [switch]$ReleaseAccounts,
    [string]$TrustRecord,
    [string]$TrustSha256,
    [switch]$Offline,
    [string]$SkiaArchiveDirectory
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($ReleaseAccounts -and ($NetworkQualification -or $DeviceStorageQualification -or $AccountQualification -or $MessagingQualification -or $OptimizedCandidate)) {
    throw 'Release accounts and qualification variants are mutually exclusive.'
}
if ($ReleaseAccounts -and (!$TrustRecord -or $TrustSha256 -notmatch '^[0-9a-fA-F]{64}$')) {
    throw 'Release accounts require an explicit TrustRecord and its reviewed TrustSha256.'
}
if ($ReleaseAccounts) {
    $TrustRecord = (Resolve-Path -LiteralPath $TrustRecord).Path
    $TrustSha256 = $TrustSha256.ToLowerInvariant()
    if ((Get-FileHash -LiteralPath $TrustRecord).Hash.ToLowerInvariant() -cne $TrustSha256) {
        throw 'Release trust record SHA-256 mismatch.'
    }
}
if (!$ReleaseAccounts -and $TrustSha256) {
    throw 'TrustSha256 is used with ReleaseAccounts.'
}
if (-not $env:JAVA_HOME -or -not (Test-Path (Join-Path $env:JAVA_HOME 'bin/javac.exe'))) {
    throw 'Set JAVA_HOME to a JDK 17 installation before building.'
}
$javaVersion = & (Join-Path $env:JAVA_HOME 'bin/javac.exe') -version 2>&1
if ($LASTEXITCODE -ne 0 -or "$javaVersion" -notmatch 'javac 17\.') {
    throw "This probe requires JDK 17. JAVA_HOME compiler reports: $javaVersion"
}
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$sdkRoot = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else {
    Join-Path $env:LOCALAPPDATA 'Android/Sdk'
}
$ndkRoot = Join-Path $sdkRoot 'ndk/27.0.12077973'
$androidRoot = Join-Path $repoRoot 'apps/android/android'
$androidJar = Join-Path $sdkRoot 'platforms/android-35/android.jar'
if (-not (Test-Path -LiteralPath $androidJar)) {
    throw 'Install Android SDK platform 35 before building.'
}
if (-not (Test-Path -LiteralPath $ndkRoot)) {
    throw 'Install Android NDK 27.0.12077973 with sdkmanager first.'
}
if (-not (Test-Path -LiteralPath (Join-Path $androidRoot 'gradlew.bat'))) {
    throw 'The checksum-pinned Gradle wrapper is missing.'
}
if ($Offline) {
    if (!$SkiaArchiveDirectory) { throw 'Offline Android builds require a local SkiaArchiveDirectory.' }
    foreach ($name in 'SKIA_SOURCE_DIR', 'FORCE_SKIA_BUILD', 'FORCE_SKIA_BINARIES_DOWNLOAD') {
        if ($null -ne [Environment]::GetEnvironmentVariable($name)) {
            throw "Clear $name for the pinned offline build."
        }
    }
    $skiaRoot = (Resolve-Path -LiteralPath $SkiaArchiveDirectory).Path
    if ($skiaRoot -notmatch '^[a-zA-Z]:[/\\]') {
        throw 'The Skia archive directory must have an absolute Windows drive path.'
    }
    $skia = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'android-skia-inputs.json') -Raw | ConvertFrom-Json
    foreach ($archive in $skia.archives) {
        $path = Join-Path $skiaRoot "$($skia.tag)/$($archive.file)"
        if (!(Test-Path -LiteralPath $path -PathType Leaf) -or
            (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $archive.sha256) {
            throw "Missing or mismatched Skia archive: $($archive.file)"
        }
    }
} elseif ($SkiaArchiveDirectory) {
    throw 'SkiaArchiveDirectory is used with Offline.'
}

$previousAndroidHome = $env:ANDROID_HOME
$previousNdkHome = $env:ANDROID_NDK_HOME
$previousLegacyNdkHome = $env:NDK_HOME
$previousAndroidJar = $env:ANDROID_JAR
$previousRustFlags = $env:RUSTFLAGS
$previousQaTrustRecord = $env:MESTOR_QA_TRUST_RECORD
$previousReleaseTrustRecord = $env:MESTOR_RELEASE_TRUST_RECORD
$previousReleaseTrustSha = $env:MESTOR_RELEASE_TRUST_SHA256
$previousSkiaBinariesUrl = $env:SKIA_BINARIES_URL
$variant = if ($ReleaseAccounts) { 'release' } elseif ($OptimizedCandidate) { 'alphaCandidate' } else { 'debug' }
$nativePath = if ($ReleaseAccounts) { "build/jniLibs/release/$TrustSha256" } else { "build/jniLibs/$variant" }
$assembleTask = "assemble$($variant.Substring(0,1).ToUpperInvariant())$($variant.Substring(1))"
Push-Location $repoRoot
try {
    $env:ANDROID_HOME = $sdkRoot
    $env:ANDROID_NDK_HOME = $ndkRoot
    $env:NDK_HOME = $ndkRoot
    # cargo-ndk sets ANDROID_PLATFORM to the minimum API (26). Slint's Java
    # helper compiles against API 35, independently of that native minimum.
    $env:ANDROID_JAR = $androidJar
    $env:RUSTFLAGS = (@($previousRustFlags, '-C link-arg=-Wl,-z,max-page-size=16384') -join ' ').Trim()
    # Rebuild before packaging; a failed build must never package older libraries.
    $cargoArguments = @('ndk', '-t', 'arm64-v8a', '-t', 'x86_64', '--platform', '26', '-o', (Join-Path $androidRoot $nativePath), 'build', '-p', 'mestor-platform-probe', '--lib', '--locked')
    $gradleArguments = @('-p', $androidRoot, '--no-daemon')
    if ($Offline) {
        # skia-bindings strips the file:// prefix and opens the remaining path.
        $env:SKIA_BINARIES_URL = 'file://' + $skiaRoot.Replace('\', '/') + '/{tag}/skia-binaries-{key}.tar.gz'
        $cargoArguments += '--offline'
        # Refresh ZIP packaging so previous APK allocations are not carried forward.
        $gradleArguments += @('--offline', '--rerun-tasks')
    }
    if ($NetworkQualification -or $AccountQualification -or $MessagingQualification -or $OptimizedCandidate) {
        if (-not $TrustRecord) { throw 'Network qualification requires an explicitly trusted public TrustRecord.' }
        $env:MESTOR_QA_TRUST_RECORD = (Resolve-Path -LiteralPath $TrustRecord).Path
        $cargoArguments += @('--features', 'network-qualification')
    }
    if ($DeviceStorageQualification) {
        $cargoArguments += @('--features', 'device-storage-qualification')
    }
    if ($AccountQualification) {
        $cargoArguments += @('--features', 'account-qualification')
    }
    if ($ReleaseAccounts) {
        $env:MESTOR_RELEASE_TRUST_RECORD = (Resolve-Path -LiteralPath $TrustRecord).Path
        $env:MESTOR_RELEASE_TRUST_SHA256 = $TrustSha256
        $cargoArguments += @('--features', 'release-accounts', '--release')
        $gradleArguments += @('-PmestorReleaseAccounts=true', "-PmestorReleaseTrustSha256=$TrustSha256")
    } elseif ($OptimizedCandidate) {
        $cargoArguments += @('--features', 'alpha-candidate', '--profile', 'alpha-candidate')
    } elseif ($MessagingQualification) {
        $cargoArguments += @('--features', 'messaging-qualification')
    }
    & cargo @cargoArguments
    if ($LASTEXITCODE -ne 0) { throw "Android native build failed: $LASTEXITCODE" }
    & (Join-Path $androidRoot 'gradlew.bat') @gradleArguments $assembleTask
    if ($LASTEXITCODE -ne 0) { throw "Android APK packaging failed: $LASTEXITCODE" }
} finally {
    $env:ANDROID_HOME = $previousAndroidHome
    $env:ANDROID_NDK_HOME = $previousNdkHome
    $env:NDK_HOME = $previousLegacyNdkHome
    $env:ANDROID_JAR = $previousAndroidJar
    $env:RUSTFLAGS = $previousRustFlags
    $env:MESTOR_QA_TRUST_RECORD = $previousQaTrustRecord
    $env:MESTOR_RELEASE_TRUST_RECORD = $previousReleaseTrustRecord
    $env:MESTOR_RELEASE_TRUST_SHA256 = $previousReleaseTrustSha
    $env:SKIA_BINARIES_URL = $previousSkiaBinariesUrl
    Pop-Location
}
