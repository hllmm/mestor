param(
    [switch]$NetworkQualification,
    [switch]$DeviceStorageQualification,
    [switch]$AccountQualification,
    [switch]$MessagingQualification,
    [string]$TrustRecord
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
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

$previousAndroidHome = $env:ANDROID_HOME
$previousNdkHome = $env:ANDROID_NDK_HOME
$previousLegacyNdkHome = $env:NDK_HOME
$previousAndroidJar = $env:ANDROID_JAR
$previousRustFlags = $env:RUSTFLAGS
$previousQaTrustRecord = $env:MESTOR_QA_TRUST_RECORD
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
    $cargoArguments = @('ndk', '-t', 'arm64-v8a', '-t', 'x86_64', '--platform', '26', '-o', 'apps/android/android/src/main/jniLibs', 'build', '-p', 'mestor-platform-probe', '--lib', '--locked')
    if ($NetworkQualification -or $AccountQualification -or $MessagingQualification) {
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
    if ($MessagingQualification) {
        $cargoArguments += @('--features', 'messaging-qualification')
    }
    & cargo @cargoArguments
    if ($LASTEXITCODE -ne 0) { throw "Android native build failed: $LASTEXITCODE" }
    & (Join-Path $androidRoot 'gradlew.bat') -p $androidRoot --no-daemon assembleDebug
    if ($LASTEXITCODE -ne 0) { throw "Android APK packaging failed: $LASTEXITCODE" }
} finally {
    $env:ANDROID_HOME = $previousAndroidHome
    $env:ANDROID_NDK_HOME = $previousNdkHome
    $env:NDK_HOME = $previousLegacyNdkHome
    $env:ANDROID_JAR = $previousAndroidJar
    $env:RUSTFLAGS = $previousRustFlags
    $env:MESTOR_QA_TRUST_RECORD = $previousQaTrustRecord
    Pop-Location
}
