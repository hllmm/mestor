$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$evidenceDir = Join-Path $repoRoot '.validation'
New-Item -ItemType Directory -Force -Path $evidenceDir | Out-Null
$sdkRoot = Join-Path $env:LOCALAPPDATA 'Android/Sdk'
$adbExe = Join-Path $sdkRoot 'platform-tools/adb.exe'
$emulatorExe = Join-Path $sdkRoot 'emulator/emulator.exe'
foreach ($tool in @('git', 'rustc', 'cargo', 'rustup', 'java', 'javac', 'cmake')) {
    Get-Command $tool -ErrorAction Stop | Select-Object Name, Source
}
git --version
if ($LASTEXITCODE -ne 0) { throw "git --version failed with exit code $LASTEXITCODE" }
rustc --version
if ($LASTEXITCODE -ne 0) { throw "rustc --version failed with exit code $LASTEXITCODE" }
cargo --version
if ($LASTEXITCODE -ne 0) { throw "cargo --version failed with exit code $LASTEXITCODE" }
rustup target list --installed
if ($LASTEXITCODE -ne 0) { throw "rustup target list --installed failed with exit code $LASTEXITCODE" }
java -version
if ($LASTEXITCODE -ne 0) { throw "java -version failed with exit code $LASTEXITCODE" }
javac -version
if ($LASTEXITCODE -ne 0) { throw "javac -version failed with exit code $LASTEXITCODE" }
cmake --version
if ($LASTEXITCODE -ne 0) { throw "cmake --version failed with exit code $LASTEXITCODE" }
if (-not (Test-Path -LiteralPath $adbExe)) { throw 'Android Platform Tools missing' }
if (-not (Test-Path -LiteralPath $emulatorExe)) { throw 'Android Emulator missing' }
Get-ChildItem -Directory -LiteralPath (Join-Path $sdkRoot 'platforms') | Select-Object Name
Get-ChildItem -Directory -LiteralPath (Join-Path $sdkRoot 'ndk') | Select-Object Name
& $adbExe devices -l
if ($LASTEXITCODE -ne 0) { throw "adb devices -l failed with exit code $LASTEXITCODE" }
& $emulatorExe -list-avds
if ($LASTEXITCODE -ne 0) { throw "emulator -list-avds failed with exit code $LASTEXITCODE" }
