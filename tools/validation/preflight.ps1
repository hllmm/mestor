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
rustc --version
cargo --version
rustup target list --installed
java -version
javac -version
cmake --version
if (-not (Test-Path -LiteralPath $adbExe)) { throw 'Android Platform Tools missing' }
if (-not (Test-Path -LiteralPath $emulatorExe)) { throw 'Android Emulator missing' }
Get-ChildItem -Directory -LiteralPath (Join-Path $sdkRoot 'platforms') | Select-Object Name
Get-ChildItem -Directory -LiteralPath (Join-Path $sdkRoot 'ndk') | Select-Object Name
& $adbExe devices -l
& $emulatorExe -list-avds
if ($LASTEXITCODE -ne 0) { throw 'Android environment probe failed' }
