param(
    [Parameter(Mandatory)][string]$Probe,
    [Parameter(Mandatory)][string]$TrustRecord,
    [Parameter(Mandatory)][string]$PrivateRoot,
    [switch]$WarmOnly
)

$ErrorActionPreference = 'Stop'
$probePath = (Resolve-Path -LiteralPath $Probe).Path
$trustPath = (Resolve-Path -LiteralPath $TrustRecord).Path
$storage = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PrivateRoot)
if ($WarmOnly) {
    if (!(Test-Path -LiteralPath $storage -PathType Container)) { throw 'A warm cache is required' }
} elseif (Test-Path -LiteralPath $storage) {
    throw 'The cold-cache directory must not exist'
}

function Measure-CacheBytes {
    if (!(Test-Path -LiteralPath $storage)) { return 0L }
    $result = Get-ChildItem -LiteralPath $storage -Recurse -File -Force |
        Measure-Object -Property Length -Sum
    return [long]$result.Sum
}

function Invoke-ProbeSample([string]$CacheState) {
    $before = Measure-CacheBytes
    $start = [Diagnostics.ProcessStartInfo]::new($probePath)
    $start.ArgumentList.Add($storage)
    $start.ArgumentList.Add($trustPath)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardError = $true
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $process = [Diagnostics.Process]::Start($start)
    $workingSets = [Collections.Generic.List[long]]::new()
    $timedOut = $false
    try {
        $stderr = $process.StandardError.ReadToEndAsync()
        while (!$process.HasExited) {
            if ($timer.Elapsed.TotalSeconds -ge 120) {
                $timedOut = $true
                $process.Kill()
                $process.WaitForExit()
                break
            }
            try {
                $process.Refresh()
                $bytes = $process.WorkingSet64
                if ($bytes -gt 0) { $workingSets.Add($bytes) }
            } catch {
                if (!$process.HasExited) { throw }
            }
            $null = $process.WaitForExit(200)
        }
        $timer.Stop()
        $log = $stderr.GetAwaiter().GetResult()
        $bootstrap = [regex]::Match($log, 'bootstrap passed \((\d+) ms\)')
        $complete = [regex]::Match($log, 'transport probe passed \((\d+) ms\)')
        $transportError = [regex]::Match($log, '(?m)^Tor transport: ([A-Za-z]+)\s*$')
        [pscustomobject]@{
            cacheState = $CacheState
            exitCode = $process.ExitCode
            timedOut = $timedOut
            verifiedExchanges = [regex]::Matches($log, 'verified TLS onion hello/ping passed').Count
            bootstrapMs = if ($bootstrap.Success) { [int]$bootstrap.Groups[1].Value }
            transportMs = if ($complete.Success) { [int]$complete.Groups[1].Value }
            elapsedMs = $timer.ElapsedMilliseconds
            cpuMs = [math]::Round($process.TotalProcessorTime.TotalMilliseconds, 1)
            workingSetSamples = $workingSets.Count
            peakSampledWorkingSetBytes = ($workingSets | Measure-Object -Maximum).Maximum
            cacheBytesBefore = $before
            cacheBytesAfter = Measure-CacheBytes
            transportError = if ($transportError.Success) { $transportError.Groups[1].Value }
        }
    } finally {
        if (!$process.HasExited) {
            $process.Kill()
            $process.WaitForExit()
        }
        $process.Dispose()
    }
}

$expectedSamples = 1
if ($WarmOnly) {
    $samples = @(Invoke-ProbeSample 'warm')
} else {
    $expectedSamples = 2
    $cold = Invoke-ProbeSample 'cold'
    $samples = @($cold)
    if ($cold.bootstrapMs) { $samples += Invoke-ProbeSample 'warm' }
}
$samples | ConvertTo-Json -AsArray
if ($samples.Count -ne $expectedSamples -or ($samples | Where-Object {
    $_.exitCode -ne 0 -or $_.verifiedExchanges -ne 2 -or !$_.transportMs
})) { exit 1 }
