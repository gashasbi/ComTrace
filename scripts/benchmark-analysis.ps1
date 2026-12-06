[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ComTraceExe,
    [Parameter(Mandatory = $true)]
    [string]$ComTraceArchiveExe,
    [Parameter(Mandatory = $true)]
    [string]$EtlPath,
    [Parameter(Mandatory = $true)]
    [string]$CtraPath,
    [Parameter(Mandatory = $true)]
    [string]$PePath,
    [ValidateRange(1, 50)]
    [int]$RepeatCount = 3,
    [string]$OutputDirectory = (Join-Path (Get-Location).Path "comtrace-benchmark")
)

$ErrorActionPreference = "Stop"

function Resolve-InputFile {
    param([string]$Path, [string]$Description)
    if ([string]::IsNullOrWhiteSpace($Path)) { throw "$Description path is required." }
    $resolved = Resolve-Path -LiteralPath $Path -ErrorAction Stop
    if (-not (Test-Path -LiteralPath $resolved.Path -PathType Leaf)) { throw "$Description is not a file: $Path" }
    return $resolved.Path
}

function ConvertTo-NativeArgument {
    param([string]$Argument)
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.Append('"')
    $backslashes = 0
    foreach ($character in $Argument.ToCharArray()) {
        if ($character -eq '\') { $backslashes++; continue }
        if ($character -eq '"') {
            [void]$builder.Append(('\' * (2 * $backslashes + 1)))
            [void]$builder.Append('"')
        }
        else {
            [void]$builder.Append(('\' * $backslashes))
            [void]$builder.Append($character)
        }
        $backslashes = 0
    }
    [void]$builder.Append(('\' * (2 * $backslashes)))
    [void]$builder.Append('"')
    return $builder.ToString()
}

function Invoke-BenchmarkRun {
    param(
        [string]$Operation,
        [string]$Executable,
        [string[]]$Arguments,
        [string]$InputFile,
        [long]$InputBytes,
        [string]$InputSha256,
        [string]$ExecutableSha256,
        [string]$Configuration,
        [int]$Iteration
    )

    $stdoutPath = Join-Path $OutputDirectory ("{0}-run-{1}.stdout.txt" -f $Operation, $Iteration)
    $stderrPath = Join-Path $OutputDirectory ("{0}-run-{1}.stderr.txt" -f $Operation, $Iteration)
    $quotedArguments = foreach ($argument in $Arguments) { ConvertTo-NativeArgument -Argument $argument }
    $argumentLine = [string]::Join(" ", [string[]]$quotedArguments)
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $Executable
    $startInfo.Arguments = $argumentLine
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    $stdoutStream = [System.IO.File]::Open($stdoutPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
    $stderrStream = [System.IO.File]::Open($stderrPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
    $stdoutCopyTask = $null
    $stderrCopyTask = $null
    $peakWorkingSetBytes = [long]0
    $peakPrivateBytes = [long]0
    $peakHandleCount = 0
    $resourceSampleCount = 0
    $exitCode = [int]::MinValue
    $cpuMilliseconds = [double]0

    try {
        if (-not $process.Start()) { throw "Could not start executable: $Executable" }
        $stdoutCopyTask = $process.StandardOutput.BaseStream.CopyToAsync($stdoutStream)
        $stderrCopyTask = $process.StandardError.BaseStream.CopyToAsync($stderrStream)

        try {
            [void]$process.Refresh()
            $peakWorkingSetBytes = [long]$process.WorkingSet64
            $peakPrivateBytes = [long]$process.PrivateMemorySize64
            $peakHandleCount = [int]$process.HandleCount
            $resourceSampleCount++
        }
        catch {
        }

        while ($true) {
            [void]$process.Refresh()
            if ($process.HasExited) { break }
            try {
                $workingSet = [long]$process.WorkingSet64
                $privateBytes = [long]$process.PrivateMemorySize64
                $handleCount = [int]$process.HandleCount
                if ($workingSet -gt $peakWorkingSetBytes) { $peakWorkingSetBytes = $workingSet }
                if ($privateBytes -gt $peakPrivateBytes) { $peakPrivateBytes = $privateBytes }
                if ($handleCount -gt $peakHandleCount) { $peakHandleCount = $handleCount }
                $resourceSampleCount++
            }
            catch {
            }
            Start-Sleep -Milliseconds 100
        }

        [void]$process.WaitForExit()
        $exitCode = [int]$process.ExitCode
        $cpuMilliseconds = $process.TotalProcessorTime.TotalMilliseconds
        [void]$stdoutCopyTask.GetAwaiter().GetResult()
        [void]$stderrCopyTask.GetAwaiter().GetResult()
        [void]$stdoutStream.Flush()
        [void]$stderrStream.Flush()
        [void]$stopwatch.Stop()

        $elapsedMilliseconds = [math]::Max(0.001, $stopwatch.Elapsed.TotalMilliseconds)
        $inputMiB = $InputBytes / 1MB
        $elapsedSeconds = $elapsedMilliseconds / 1000.0
        $stdoutBytes = $stdoutStream.Length
        $stderrBytes = $stderrStream.Length
        $errorText = ""
        if ($exitCode -ne 0 -and $stderrBytes -gt 0) {
            $errorText = [System.IO.File]::ReadAllText($stderrPath)
            if ($errorText.Length -gt 4000) { $errorText = $errorText.Substring(0, 4000) }
        }

        return [pscustomobject]@{
            operation = $Operation
            iteration = $Iteration
            executable = $Executable
            executable_sha256 = $ExecutableSha256
            configuration = $Configuration
            input_path = $InputFile
            input_sha256 = $InputSha256
            input_bytes = $InputBytes
            input_mib = [math]::Round($inputMiB, 3)
            elapsed_ms = [math]::Round($elapsedMilliseconds, 2)
            input_mib_per_second = [math]::Round(($inputMiB / $elapsedSeconds), 3)
            cpu_ms = [math]::Round($cpuMilliseconds, 2)
            cpu_cores_used_average = [math]::Round(($cpuMilliseconds / $elapsedMilliseconds), 3)
            peak_working_set_bytes = $peakWorkingSetBytes
            peak_working_set_mib = [math]::Round(($peakWorkingSetBytes / 1MB), 2)
            peak_private_bytes = $peakPrivateBytes
            peak_private_mib = [math]::Round(($peakPrivateBytes / 1MB), 2)
            peak_handle_count = $peakHandleCount
            resource_sample_count = $resourceSampleCount
            stdout_bytes = $stdoutBytes
            stderr_bytes = $stderrBytes
            exit_code = $exitCode
            successful = ($exitCode -eq 0)
            stdout_path = $stdoutPath
            stderr_path = $stderrPath
            error = $errorText
        }
    }
    finally {
        [void]$stopwatch.Stop()
        try {
            if ($process -ne $null -and -not $process.HasExited) {
                [void]$process.Kill()
                [void]$process.WaitForExit()
            }
        }
        catch {
        }
        if ($stdoutCopyTask -ne $null) {
            try { [void]$stdoutCopyTask.GetAwaiter().GetResult() } catch {}
        }
        if ($stderrCopyTask -ne $null) {
            try { [void]$stderrCopyTask.GetAwaiter().GetResult() } catch {}
        }
        [void]$stdoutStream.Dispose()
        [void]$stderrStream.Dispose()
        [void]$process.Dispose()
    }
}

$ComTraceExe = Resolve-InputFile -Path $ComTraceExe -Description "ComTrace"
$ComTraceArchiveExe = Resolve-InputFile -Path $ComTraceArchiveExe -Description "ComTraceArchive"
$EtlPath = Resolve-InputFile -Path $EtlPath -Description "ETL"
$CtraPath = Resolve-InputFile -Path $CtraPath -Description "CTRA"
$PePath = Resolve-InputFile -Path $PePath -Description "PE"

if (-not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) {
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
}
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path

$jobs = @(
    @{ Name = "etl-analysis-json"; Executable = $ComTraceExe; Arguments = @("--inspect", $EtlPath, "--analysis-json"); Input = $EtlPath },
    @{ Name = "ctra-inspect"; Executable = $ComTraceArchiveExe; Arguments = @("--inspect", $CtraPath); Input = $CtraPath },
    @{ Name = "pe-analysis-json"; Executable = $ComTraceExe; Arguments = @("--inspect-pe", $PePath, "--json"); Input = $PePath }
)

$inputMetadata = @{}
$executableMetadata = @{}
foreach ($job in $jobs) {
    if (-not $inputMetadata.ContainsKey($job.Input)) {
        $inputFile = Get-Item -LiteralPath $job.Input
        $inputMetadata[$job.Input] = [pscustomobject]@{
            path = $job.Input
            size_bytes = [long]$inputFile.Length
            sha256 = (Get-FileHash -LiteralPath $job.Input -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    }
    if (-not $executableMetadata.ContainsKey($job.Executable)) {
        $executableFile = Get-Item -LiteralPath $job.Executable
        $executableMetadata[$job.Executable] = [pscustomobject]@{
            path = $job.Executable
            size_bytes = [long]$executableFile.Length
            sha256 = (Get-FileHash -LiteralPath $job.Executable -Algorithm SHA256).Hash.ToLowerInvariant()
            file_version = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($job.Executable).FileVersion
            product_version = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($job.Executable).ProductVersion
            configuration = Split-Path -Path (Split-Path -Path $job.Executable -Parent) -Leaf
        }
    }
}

$results = @()
foreach ($job in $jobs) {
    $inputInfo = $inputMetadata[$job.Input]
    $executableInfo = $executableMetadata[$job.Executable]
    $inputBytes = $inputInfo.size_bytes
    Write-Host ("[{0}] input={1:N2} MiB, repeats={2}" -f $job.Name, ($inputBytes / 1MB), $RepeatCount)
    for ($iteration = 1; $iteration -le $RepeatCount; $iteration++) {
        Write-Host ("[{0}] run {1}/{2}" -f $job.Name, $iteration, $RepeatCount)
        $runOutput = @(Invoke-BenchmarkRun -Operation $job.Name -Executable $job.Executable -Arguments $job.Arguments -InputFile $job.Input -InputBytes $inputBytes -InputSha256 $inputInfo.sha256 -ExecutableSha256 $executableInfo.sha256 -Configuration $executableInfo.configuration -Iteration $iteration)
        $validRunOutput = @($runOutput | Where-Object { $null -ne $_ -and $null -ne $_.PSObject.Properties["operation"] })
        if ($validRunOutput.Count -ne 1) {
            throw ("Benchmark runner returned {0} valid result records for {1} run {2}; expected exactly one." -f $validRunOutput.Count, $job.Name, $iteration)
        }
        $result = $validRunOutput[0]
        $results += $result
        Write-Host ("  exit={0} elapsed={1:N2} ms throughput={2:N2} MiB/s peak_working_set={3:N2} MiB cpu={4:N2} ms" -f $result.exit_code, $result.elapsed_ms, $result.input_mib_per_second, $result.peak_working_set_mib, $result.cpu_ms)
        if (-not $result.successful) { Write-Warning ("{0} failed; see {1}" -f $job.Name, $result.stderr_path) }
    }
}

$expectedRunCount = $jobs.Count * $RepeatCount
if ($results.Count -ne $expectedRunCount) {
    throw ("Benchmark collected {0} result records; expected {1}." -f $results.Count, $expectedRunCount)
}

$summary = @()
foreach ($group in ($results | Group-Object -Property operation)) {
    $groupRuns = @($group.Group)
    $times = @($groupRuns | Sort-Object -Property elapsed_ms)
    $middle = [int][math]::Floor($times.Count / 2)
    if (($times.Count % 2) -eq 0) {
        $medianMilliseconds = ([double]$times[$middle - 1].elapsed_ms + [double]$times[$middle].elapsed_ms) / 2.0
    }
    else {
        $medianMilliseconds = [double]$times[$middle].elapsed_ms
    }

    $elapsedTotal = 0.0
    $throughputTotal = 0.0
    $cpuTotal = 0.0
    $peakWorkingSet = 0.0
    $peakPrivate = 0.0
    $peakHandles = 0
    $successfulRunCount = 0

    foreach ($run in $groupRuns) {
        $elapsedTotal += [double]$run.elapsed_ms
        $throughputTotal += [double]$run.input_mib_per_second
        $cpuTotal += [double]$run.cpu_ms
        if ([double]$run.peak_working_set_mib -gt $peakWorkingSet) {
            $peakWorkingSet = [double]$run.peak_working_set_mib
        }
        if ([double]$run.peak_private_mib -gt $peakPrivate) {
            $peakPrivate = [double]$run.peak_private_mib
        }
        if ([int]$run.peak_handle_count -gt $peakHandles) {
            $peakHandles = [int]$run.peak_handle_count
        }
        if ([bool]$run.successful) {
            $successfulRunCount++
        }
    }

    $runCount = $groupRuns.Count
    $summary += [pscustomobject]@{
        operation = $group.Name
        runs = $runCount
        successful_runs = $successfulRunCount
        median_elapsed_ms = [math]::Round($medianMilliseconds, 2)
        average_elapsed_ms = [math]::Round(($elapsedTotal / $runCount), 2)
        average_input_mib_per_second = [math]::Round(($throughputTotal / $runCount), 3)
        peak_working_set_mib = [math]::Round($peakWorkingSet, 2)
        peak_private_mib = [math]::Round($peakPrivate, 2)
        peak_handle_count = $peakHandles
        average_cpu_ms = [math]::Round(($cpuTotal / $runCount), 2)
    }
}

$report = [pscustomobject]@{
    schema_version = 1
    created_utc = [DateTime]::UtcNow.ToString("o")
    machine = $env:COMPUTERNAME
    os_version = [Environment]::OSVersion.Version.ToString()
    host_is_64_bit_os = [Environment]::Is64BitOperatingSystem
    host_process_architecture = $env:PROCESSOR_ARCHITECTURE
    repeat_count = $RepeatCount
    working_set_sample_interval_ms = 100
    inputs = @($inputMetadata.Values)
    executables = @($executableMetadata.Values)
    measurement_notes = @(
        "Wall time and process CPU time include process startup and CLI output serialization.",
        "Peak working set, private bytes, and handle count are sampled every 100 ms and may miss shorter peaks.",
        "Input MiB/s divides complete input file size by wall time; it is comparative, not a parser-only throughput guarantee.",
        "Input and executable SHA-256 hashes identify the exact files measured.",
        "Each repetition is a separate process; peak metrics describe individual process runs, not same-process leak growth.",
        "Use the same machine, build configuration, power profile, and input hashes when comparing revisions."
    )
    summary = $summary
    runs = $results
}

$reportPath = Join-Path $OutputDirectory "benchmark-report.json"
$csvPath = Join-Path $OutputDirectory "benchmark-runs.csv"
$json = ConvertTo-Json -InputObject $report -Depth 6
[System.IO.File]::WriteAllText($reportPath, $json, [System.Text.UTF8Encoding]::new($false))
$results | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8

Write-Host ""
Write-Host "Benchmark summary"
$summary | Format-Table -AutoSize | Out-Host
Write-Host "JSON report: $reportPath"
Write-Host "CSV report:  $csvPath"
Write-Host "Raw stdout/stderr files are retained in: $OutputDirectory"

$failedRuns = @($results | Where-Object { -not $_.successful })
if ($failedRuns.Count -gt 0) {
    throw "$($failedRuns.Count) benchmark run(s) failed. Review benchmark-report.json and the associated stderr files."
}
