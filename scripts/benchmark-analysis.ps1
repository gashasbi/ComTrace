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
        [int]$Iteration
    )

    $stdoutPath = Join-Path $OutputDirectory ("{0}-run-{1}.stdout.txt" -f $Operation, $Iteration)
    $stderrPath = Join-Path $OutputDirectory ("{0}-run-{1}.stderr.txt" -f $Operation, $Iteration)
    $quotedArguments = foreach ($argument in $Arguments) { ConvertTo-NativeArgument -Argument $argument }
    $argumentLine = [string]::Join(" ", [string[]]$quotedArguments)
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    $process = Start-Process -FilePath $Executable -ArgumentList $argumentLine -PassThru -NoNewWindow -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath -ErrorAction Stop

    $peakWorkingSetBytes = [long]0
    try {
        try { $peakWorkingSetBytes = [long]$process.WorkingSet64 } catch { $peakWorkingSetBytes = [long]0 }
        while ($true) {
            $process.Refresh()
            if ($process.HasExited) { break }
            try {
                $workingSet = [long]$process.WorkingSet64
                if ($workingSet -gt $peakWorkingSetBytes) { $peakWorkingSetBytes = $workingSet }
            }
            catch {
            }
            Start-Sleep -Milliseconds 100
        }

        $process.WaitForExit()
        $stopwatch.Stop()
        $process.Refresh()
        try {
            $finalWorkingSetBytes = [long]$process.WorkingSet64
            if ($finalWorkingSetBytes -gt $peakWorkingSetBytes) { $peakWorkingSetBytes = $finalWorkingSetBytes }
        }
        catch {
        }

        $elapsedMilliseconds = [math]::Max(0.001, $stopwatch.Elapsed.TotalMilliseconds)
        $inputMiB = $InputBytes / 1MB
        $elapsedSeconds = $elapsedMilliseconds / 1000.0
        $stdoutBytes = if (Test-Path -LiteralPath $stdoutPath) { (Get-Item -LiteralPath $stdoutPath).Length } else { [long]0 }
        $stderrBytes = if (Test-Path -LiteralPath $stderrPath) { (Get-Item -LiteralPath $stderrPath).Length } else { [long]0 }
        $errorText = ""
        if ($process.ExitCode -ne 0 -and (Test-Path -LiteralPath $stderrPath)) {
            $errorText = [System.IO.File]::ReadAllText($stderrPath)
            if ($errorText.Length -gt 4000) { $errorText = $errorText.Substring(0, 4000) }
        }

        return [pscustomobject]@{
            operation = $Operation
            iteration = $Iteration
            executable = $Executable
            input_path = $InputFile
            input_bytes = $InputBytes
            input_mib = [math]::Round($inputMiB, 3)
            elapsed_ms = [math]::Round($elapsedMilliseconds, 2)
            input_mib_per_second = [math]::Round(($inputMiB / $elapsedSeconds), 3)
            cpu_ms = [math]::Round($process.TotalProcessorTime.TotalMilliseconds, 2)
            cpu_cores_used_average = [math]::Round(($process.TotalProcessorTime.TotalMilliseconds / $elapsedMilliseconds), 3)
            peak_working_set_bytes = $peakWorkingSetBytes
            peak_working_set_mib = [math]::Round(($peakWorkingSetBytes / 1MB), 2)
            stdout_bytes = $stdoutBytes
            stderr_bytes = $stderrBytes
            exit_code = $process.ExitCode
            successful = ($process.ExitCode -eq 0)
            stdout_path = $stdoutPath
            stderr_path = $stderrPath
            error = $errorText
        }
    }
    finally {
        $stopwatch.Stop()
        $process.Dispose()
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

$results = @()
foreach ($job in $jobs) {
    $inputBytes = (Get-Item -LiteralPath $job.Input).Length
    Write-Host ("[{0}] input={1:N2} MiB, repeats={2}" -f $job.Name, ($inputBytes / 1MB), $RepeatCount)
    for ($iteration = 1; $iteration -le $RepeatCount; $iteration++) {
        Write-Host ("[{0}] run {1}/{2}" -f $job.Name, $iteration, $RepeatCount)
        $result = Invoke-BenchmarkRun -Operation $job.Name -Executable $job.Executable -Arguments $job.Arguments -InputFile $job.Input -InputBytes $inputBytes -Iteration $iteration
        $results += $result
        Write-Host ("  exit={0} elapsed={1:N2} ms throughput={2:N2} MiB/s peak_working_set={3:N2} MiB cpu={4:N2} ms" -f $result.exit_code, $result.elapsed_ms, $result.input_mib_per_second, $result.peak_working_set_mib, $result.cpu_ms)
        if (-not $result.successful) { Write-Warning ("{0} failed; see {1}" -f $job.Name, $result.stderr_path) }
    }
}

$summary = @()
foreach ($group in ($results | Group-Object -Property operation)) {
    $times = @($group.Group | Sort-Object -Property elapsed_ms)
    $middle = [int][math]::Floor($times.Count / 2)
    if (($times.Count % 2) -eq 0) {
        $medianMilliseconds = ($times[$middle - 1].elapsed_ms + $times[$middle].elapsed_ms) / 2.0
    }
    else {
        $medianMilliseconds = $times[$middle].elapsed_ms
    }
    $successfulRuns = @($group.Group | Where-Object { $_.successful })
    $summary += [pscustomobject]@{
        operation = $group.Name
        runs = $group.Count
        successful_runs = $successfulRuns.Count
        median_elapsed_ms = [math]::Round($medianMilliseconds, 2)
        average_elapsed_ms = [math]::Round((($group.Group | Measure-Object -Property elapsed_ms -Average).Average), 2)
        average_input_mib_per_second = [math]::Round((($group.Group | Measure-Object -Property input_mib_per_second -Average).Average), 3)
        peak_working_set_mib = [math]::Round((($group.Group | Measure-Object -Property peak_working_set_mib -Maximum).Maximum), 2)
        average_cpu_ms = [math]::Round((($group.Group | Measure-Object -Property cpu_ms -Average).Average), 2)
    }
}

$report = [pscustomobject]@{
    schema_version = 1
    created_utc = [DateTime]::UtcNow.ToString("o")
    machine = $env:COMPUTERNAME
    os_version = [Environment]::OSVersion.Version.ToString()
    process_architecture_64_bit = [Environment]::Is64BitProcess
    repeat_count = $RepeatCount
    working_set_sample_interval_ms = 100
    measurement_notes = @(
        "Wall time and process CPU time include process startup and CLI output serialization.",
        "Peak working set is sampled every 100 ms and may miss shorter peaks.",
        "Input MiB/s divides complete input file size by wall time; it is comparative, not a parser-only throughput guarantee.",
        "Use the same machine, build configuration, power profile, and input files when comparing revisions."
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
