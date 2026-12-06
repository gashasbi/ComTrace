param(
    [Parameter(Mandatory = $true)]
    [string]$ComTraceExe,

    [Parameter(Mandatory = $true)]
    [string]$ComTraceArchiveExe,

    [string]$ComTraceOleActivityFixtureExe,

    [string]$EtlPath,

    [string]$OutputDirectory = (Join-Path (Get-Location).Path "comtrace-validation"),

    [ValidateRange(1, 10000)]
    [int]$InspectSampleLimit = 100,

    [ValidateRange(300, 3600)]
    [int]$InspectionTimeoutSeconds = 900,

    [string]$InspectReportPath,

    [ValidateRange(10, 3600)]
    [int]$CaptureSeconds = 30,

    [switch]$AllowMissingOleEvents,

    [switch]$InteractiveOleValidation
)

$ErrorActionPreference = "Stop"

function New-ProviderValidationStatus {
    param(
        [string]$ProviderGuid,
        [UInt64]$EventsObserved,
        [UInt64]$ClassifiedEventsInSample,
        [bool]$RequiredForValidation,
        [string]$Note,
        [int]$SampleLimit = 10000,
        [switch]$ClassificationNotMeasured
    )

    $sampleCapped = $EventsObserved -gt [UInt64]$SampleLimit
    if ($EventsObserved -eq 0) {
        $classificationStatus = "NOT_EMITTED"
    }
    elseif ($ClassificationNotMeasured) {
        $classificationStatus = "PRESENT_NOT_MEASURED"
    }
    elseif ($sampleCapped -and $ClassifiedEventsInSample -eq 0) {
        $classificationStatus = "PRESENT_UNCLASSIFIED_SAMPLE_CAPPED"
    }
    elseif ($sampleCapped -and $ClassifiedEventsInSample -lt [UInt64]$SampleLimit) {
        $classificationStatus = "PARTIALLY_CLASSIFIED_SAMPLE_CAPPED"
    }
    elseif ($sampleCapped) {
        $classificationStatus = "CLASSIFICATION_SAMPLE_CAPPED"
    }
    elseif ($ClassifiedEventsInSample -eq 0) {
        $classificationStatus = "PRESENT_UNCLASSIFIED"
    }
    elseif ($ClassifiedEventsInSample -lt $EventsObserved) {
        $classificationStatus = "PARTIALLY_CLASSIFIED"
    }
    else {
        $classificationStatus = "CLASSIFIED"
    }

    return [ordered]@{
        provider_guid = $ProviderGuid
        required_for_validation = $RequiredForValidation
        events_observed = $EventsObserved
        classified_events_in_sample = $ClassifiedEventsInSample
        search_sample_limit = $SampleLimit
        search_sample_capped = $sampleCapped
        classification_status = $classificationStatus
        note = $Note
    }
}

function ConvertTo-NativeArgument {
    param([string]$Argument)

    $builder = New-Object System.Text.StringBuilder
    [void]$builder.Append('"')
    $backslashes = 0

    foreach ($character in $Argument.ToCharArray()) {
        if ($character -eq '\') {
            $backslashes++
            continue
        }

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

function Invoke-NativeCommand {
    param(
        [string]$Executable,
        [string[]]$Arguments,
        [string]$Description,
        [int]$TimeoutSeconds = 300
    )

    Write-Host "[$Description] starting."
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $Executable
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true

    if ($Arguments -and $Arguments.Count -gt 0) {
        $quotedArguments = foreach ($argument in $Arguments) {
            ConvertTo-NativeArgument $argument
        }
        $startInfo.Arguments = [string]::Join(" ", [string[]]$quotedArguments)
    }
    else {
        $startInfo.Arguments = ""
    }

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

    try {
        if (-not $process.Start()) {
            throw "$Description could not start."
        }

        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()

        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            $null = & "$env:WINDIR\System32\taskkill.exe" /PID $process.Id /T /F
            $process.WaitForExit()
            $stdout = $stdoutTask.GetAwaiter().GetResult()
            $stderr = $stderrTask.GetAwaiter().GetResult()
            throw "$Description exceeded its $TimeoutSeconds second timeout.$([Environment]::NewLine)$stdout$([Environment]::NewLine)$stderr"
        }

        $process.WaitForExit()
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        $exitCode = $process.ExitCode
        $text = "$stdout$stderr".TrimEnd()

        if ($exitCode -ne 0) {
            throw "$Description failed with exit code $exitCode.$([Environment]::NewLine)$text"
        }

        Write-Host "[$Description] completed in $([math]::Round($stopwatch.Elapsed.TotalSeconds, 1)) seconds."
        return $text
    }
    finally {
        $stopwatch.Stop()
        $process.Dispose()
    }
}

function Release-ComObject {
    param([object]$Value)

    if ($null -ne $Value -and [Runtime.InteropServices.Marshal]::IsComObject($Value)) {
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($Value)
    }
}

function Invoke-ComActivation {
    param(
        [string]$ProgId,
        [scriptblock]$Action,
        [System.Collections.Generic.List[string]]$Failures
    )

    $instance = $null

    Write-Host "[COM activation] $ProgId starting."

    try {
        $instance = New-Object -ComObject $ProgId
        & $Action $instance
        Write-Host "[COM activation] $ProgId succeeded."
        return $true
    }
    catch {
        [void]$Failures.Add("$ProgId : $($_.Exception.Message)")
        Write-Host "[COM activation] $ProgId failed: $($_.Exception.Message)"
        return $false
    }
    finally {
        Release-ComObject $instance
    }
}

if (-not [Environment]::Is64BitProcess) {
    throw "Run this script from 64-bit PowerShell."
}

if (-not (Test-Path -LiteralPath $ComTraceExe -PathType Leaf)) {
    throw "ComTrace.exe was not found: $ComTraceExe"
}

if (-not (Test-Path -LiteralPath $ComTraceArchiveExe -PathType Leaf)) {
    throw "ComTraceArchive.exe was not found: $ComTraceArchiveExe"
}

$ComTraceExe = (Resolve-Path -LiteralPath $ComTraceExe).Path
$ComTraceArchiveExe = (Resolve-Path -LiteralPath $ComTraceArchiveExe).Path
$captureNewTrace = [string]::IsNullOrWhiteSpace($EtlPath)

if ([string]::IsNullOrWhiteSpace($ComTraceOleActivityFixtureExe)) {
    $ComTraceOleActivityFixtureExe = Join-Path (Split-Path -Parent $ComTraceExe) "ComTraceOleActivityFixture.exe"
}

if ($captureNewTrace) {
    if (-not (Test-Path -LiteralPath $ComTraceOleActivityFixtureExe -PathType Leaf)) {
        throw "ComTraceOleActivityFixture.exe was not found: $ComTraceOleActivityFixtureExe"
    }

    $ComTraceOleActivityFixtureExe = (Resolve-Path -LiteralPath $ComTraceOleActivityFixtureExe).Path
}

New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path

$runId = Get-Date -Format "yyyyMMdd-HHmmss"
$osInfo = Get-CimInstance -ClassName Win32_OperatingSystem
$isAdministrator = ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$environmentInfo = [ordered]@{
    windows_caption = $osInfo.Caption
    windows_version = $osInfo.Version
    windows_build = $osInfo.BuildNumber
    os_architecture = $osInfo.OSArchitecture
    process_is_64_bit = [Environment]::Is64BitProcess
    process_architecture = $env:PROCESSOR_ARCHITECTURE
    powershell_version = $PSVersionTable.PSVersion.ToString()
    elevated = $isAdministrator
}
$archivePath = Join-Path $OutputDirectory "comtrace-$runId.ctra"
$inspectPath = Join-Path $OutputDirectory "comtrace-$runId-inspect.txt"
$analysisJsonPath = Join-Path $OutputDirectory "comtrace-$runId-analysis.json"
$searchPath = Join-Path $OutputDirectory "comtrace-$runId-com-search.txt"
$oleSearchPath = Join-Path $OutputDirectory "comtrace-$runId-ole-search.txt"
$rundownSearchPath = Join-Path $OutputDirectory "comtrace-$runId-com-rundown-search.txt"
$comRuntimeSearchPath = Join-Path $OutputDirectory "comtrace-$runId-com-runtime-search.txt"
$rpcSearchPath = Join-Path $OutputDirectory "comtrace-$runId-rpc-search.txt"
$rpcssSearchPath = Join-Path $OutputDirectory "comtrace-$runId-rpcss-search.txt"
$oleFixturePath = Join-Path $OutputDirectory "comtrace-$runId-ole-fixture.txt"
$archiveInspectPath = Join-Path $OutputDirectory "comtrace-$runId-archive-inspect.txt"
$comparePath = Join-Path $OutputDirectory "comtrace-$runId-compare.json"
$summaryPath = Join-Path $OutputDirectory "comtrace-$runId-validation.json"

$activationCount = 0
$activationFailures = New-Object 'System.Collections.Generic.List[string]'

if ($InteractiveOleValidation -and (-not [string]::IsNullOrWhiteSpace($EtlPath) -or $AllowMissingOleEvents)) {
    throw "Interactive OLE validation requires a new capture and cannot be combined with -AllowMissingOleEvents."
}

if ([string]::IsNullOrWhiteSpace($EtlPath)) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)

    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "ETW capture requires an elevated PowerShell. Re-run this script as Administrator."
    }

    $EtlPath = Join-Path $OutputDirectory "comtrace-$runId-real.etl"
    $captureOutputPath = Join-Path $OutputDirectory "comtrace-$runId-capture.txt"
    $captureErrorPath = Join-Path $OutputDirectory "comtrace-$runId-capture-error.txt"
    $captureArguments = '--capture {0} "{1}"' -f $CaptureSeconds, $EtlPath

    $captureProcess = Start-Process -FilePath $ComTraceExe -ArgumentList $captureArguments -PassThru -RedirectStandardOutput $captureOutputPath -RedirectStandardError $captureErrorPath

    try {
    $captureStarted = $false
    $startupDeadline = (Get-Date).AddSeconds(20)

    while ((Get-Date) -lt $startupDeadline -and -not $captureProcess.HasExited) {
        if (Test-Path -LiteralPath $captureOutputPath) {
            $captureText = Get-Content -LiteralPath $captureOutputPath -Raw
            if ($captureText -match "ETW capture started") {
                $captureStarted = $true
                break
            }
        }

        Start-Sleep -Milliseconds 200
    }

    if (-not $captureStarted) {
        if (-not $captureProcess.HasExited) {
            [void]$captureProcess.WaitForExit(5000)
        }

        $captureText = ""
        $captureErrorText = ""

        if (Test-Path -LiteralPath $captureOutputPath) {
            $captureText = Get-Content -LiteralPath $captureOutputPath -Raw
        }
        if (Test-Path -LiteralPath $captureErrorPath) {
            $captureErrorText = Get-Content -LiteralPath $captureErrorPath -Raw
        }

        throw "ComTrace could not start ETW capture.$([Environment]::NewLine)$captureText$([Environment]::NewLine)$captureErrorText"
    }

    Write-Host "ETW capture is running. Generating COM activity."

    for ($index = 1; $index -le 5; $index++) {
        $value = "ComTrace-$index"

        if (Invoke-ComActivation -ProgId "Shell.Application" -Failures $activationFailures -Action {
                param($com)
                $folder = $com.NameSpace($env:TEMP)
                if ($null -eq $folder) {
                    throw "Shell.Application did not return the temporary folder."
                }
                Release-ComObject $folder
            }) {
            $activationCount++
        }

        if (Invoke-ComActivation -ProgId "Scripting.Dictionary" -Failures $activationFailures -Action {
                param($com)
                $com.Add($value, $index)
                if ([int]$com.Item($value) -ne $index) {
                    throw "Scripting.Dictionary returned an unexpected value."
                }
            }) {
            $activationCount++
        }

        if (Invoke-ComActivation -ProgId "WScript.Shell" -Failures $activationFailures -Action {
                param($com)
                $expanded = $com.ExpandEnvironmentStrings("%TEMP%")
                if ([string]::IsNullOrWhiteSpace($expanded)) {
                    throw "WScript.Shell returned an empty environment variable."
                }
            }) {
            $activationCount++
        }
    }

    Write-Host "Generating OLE data-object and drop-target activity."
    $oleFixtureArguments = @()
    if ($InteractiveOleValidation) {
        $oleFixtureArguments = @("--interactive")
    }
    $oleFixtureOutput = Invoke-NativeCommand -Executable $ComTraceOleActivityFixtureExe -Arguments $oleFixtureArguments -Description "OLE data-object activity fixture" -TimeoutSeconds 60
    Set-Content -LiteralPath $oleFixturePath -Value $oleFixtureOutput -Encoding UTF8

    if ($oleFixtureOutput -notmatch "OLE IDataObject activity succeeded" -or
        $oleFixtureOutput -notmatch "OLE drop target registration succeeded") {
        throw "The OLE activity fixture did not complete its data-object and drop-target checks. Review $oleFixturePath"
    }

    if ($InteractiveOleValidation) {
        if ($oleFixtureOutput -notmatch "OLE clipboard API activity succeeded") {
            throw "The interactive OLE fixture did not complete its clipboard checks. Review $oleFixturePath"
        }

        Write-Host "The fixture exercised the OLE clipboard APIs."
        Write-Host "Perform a real clipboard copy/paste and a real drag-and-drop operation now."
        Write-Host "Keep both operations within the configured capture window."
        [void](Read-Host "Press Enter after completing the OLE operations")
    }

    $captureWaitCompleted = $captureProcess.WaitForExit(($CaptureSeconds + 90) * 1000)
    $captureProcess.Refresh()

    if (-not $captureWaitCompleted -and -not $captureProcess.HasExited) {
        throw "ETW capture did not finish within the expected time. Process ID: $($captureProcess.Id)"
    }

    if (-not $captureProcess.HasExited) {
        throw "ETW capture process has not exited. Process ID: $($captureProcess.Id)"
    }

    $captureExitCode = $captureProcess.ExitCode
    if ([string]::IsNullOrWhiteSpace([string]$captureExitCode)) {
        $captureText = Get-Content -LiteralPath $captureOutputPath -Raw
        if ($captureText -match "Trace finalized\." -and (Test-Path -LiteralPath $EtlPath -PathType Leaf)) { $captureExitCode = 0 }
    }
    if ($captureExitCode -ne 0) {
        $captureText = Get-Content -LiteralPath $captureOutputPath -Raw
        $captureErrorText = Get-Content -LiteralPath $captureErrorPath -Raw
        throw "ETW capture failed with exit code $captureExitCode.$([Environment]::NewLine)$captureText$([Environment]::NewLine)$captureErrorText"
    }

    if ($activationCount -eq 0) {
        throw "None of the built-in COM activation tests succeeded. ETL was preserved at $EtlPath"
    }
}
finally {
    if ($captureStarted -and $null -ne $captureProcess) {
        $sessionOutput = & "$env:WINDIR\System32\logman.exe" query "ComTrace COM Perf Capture" -ets 2>&1
        if ($LASTEXITCODE -eq 0) {
            $logmanOutput = & "$env:WINDIR\System32\logman.exe" stop "ComTrace COM Perf Capture" -ets 2>&1
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "Unable to stop the ComTrace ETW session during cleanup: $($logmanOutput -join ' ')"
            }
        }
        $captureProcess.Refresh()
        if (-not $captureProcess.HasExited -and -not $captureProcess.WaitForExit(15000)) {
            $sessionOutput = & "$env:WINDIR\System32\logman.exe" query "ComTrace COM Perf Capture" -ets 2>&1
            if ($LASTEXITCODE -ne 0) {
                Stop-Process -Id $captureProcess.Id -Force -ErrorAction SilentlyContinue
                [void]$captureProcess.WaitForExit(5000)
            }
        }
        $captureProcess.Refresh()
        if ($captureProcess.HasExited) {
            $captureProcess.Dispose()
        }
    }
}
}
else {
    if (-not (Test-Path -LiteralPath $EtlPath -PathType Leaf)) {
        throw "ETL input was not found: $EtlPath"
    }

    $EtlPath = (Resolve-Path -LiteralPath $EtlPath).Path
}

if (-not (Test-Path -LiteralPath $EtlPath -PathType Leaf)) {
    throw "ETL capture did not create an input file: $EtlPath"
}

if ([string]::IsNullOrWhiteSpace($InspectReportPath)) {
    Write-Host "Inspecting ETL."
    $inspectOutput = Invoke-NativeCommand -Executable $ComTraceExe -Arguments @("--inspect", $EtlPath, [string]$InspectSampleLimit) -Description "ETL inspection" -TimeoutSeconds $InspectionTimeoutSeconds
    Set-Content -LiteralPath $inspectPath -Value $inspectOutput -Encoding UTF8
}
else {
    if (-not (Test-Path -LiteralPath $InspectReportPath -PathType Leaf)) {
        throw "ETL inspection report was not found: $InspectReportPath"
    }

    $inspectPath = (Resolve-Path -LiteralPath $InspectReportPath).Path
    Write-Host "Using existing ETL inspection report."
    $inspectOutput = Get-Content -LiteralPath $inspectPath -Raw
    if ([string]::IsNullOrWhiteSpace($inspectOutput)) {
        throw "ETL inspection report is empty: $inspectPath"
    }
}

Write-Host "Exporting ETL analysis JSON."
$analysisJsonOutput = Invoke-NativeCommand -Executable $ComTraceExe -Arguments @("--inspect", $EtlPath, "--analysis-json") -Description "ETL analysis JSON export" -TimeoutSeconds $InspectionTimeoutSeconds
Set-Content -LiteralPath $analysisJsonPath -Value $analysisJsonOutput -Encoding UTF8
try {
    $analysisDocument = $analysisJsonOutput | ConvertFrom-Json
}
catch {
    throw "ETL analysis JSON could not be parsed: $($_.Exception.Message)"
}
if ($analysisDocument.schema_id -ne "comtrace.analysis" -or
    $analysisDocument.schema_version -ne 1 -or
    [string]::IsNullOrWhiteSpace([string]$analysisDocument.document_id) -or
    $null -eq $analysisDocument.created_at -or
    $analysisDocument.sources.Count -ne 1 -or
    $analysisDocument.sources[0].kind -ne "etl" -or
    $analysisDocument.evidence.Count -eq 0 -or
    $analysisDocument.entities.Count -eq 0) {
    throw "ETL analysis JSON omitted its schema, document metadata, ETL source, evidence, or derived entities. Review $analysisJsonPath"
}

$traceMetadata = $analysisDocument.sources[0].metadata
$analysisTraceClockDomain = [string]$traceMetadata.trace_clock_domain
$traceFrequencyText = [string]$traceMetadata.timestamp_frequency_hz
$traceEventsLostText = [string]$traceMetadata.events_lost
$traceBuffersLostText = [string]$traceMetadata.buffers_lost
if ($analysisTraceClockDomain -ne "etw_qpc" -or
    $traceFrequencyText -notmatch "^\d+$" -or [UInt64]$traceFrequencyText -eq 0 -or
    $traceEventsLostText -notmatch "^\d+$" -or $traceBuffersLostText -notmatch "^\d+$") {
    throw "ETL analysis JSON omitted valid QPC clock metadata or ETW loss counters. Review $analysisJsonPath"
}
$analysisTraceFrequencyHz = [UInt64]$traceFrequencyText
$analysisEtlEventsLost = [UInt64]$traceEventsLostText
$analysisEtlBuffersLost = [UInt64]$traceBuffersLostText

$analysisSourceIds = @{}
foreach ($source in $analysisDocument.sources) {
    $sourceId = [string]$source.source_id
    if ([string]::IsNullOrWhiteSpace($sourceId) -or $analysisSourceIds.ContainsKey($sourceId)) {
        throw "ETL analysis JSON contains an empty or duplicate source ID: $sourceId"
    }
    $analysisSourceIds[$sourceId] = $true
}

$analysisEvidenceIds = @{}
foreach ($evidence in $analysisDocument.evidence) {
    $evidenceId = [string]$evidence.evidence_id
    if ([string]::IsNullOrWhiteSpace($evidenceId) -or $analysisEvidenceIds.ContainsKey($evidenceId)) {
        throw "ETL analysis JSON contains an empty or duplicate evidence ID: $evidenceId"
    }
    if ($null -eq $evidence.source_references -or $evidence.source_references.Count -eq 0) {
        throw "ETL analysis evidence $evidenceId has no source references."
    }
    foreach ($reference in $evidence.source_references) {
        $sourceId = [string]$reference.source_id
        if (-not $analysisSourceIds.ContainsKey($sourceId)) {
            throw "ETL analysis evidence $evidenceId refers to an unknown source: $sourceId"
        }
    }
    $analysisEvidenceIds[$evidenceId] = $true
}

$analysisEntityIds = @{}
foreach ($entity in $analysisDocument.entities) {
    $entityId = [string]$entity.entity_id
    if ([string]::IsNullOrWhiteSpace($entityId) -or $analysisEntityIds.ContainsKey($entityId)) {
        throw "ETL analysis JSON contains an empty or duplicate entity ID: $entityId"
    }
    foreach ($evidenceId in @($entity.evidence_ids)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$evidenceId) -and
            -not $analysisEvidenceIds.ContainsKey([string]$evidenceId)) {
            throw "ETL analysis entity $entityId refers to unknown evidence: $evidenceId"
        }
    }
    $analysisEntityIds[$entityId] = $true
}

$analysisRelationshipIds = @{}
foreach ($relationship in $analysisDocument.relationships) {
    $relationshipId = [string]$relationship.relationship_id
    if ([string]::IsNullOrWhiteSpace($relationshipId) -or
        $analysisRelationshipIds.ContainsKey($relationshipId)) {
        throw "ETL analysis JSON contains an empty or duplicate relationship ID: $relationshipId"
    }
    if (-not $analysisEntityIds.ContainsKey([string]$relationship.source_entity_id) -or
        -not $analysisEntityIds.ContainsKey([string]$relationship.target_entity_id)) {
        throw "ETL analysis relationship $relationshipId has an unresolved entity endpoint."
    }
    if ($null -eq $relationship.evidence_ids -or $relationship.evidence_ids.Count -eq 0) {
        throw "ETL analysis relationship $relationshipId has no evidence references."
    }
    foreach ($evidenceId in $relationship.evidence_ids) {
        if (-not $analysisEvidenceIds.ContainsKey([string]$evidenceId)) {
            throw "ETL analysis relationship $relationshipId refers to unknown evidence: $evidenceId"
        }
    }
    $analysisRelationshipIds[$relationshipId] = $true
}

$analysisEntityCount = [UInt64]$analysisDocument.entities.Count
$analysisEvidenceCount = [UInt64]$analysisDocument.evidence.Count
$analysisRelationshipCount = [UInt64]$analysisDocument.relationships.Count
$analysisRuntimeModuleCount = [UInt64]@($analysisDocument.entities | Where-Object { $_.type -eq "runtime_module_event" }).Count
if ($captureNewTrace -and $analysisRuntimeModuleCount -eq 0) {
    throw "The fresh ETL capture contained no kernel image load/unload observations. Review $analysisJsonPath and confirm the system logger enabled EVENT_TRACE_FLAG_IMAGE_LOAD."
}
Remove-Variable analysisJsonOutput, analysisDocument

$rpcTimelineMatch = [regex]::Match(
    $inspectOutput,
    "(?ms)RPC call timeline summary.*?RPC timeline records:\s*(\d+).*?Matched RPC calls:\s*(\d+).*?Matched by ActivityId:\s*(\d+).*?Matched by RelatedActivityId:\s*(\d+).*?Matched by process/thread/operation:\s*(\d+).*?Incomplete RPC starts:\s*(\d+).*?Unmatched RPC stops:\s*(\d+).*?RPC events without ActivityId:\s*(\d+).*?Correlated client/server calls:\s*(\d+).*?Correlated by endpoint/time:\s*(\d+).*?Ambiguous client/server candidates:\s*(\d+).*?Failed RPC calls:\s*(\d+).*?RPC calls without status:\s*(\d+).*?Invalid duration timestamp orders:\s*(\d+).*?Linked RPCSS endpoints:\s*(\d+).*?Ambiguous RPCSS endpoint links:\s*(\d+).*?Linked COM operations:\s*(\d+).*?Ambiguous COM operation links:\s*(\d+).*?Ambiguous RPC stop matches:\s*(\d+)"
)
if (-not $rpcTimelineMatch.Success) {
    throw "The RPC call timeline summary did not contain all correlation and outcome counters. Review $inspectPath"
}

$rpcTimelineRecords = [UInt64]::Parse($rpcTimelineMatch.Groups[1].Value)
$rpcTimelineMatched = [UInt64]::Parse($rpcTimelineMatch.Groups[2].Value)
$rpcTimelineMatchedByActivity = [UInt64]::Parse($rpcTimelineMatch.Groups[3].Value)
$rpcTimelineMatchedByRelatedActivity = [UInt64]::Parse($rpcTimelineMatch.Groups[4].Value)
$rpcTimelineMatchedByProcessThread = [UInt64]::Parse($rpcTimelineMatch.Groups[5].Value)
$rpcTimelineIncompleteStarts = [UInt64]::Parse($rpcTimelineMatch.Groups[6].Value)
$rpcTimelineUnmatchedStops = [UInt64]::Parse($rpcTimelineMatch.Groups[7].Value)
$rpcTimelineMissingActivity = [UInt64]::Parse($rpcTimelineMatch.Groups[8].Value)
$rpcClientServerCorrelations = [UInt64]::Parse($rpcTimelineMatch.Groups[9].Value)
$rpcClientServerEndpointTimeCorrelations = [UInt64]::Parse($rpcTimelineMatch.Groups[10].Value)
$rpcClientServerAmbiguous = [UInt64]::Parse($rpcTimelineMatch.Groups[11].Value)
$rpcFailedCalls = [UInt64]::Parse($rpcTimelineMatch.Groups[12].Value)
$rpcCallsWithoutStatus = [UInt64]::Parse($rpcTimelineMatch.Groups[13].Value)
$rpcInvalidDurations = [UInt64]::Parse($rpcTimelineMatch.Groups[14].Value)
$rpcLinkedEndpoints = [UInt64]::Parse($rpcTimelineMatch.Groups[15].Value)
$rpcAmbiguousEndpointLinks = [UInt64]::Parse($rpcTimelineMatch.Groups[16].Value)
$rpcLinkedComOperations = [UInt64]::Parse($rpcTimelineMatch.Groups[17].Value)
$rpcAmbiguousComLinks = [UInt64]::Parse($rpcTimelineMatch.Groups[18].Value)
$rpcAmbiguousStops = [UInt64]::Parse($rpcTimelineMatch.Groups[19].Value)

$rpcTimelineMatchTotal = $rpcTimelineMatchedByActivity +
                         $rpcTimelineMatchedByRelatedActivity +
                         $rpcTimelineMatchedByProcessThread
if ($rpcTimelineMatchTotal -ne $rpcTimelineMatched -or
    ($rpcTimelineMatched + $rpcTimelineIncompleteStarts + $rpcTimelineUnmatchedStops) -ne $rpcTimelineRecords -or
    $rpcClientServerCorrelations -gt [Math]::Floor($rpcTimelineMatched / 2) -or
    $rpcAmbiguousStops -gt $rpcTimelineUnmatchedStops -or
    $rpcLinkedEndpoints -gt $rpcTimelineRecords -or
    $rpcLinkedComOperations -gt $rpcTimelineRecords) {
    throw "RPC timeline match, cross-process, or evidence-link counters are inconsistent. Review $inspectPath"
}

$rpcssTimelineMatch = [regex]::Match(
    $inspectOutput,
    "(?ms)RPCSS endpoint registration summary.*?Endpoint records:\s*(\d+).*?Registrations observed:\s*(\d+).*?Unregistrations observed:\s*(\d+).*?Active registrations:\s*(\d+).*?Unmatched unregistrations:\s*(\d+).*?Duplicate registrations:\s*(\d+)"
)
if (-not $rpcssTimelineMatch.Success) {
    throw "The RPCSS endpoint registration summary did not contain all lifecycle counters. Review $inspectPath"
}

$rpcssEndpointRecords = [UInt64]::Parse($rpcssTimelineMatch.Groups[1].Value)
$rpcssRegistrations = [UInt64]::Parse($rpcssTimelineMatch.Groups[2].Value)
$rpcssUnregistrations = [UInt64]::Parse($rpcssTimelineMatch.Groups[3].Value)
$rpcssActiveRegistrations = [UInt64]::Parse($rpcssTimelineMatch.Groups[4].Value)
$rpcssUnmatchedUnregistrations = [UInt64]::Parse($rpcssTimelineMatch.Groups[5].Value)
$rpcssDuplicateRegistrations = [UInt64]::Parse($rpcssTimelineMatch.Groups[6].Value)

if ($rpcssActiveRegistrations -gt $rpcssEndpointRecords -or
    $rpcssRegistrations -gt ($rpcssEndpointRecords + $rpcssDuplicateRegistrations) -or
    $rpcssUnregistrations -gt $rpcssEndpointRecords) {
    throw "RPCSS endpoint registration counters are inconsistent. Review $inspectPath"
}

$protocolNodeMatch = [regex]::Match(
    $inspectOutput,
    "Protocol nodes:\s*rpc_calls=(\d+)\s+rpc_interfaces=(\d+)\s+dde_conversations=(\d+)\s+dde_transactions=(\d+)\s+dde_callbacks=(\d+)"
)
$oleNodeMatch = [regex]::Match($inspectOutput, "OLE operation nodes:\s*(\d+)")
$protocolEdgeMatch = [regex]::Match(
    $inspectOutput,
    "Protocol edges:\s*rpc_pairs=(\d+)\s+dde_exchanges=(\d+)\s+dde_conversation_links=(\d+)\s+dde_callback_links=(\d+)"
)
$crossLayerLinkMatch = [regex]::Match(
    $inspectOutput,
    "Cross-layer links:\s*rpc_com_calls=(\d+)\s+ole_data_objects=(\d+)"
)
if (-not $protocolNodeMatch.Success -or
    -not $oleNodeMatch.Success -or
    -not $protocolEdgeMatch.Success -or
    -not $crossLayerLinkMatch.Success) {
    throw "The relationship graph summary did not contain all RPC, DDE, OLE, and cross-layer counters. Review $inspectPath"
}

$rpcGraphCalls = [UInt64]::Parse($protocolNodeMatch.Groups[1].Value)
$rpcGraphInterfaces = [UInt64]::Parse($protocolNodeMatch.Groups[2].Value)
$ddeGraphConversations = [UInt64]::Parse($protocolNodeMatch.Groups[3].Value)
$ddeGraphTransactions = [UInt64]::Parse($protocolNodeMatch.Groups[4].Value)
$ddeGraphCallbacks = [UInt64]::Parse($protocolNodeMatch.Groups[5].Value)
$oleGraphOperations = [UInt64]::Parse($oleNodeMatch.Groups[1].Value)
$rpcGraphPairs = [UInt64]::Parse($protocolEdgeMatch.Groups[1].Value)
$ddeGraphExchanges = [UInt64]::Parse($protocolEdgeMatch.Groups[2].Value)
$ddeGraphConversationLinks = [UInt64]::Parse($protocolEdgeMatch.Groups[3].Value)
$ddeGraphCallbackLinks = [UInt64]::Parse($protocolEdgeMatch.Groups[4].Value)
$rpcComGraphLinks = [UInt64]::Parse($crossLayerLinkMatch.Groups[1].Value)
$oleDataObjectLinks = [UInt64]::Parse($crossLayerLinkMatch.Groups[2].Value)

if ($rpcGraphCalls -gt $rpcTimelineRecords -or
    $rpcGraphPairs -gt [Math]::Floor($rpcGraphCalls / 2) -or
    $ddeGraphExchanges -gt ($ddeGraphTransactions + $ddeGraphCallbacks) -or
    $ddeGraphCallbackLinks -gt $ddeGraphCallbacks -or
    $ddeGraphConversationLinks -gt [Math]::Floor($ddeGraphConversations / 2) -or
    $rpcComGraphLinks -gt $rpcGraphCalls -or
    $oleDataObjectLinks -gt $oleGraphOperations) {
    throw "Relationship graph edge counts exceed their source node counts. Review $inspectPath"
}

$processProviderGuid = "{3D6FA8D0-FE05-11D0-9DDA-00C04FD7BA7C}"
$processStartPattern = "(?im)^\s*$([regex]::Escape($processProviderGuid))\s*\|\s*\d+\s*\|\s*\d+\s*\|\s*\d+\s*\|\s*\d+\s*\|\s*1\s*\|"
$processEndPattern = "(?im)^\s*$([regex]::Escape($processProviderGuid))\s*\|\s*\d+\s*\|\s*\d+\s*\|\s*\d+\s*\|\s*\d+\s*\|\s*2\s*\|"
$processStartTypeCount = [regex]::Matches($inspectOutput, $processStartPattern).Count
$processEndTypeCount = [regex]::Matches($inspectOutput, $processEndPattern).Count
$processLifecycleMatch = [regex]::Match(
    $inspectOutput,
    "Process lifecycle events:\s*start=(\d+) end=(\d+) dc_start=(\d+) dc_end=(\d+) defunct=(\d+) decode_failures=(\d+)"
)

if (-not $processLifecycleMatch.Success) {
    throw "The process lifecycle summary was not found. Review $inspectPath"
}

$processStartCount = [UInt64]::Parse($processLifecycleMatch.Groups[1].Value)
$processEndCount = [UInt64]::Parse($processLifecycleMatch.Groups[2].Value)
$processDecodeFailures = [UInt64]::Parse($processLifecycleMatch.Groups[6].Value)

if ($processStartTypeCount -eq 0 -or $processEndTypeCount -eq 0 -or
    $processStartCount -eq 0 -or $processEndCount -eq 0 -or
    $processDecodeFailures -ne 0) {
    throw "Kernel Process start/stop payloads were not both decoded. Provider Start=$processStartTypeCount End=$processEndTypeCount; decoded Start=$processStartCount End=$processEndCount. Review $inspectPath"
}

$processGraphMatch = [regex]::Match(
    $inspectOutput,
    "Process node generations:\s*known=(\d+)\s+unknown=(\d+)"
)
if (-not $processGraphMatch.Success) {
    throw "The relationship graph did not report Process generation coverage. Review $inspectPath"
}

$processGraphKnownGenerations = [UInt64]::Parse($processGraphMatch.Groups[1].Value)
$processGraphUnknownGenerations = [UInt64]::Parse($processGraphMatch.Groups[2].Value)
if ($processGraphKnownGenerations -eq 0) {
    throw "No relationship graph Process node was matched to a lifecycle generation. Review $inspectPath"
}

Write-Host "Checking for COM Performance events."
$searchOutput = Invoke-NativeCommand -Executable $ComTraceExe -Arguments @("--search", $EtlPath, "--com", "--max-events", "10000") -Description "COM event search"
Set-Content -LiteralPath $searchPath -Value $searchOutput -Encoding UTF8

$match = [regex]::Match($searchOutput, "Events matching filters:\s*(\d+)")
if (-not $match.Success) {
    throw "The COM search output did not contain an event count. Review $searchPath"
}

$comEventCount = [UInt64]::Parse($match.Groups[1].Value)
$comClassifiedEventCount = [regex]::Matches($searchOutput, "(?im)^\s*com_event=").Count
if ($comClassifiedEventCount -gt $comEventCount) {
    throw "COM classified event count exceeds the provider event total."
}
if ($comEventCount -eq 0) {
    throw "No COM Performance events were found in the ETL. Review the capture conditions and $searchPath"
}

$identityPattern = "(?im)(?:com_)?(?:clsid|iid|ipid|oid)="
$identityValueCount = [regex]::Matches($searchOutput, $identityPattern).Count

$matchedTimeline = [regex]::Match($inspectOutput, "Matched start/stop:\s*(\d+)")
$matchedByCallTrace = [regex]::Match($inspectOutput, "Matched by CallTraceId:\s*(\d+)")
$matchedByActivity = [regex]::Match($inspectOutput, "Matched by ActivityId:\s*(\d+)")
$matchedByProcessThread = [regex]::Match($inspectOutput, "Matched by process/thread/operation:\s*(\d+)")
$missingCallTrace = [regex]::Match($inspectOutput, "Missing CallTraceId:\s*(\d+)")
$missingActivity = [regex]::Match($inspectOutput, "Missing ActivityId:\s*(\d+)")
if (-not $matchedTimeline.Success -or
    -not $matchedByCallTrace.Success -or
    -not $matchedByActivity.Success -or
    -not $matchedByProcessThread.Success -or
    -not $missingCallTrace.Success -or
    -not $missingActivity.Success) {
    throw "The COM timeline summary did not contain its pairing counters. Review $inspectPath"
}

$comTimelineMatched = [UInt64]::Parse($matchedTimeline.Groups[1].Value)
$comTimelineMatchedByCallTrace = [UInt64]::Parse($matchedByCallTrace.Groups[1].Value)
$comTimelineMatchedByActivity = [UInt64]::Parse($matchedByActivity.Groups[1].Value)
$comTimelineMatchedByProcessThread = [UInt64]::Parse($matchedByProcessThread.Groups[1].Value)
$comTimelineMissingCallTrace = [UInt64]::Parse($missingCallTrace.Groups[1].Value)
$comTimelineMissingActivity = [UInt64]::Parse($missingActivity.Groups[1].Value)
if ($comTimelineMatched -eq 0) {
    throw "No COM start/stop pairs were matched. Review CallTraceId, ActivityId, and process/thread/operation data in $inspectPath"
}

$comMatchTotal = $comTimelineMatchedByCallTrace +
                 $comTimelineMatchedByActivity +
                 $comTimelineMatchedByProcessThread
if ($comMatchTotal -ne $comTimelineMatched) {
    throw "COM match-source counts do not add up to the total matched operations."
}

Write-Host "Checking for OLE Performance events."
$oleSearchOutput = Invoke-NativeCommand -Executable $ComTraceExe -Arguments @("--search", $EtlPath, "--ole", "--max-events", "10000") -Description "OLE event search"
Set-Content -LiteralPath $oleSearchPath -Value $oleSearchOutput -Encoding UTF8

$oleEventMatch = [regex]::Match($oleSearchOutput, "Events matching filters:\s*(\d+)")
$oleSummaryMatch = [regex]::Match(
    $inspectOutput,
    "(?ms)OLE timeline summary.*?Clipboard operations:\s*(\d+).*?Drag and Drop operations:\s*(\d+).*?DoDragDrop invocations:\s*(\d+).*?Matched start/stop:\s*(\d+).*?Matched by ActivityId:\s*(\d+).*?Matched by RelatedActivityId:\s*(\d+).*?Matched by process/thread/operation:\s*(\d+).*?Incomplete starts:\s*(\d+).*?Unmatched stops:\s*(\d+).*?Ambiguous stops:\s*(\d+).*?Missing ActivityId:\s*(\d+).*?Invalid duration timestamp orders:\s*(\d+)"
)
if (-not $oleEventMatch.Success -or -not $oleSummaryMatch.Success) {
    throw "The OLE search output did not contain an event count, or the inspect report did not contain OLE timeline counters. Review $oleSearchPath and $inspectPath"
}

$oleEventCount = [UInt64]::Parse($oleEventMatch.Groups[1].Value)
$oleClassifiedEventCount = [regex]::Matches($oleSearchOutput, "(?im)^\s*ole_event=").Count
if ($oleClassifiedEventCount -gt $oleEventCount) {
    throw "OLE classified event count exceeds the provider event total."
}
$oleValidationStatus = "PASS"
$oleClipboardOperations = [UInt64]::Parse($oleSummaryMatch.Groups[1].Value)
$oleDragDropOperations = [UInt64]::Parse($oleSummaryMatch.Groups[2].Value)
$oleDoDragDropInvocations = [UInt64]::Parse($oleSummaryMatch.Groups[3].Value)
$oleTimelineMatched = [UInt64]::Parse($oleSummaryMatch.Groups[4].Value)
$oleTimelineMatchedByActivity = [UInt64]::Parse($oleSummaryMatch.Groups[5].Value)
$oleTimelineMatchedByRelatedActivity = [UInt64]::Parse($oleSummaryMatch.Groups[6].Value)
$oleTimelineMatchedByProcessThread = [UInt64]::Parse($oleSummaryMatch.Groups[7].Value)
$oleTimelineIncompleteStarts = [UInt64]::Parse($oleSummaryMatch.Groups[8].Value)
$oleTimelineUnmatchedStops = [UInt64]::Parse($oleSummaryMatch.Groups[9].Value)
$oleTimelineAmbiguousStops = [UInt64]::Parse($oleSummaryMatch.Groups[10].Value)
$oleTimelineMissingActivity = [UInt64]::Parse($oleSummaryMatch.Groups[11].Value)
$oleInvalidDurationOrders = [UInt64]::Parse($oleSummaryMatch.Groups[12].Value)
$olePayloadPropertyCount = [regex]::Matches(
    $oleSearchOutput,
    "(?im)^\s*property\[\d+\] name="
).Count
$oleDataObjectPropertyCount = [regex]::Matches(
    $oleSearchOutput,
    "(?im)^\s*property\[\d+\] name=[^\r\n]*DataObject"
).Count

if ($oleEventCount -eq 0 -and $AllowMissingOleEvents) {
    $oleValidationStatus = "NOT_EMITTED"
    Write-Warning "The OLE-Perf provider emitted no events on this Windows environment. OLE unit tests remain enabled."
} elseif ($oleEventCount -eq 0) {
    throw "The OLE-Perf provider emitted no events. Review capture conditions and $oleSearchPath"
} elseif ($oleClipboardOperations -eq 0 -and $oleDragDropOperations -eq 0 -and $AllowMissingOleEvents) {
    $oleValidationStatus = "PRESENT_NO_SUPPORTED_LIFECYCLE_EVENTS"
    Write-Warning "The OLE-Perf provider emitted events, but no supported clipboard or drag-and-drop lifecycle event was observed. This is not classified as NOT_EMITTED."
} elseif ($oleClipboardOperations -eq 0 -and $oleDragDropOperations -eq 0 -or $oleTimelineMatched -eq 0) {
    throw "OLE validation requires at least one clipboard or drag-and-drop operation and a matched start/stop pair. Review $oleSearchPath"
}

$oleMatchTotal = $oleTimelineMatchedByActivity + $oleTimelineMatchedByRelatedActivity + $oleTimelineMatchedByProcessThread
if ($oleMatchTotal -ne $oleTimelineMatched) {
    throw "OLE match-source counts do not add up to the total matched operations."
}
if ($oleTimelineAmbiguousStops -gt $oleTimelineUnmatchedStops -or
    ($oleTimelineMatched + $oleTimelineIncompleteStarts + $oleTimelineUnmatchedStops) -ne ($oleClipboardOperations + $oleDragDropOperations)) {
    throw "OLE unmatched, ambiguous, or lifecycle counters are inconsistent."
}

Write-Host "Checking for COM rundown instrumentation events."
$rundownProviderGuid = "{2957313D-FCAA-5D4A-2F69-32CE5F0AC44E}"
$rundownSearchOutput = Invoke-NativeCommand -Executable $ComTraceExe -Arguments @("--search", $EtlPath, "--provider", $rundownProviderGuid, "--max-events", "10000") -Description "COM rundown event search"
Set-Content -LiteralPath $rundownSearchPath -Value $rundownSearchOutput -Encoding UTF8

$rundownEventMatch = [regex]::Match($rundownSearchOutput, "Events matching filters:\s*(\d+)")
if (-not $rundownEventMatch.Success) {
    throw "The COM rundown search output did not contain an event count. Review $rundownSearchPath"
}

$rundownEventCount = [UInt64]::Parse($rundownEventMatch.Groups[1].Value)
$rundownIdentityValueCount = [regex]::Matches(
    $rundownSearchOutput,
    "(?im)^\s*com_rundown_(?:oid|iid|ipid)="
).Count
$rundownValidationStatus = "PRESENT"
if ($rundownEventCount -eq 0) {
    $rundownValidationStatus = "NOT_EMITTED"
    Write-Warning "The COM-RundownInstrumentation provider emitted no events in this trace."
}

Write-Host "Checking for COMRuntime, RPC, and RPCSS events."
$comRuntimeProviderGuid = "{BF406804-6AFA-46E7-8A48-6C357E1D6D61}"
$rpcProviderGuid = "{6AD52B32-D609-4BE9-AE07-CE8DAE937E39}"
$rpcssProviderGuid = "{D8975F88-7DDB-4ED0-91BF-3ADF48C48E0C}"

$comRuntimeSearchOutput = Invoke-NativeCommand -Executable $ComTraceExe -Arguments @("--search", $EtlPath, "--provider", $comRuntimeProviderGuid, "--max-events", "10000") -Description "COMRuntime event search"
Set-Content -LiteralPath $comRuntimeSearchPath -Value $comRuntimeSearchOutput -Encoding UTF8
$comRuntimeEventMatch = [regex]::Match($comRuntimeSearchOutput, "Events matching filters:\s*(\d+)")
if (-not $comRuntimeEventMatch.Success) {
    throw "The COMRuntime search output did not contain an event count. Review $comRuntimeSearchPath"
}
$comRuntimeEventCount = [UInt64]::Parse($comRuntimeEventMatch.Groups[1].Value)
$comRuntimeClassifiedEventCount = [regex]::Matches($comRuntimeSearchOutput, "(?im)^\s*com_runtime_event=").Count
if ($comRuntimeClassifiedEventCount -gt $comRuntimeEventCount) {
    throw "COMRuntime classified event count exceeds the provider event total."
}
$comRuntimeStubRundownCount = [regex]::Matches(
    $comRuntimeSearchOutput,
    "(?im)^\s*com_runtime_event=PrematureStubRundown"
).Count

$rpcSearchOutput = Invoke-NativeCommand -Executable $ComTraceExe -Arguments @("--search", $EtlPath, "--provider", $rpcProviderGuid, "--max-events", "10000") -Description "RPC event search"
Set-Content -LiteralPath $rpcSearchPath -Value $rpcSearchOutput -Encoding UTF8
$rpcEventMatch = [regex]::Match($rpcSearchOutput, "Events matching filters:\s*(\d+)")
if (-not $rpcEventMatch.Success) {
    throw "The RPC search output did not contain an event count. Review $rpcSearchPath"
}
$rpcEventCount = [UInt64]::Parse($rpcEventMatch.Groups[1].Value)
$rpcClassifiedEventCount = [regex]::Matches(
    $rpcSearchOutput,
    "(?im)^\s*rpc_event="
).Count
$rpcClientCallStartCount = [regex]::Matches(
    $rpcSearchOutput,
    "(?im)^\s*rpc_event=RpcClientCall phase=start"
).Count
$rpcClientCallStopCount = [regex]::Matches(
    $rpcSearchOutput,
    "(?im)^\s*rpc_event=RpcClientCall phase=stop"
).Count
$rpcClientCallStopDiagnosticCount = [regex]::Matches(
    $rpcSearchOutput,
    "(?im)^\s*rpc_event=RpcClientCallStopDiagnostic phase=diagnostic"
).Count
$rpcServerCallStartCount = [regex]::Matches(
    $rpcSearchOutput,
    "(?im)^\s*rpc_event=RpcServerCall phase=start"
).Count
$rpcServerCallStopCount = [regex]::Matches(
    $rpcSearchOutput,
    "(?im)^\s*rpc_event=RpcServerCall phase=stop"
).Count
$rpcFunctionTraceStartCount = [regex]::Matches(
    $rpcSearchOutput,
    "(?im)^\s*rpc_event=FunctionTrace phase=start"
).Count
$rpcFunctionTraceStopCount = [regex]::Matches(
    $rpcSearchOutput,
    "(?im)^\s*rpc_event=FunctionTrace phase=stop"
).Count
$rpcFunctionTraceEndpointCount = [regex]::Matches(
    $rpcSearchOutput,
    "(?im)^\s*rpc_event=FunctionTraceStart16 phase=start"
).Count
$rpcBreakdownTotal = $rpcClientCallStartCount +
                     $rpcClientCallStopCount +
                     $rpcClientCallStopDiagnosticCount +
                     $rpcServerCallStartCount +
                     $rpcServerCallStopCount +
                     $rpcFunctionTraceStartCount +
                     $rpcFunctionTraceStopCount +
                     $rpcFunctionTraceEndpointCount
if ($rpcBreakdownTotal -ne $rpcClassifiedEventCount -or
    $rpcClassifiedEventCount -gt $rpcEventCount) {
    throw "RPC classified event counts do not match the reported event breakdown."
}

if ($captureNewTrace -and
    ($rpcClientCallStartCount -eq 0 -or
     $rpcServerCallStartCount -eq 0 -or
     $rpcTimelineRecords -eq 0)) {
    throw "The real capture did not contain both RPC client and server calls. Review $rpcSearchPath and $inspectPath"
}

$rpcssSearchOutput = Invoke-NativeCommand -Executable $ComTraceExe -Arguments @("--search", $EtlPath, "--provider", $rpcssProviderGuid, "--max-events", "10000") -Description "RPCSS event search"
Set-Content -LiteralPath $rpcssSearchPath -Value $rpcssSearchOutput -Encoding UTF8
$rpcssEventMatch = [regex]::Match($rpcssSearchOutput, "Events matching filters:\s*(\d+)")
if (-not $rpcssEventMatch.Success) {
    throw "The RPCSS search output did not contain an event count. Review $rpcssSearchPath"
}
$rpcssEventCount = [UInt64]::Parse($rpcssEventMatch.Groups[1].Value)
$rpcssClassifiedEventCount = [regex]::Matches(
    $rpcssSearchOutput,
    "(?im)^\s*rpcss_event="
).Count
if ($rpcssClassifiedEventCount -gt $rpcssEventCount) {
    throw "RPCSS classified event count exceeds the provider event total."
}

Write-Host "Converting ETL to CTRA."
$archiveOutput = Invoke-NativeCommand -Executable $ComTraceArchiveExe -Arguments @($EtlPath, $archivePath) -Description "ETL to CTRA conversion"
if (-not (Test-Path -LiteralPath $archivePath -PathType Leaf)) {
    throw "CTRA conversion reported success but did not create $archivePath"
}

Write-Host "Validating CTRA checksum and records."
$archiveInspectOutput = Invoke-NativeCommand -Executable $ComTraceArchiveExe -Arguments @("--inspect", $archivePath) -Description "CTRA inspection"
Set-Content -LiteralPath $archiveInspectPath -Value $archiveInspectOutput -Encoding UTF8

if ($archiveInspectOutput -notmatch "Archive validation: PASS" -or
    $archiveInspectOutput -notmatch "Checksum: CRC32 valid") {
    throw "CTRA validation or CRC32 verification failed. Review $archiveInspectPath"
}

Write-Host "Comparing the original ETL with the CTRA round trip."
$compareOutput = Invoke-NativeCommand -Executable $ComTraceExe -Arguments @("--compare", $EtlPath, $archivePath, "--json") -Description "ETL and CTRA comparison"
Set-Content -LiteralPath $comparePath -Value $compareOutput -Encoding UTF8

try {
    $report = ConvertFrom-Json -InputObject $compareOutput
}
catch {
    throw "The comparison output is not valid JSON. Review $comparePath. $($_.Exception.Message)"
}

if ($report.schema_version -ne 1) {
    throw "Unexpected comparison JSON schema version: $($report.schema_version)"
}

if ($report.left.events -ne $report.right.events -or
    $report.left.event_types -ne $report.right.event_types) {
    throw "The ETL and CTRA event totals do not match."
}

if ($report.event_type_changes.Count -ne 0 -or
    $report.object_changes.Count -ne 0 -or
    $report.summary.event_types_added -ne 0 -or
    $report.summary.event_types_removed -ne 0 -or
    $report.summary.event_types_count_changed -ne 0 -or
    $report.summary.objects_added -ne 0 -or
    $report.summary.objects_removed -ne 0 -or
    $report.summary.objects_changed -ne 0) {
    throw "The ETL and CTRA comparison reported unexpected differences. Review $comparePath"
}

$leftComTimeline = ConvertTo-Json -InputObject $report.timeline_summary.left_com -Compress -Depth 5
$rightComTimeline = ConvertTo-Json -InputObject $report.timeline_summary.right_com -Compress -Depth 5
$leftOleTimeline = ConvertTo-Json -InputObject $report.timeline_summary.left_ole -Compress -Depth 5
$rightOleTimeline = ConvertTo-Json -InputObject $report.timeline_summary.right_ole -Compress -Depth 5
$leftOperationTimings = ConvertTo-Json -InputObject @($report.timeline.left) -Compress -Depth 5
$rightOperationTimings = ConvertTo-Json -InputObject @($report.timeline.right) -Compress -Depth 5
$leftProcessLifetimes = ConvertTo-Json -InputObject @($report.process_lifetimes.left) -Compress -Depth 8
$rightProcessLifetimes = ConvertTo-Json -InputObject @($report.process_lifetimes.right) -Compress -Depth 8
$leftProcessSummary = ConvertTo-Json -InputObject $report.process_lifecycle_summary.left -Compress -Depth 5
$rightProcessSummary = ConvertTo-Json -InputObject $report.process_lifecycle_summary.right -Compress -Depth 5

if ($leftComTimeline -ne $rightComTimeline -or
    $leftOleTimeline -ne $rightOleTimeline -or
    $leftOperationTimings -ne $rightOperationTimings -or
    $leftProcessLifetimes -ne $rightProcessLifetimes -or
    $leftProcessSummary -ne $rightProcessSummary) {
    throw "ETL and CTRA timeline summaries do not match."
}

$oleFixtureReport = $null
if ($captureNewTrace) {
    $oleFixtureReport = $oleFixturePath
}

$providerValidation = [ordered]@{
    com_performance = New-ProviderValidationStatus -ProviderGuid "{B8D6861B-D20F-4EEC-BBAE-87E0DD80602B}" -EventsObserved $comEventCount -ClassifiedEventsInSample $comClassifiedEventCount -RequiredForValidation $true -Note "Required native COM Performance event stream; event classification counts are bounded by the search sample."
    ole_performance = New-ProviderValidationStatus -ProviderGuid "{84958368-7DA7-49A0-B33D-07FABB879626}" -EventsObserved $oleEventCount -ClassifiedEventsInSample $oleClassifiedEventCount -RequiredForValidation (-not $AllowMissingOleEvents) -Note "Interactive validation requires supported clipboard or drag-and-drop lifecycle pairs. PRESENT_NO_SUPPORTED_LIFECYCLE_EVENTS is distinct from NOT_EMITTED."
    com_rundown = New-ProviderValidationStatus -ProviderGuid $rundownProviderGuid -EventsObserved $rundownEventCount -ClassifiedEventsInSample 0 -RequiredForValidation $false -Note "Provider event count and extracted OID/IID/IPID observations are recorded; event classification coverage is not measured." -ClassificationNotMeasured
    com_runtime = New-ProviderValidationStatus -ProviderGuid $comRuntimeProviderGuid -EventsObserved $comRuntimeEventCount -ClassifiedEventsInSample $comRuntimeClassifiedEventCount -RequiredForValidation $false -Note "Optional COMRuntime classification includes manifest-recognized events such as PrematureStubRundown."
    rpc = New-ProviderValidationStatus -ProviderGuid $rpcProviderGuid -EventsObserved $rpcEventCount -ClassifiedEventsInSample $rpcClassifiedEventCount -RequiredForValidation $captureNewTrace -Note "FunctionTrace records are counted separately from RPC client/server call events."
    rpcss = New-ProviderValidationStatus -ProviderGuid $rpcssProviderGuid -EventsObserved $rpcssEventCount -ClassifiedEventsInSample $rpcssClassifiedEventCount -RequiredForValidation $false -Note "Optional RPCSS interface-registration event classification."
}

$summary = [ordered]@{
    schema_id = "comtrace.validation"
    schema_version = 1
    result = "PASS"
    provider_validation = $providerValidation
    environment = $environmentInfo
    etl_path = $EtlPath
    archive_path = $archivePath
    analysis_json_path = $analysisJsonPath
    analysis_entities = $analysisEntityCount
    analysis_evidence = $analysisEvidenceCount
    analysis_relationships = $analysisRelationshipCount
    analysis_runtime_module_events = $analysisRuntimeModuleCount
    analysis_trace_clock_domain = $analysisTraceClockDomain
    analysis_trace_frequency_hz = $analysisTraceFrequencyHz
    analysis_etl_events_lost = $analysisEtlEventsLost
    analysis_etl_buffers_lost = $analysisEtlBuffersLost
    events = $report.left.events
    event_types = $report.left.event_types
    process_start_events = $processStartCount
    process_end_events = $processEndCount
    process_decode_failures = $processDecodeFailures
    process_graph_known_generations = $processGraphKnownGenerations
    process_graph_unknown_generations = $processGraphUnknownGenerations
    com_events = $comEventCount
    com_classified_events = $comClassifiedEventCount
    com_rundown_validation_status = $rundownValidationStatus
    com_rundown_events = $rundownEventCount
    com_rundown_identity_values_reported = $rundownIdentityValueCount
    com_runtime_events = $comRuntimeEventCount
    com_premature_stub_rundown_events = $comRuntimeStubRundownCount
    rpc_events = $rpcEventCount
    rpc_classified_events = $rpcClassifiedEventCount
    rpc_client_call_start_events = $rpcClientCallStartCount
    rpc_client_call_stop_events = $rpcClientCallStopCount
    rpc_client_call_stop_diagnostic_events = $rpcClientCallStopDiagnosticCount
    rpc_server_call_start_events = $rpcServerCallStartCount
    rpc_server_call_stop_events = $rpcServerCallStopCount
    rpc_function_trace_start_events = $rpcFunctionTraceStartCount
    rpc_function_trace_stop_events = $rpcFunctionTraceStopCount
    rpc_function_trace_endpoint_events = $rpcFunctionTraceEndpointCount
    rpcss_events = $rpcssEventCount
    rpcss_classified_events = $rpcssClassifiedEventCount
    rpc_timeline_records = $rpcTimelineRecords
    rpc_timeline_matched = $rpcTimelineMatched
    rpc_timeline_matched_by_activity_id = $rpcTimelineMatchedByActivity
    rpc_timeline_matched_by_related_activity_id = $rpcTimelineMatchedByRelatedActivity
    rpc_timeline_matched_by_process_thread = $rpcTimelineMatchedByProcessThread
    rpc_timeline_incomplete_starts = $rpcTimelineIncompleteStarts
    rpc_timeline_unmatched_stops = $rpcTimelineUnmatchedStops
    rpc_timeline_missing_activity_id = $rpcTimelineMissingActivity
    rpc_client_server_correlations = $rpcClientServerCorrelations
    rpc_client_server_correlations_by_endpoint_time = $rpcClientServerEndpointTimeCorrelations
    rpc_client_server_ambiguous = $rpcClientServerAmbiguous
    rpc_failed_calls = $rpcFailedCalls
    rpc_calls_without_status = $rpcCallsWithoutStatus
    rpc_invalid_duration_orders = $rpcInvalidDurations
    rpc_linked_rpcss_endpoints = $rpcLinkedEndpoints
    rpc_ambiguous_endpoint_links = $rpcAmbiguousEndpointLinks
    rpc_linked_com_operations = $rpcLinkedComOperations
    rpc_ambiguous_com_operation_links = $rpcAmbiguousComLinks
    rpc_ambiguous_stop_matches = $rpcAmbiguousStops
    rpc_graph_calls = $rpcGraphCalls
    rpc_graph_interfaces = $rpcGraphInterfaces
    rpc_graph_pairs = $rpcGraphPairs
    rpc_com_graph_links = $rpcComGraphLinks
    dde_graph_conversations = $ddeGraphConversations
    dde_graph_transactions = $ddeGraphTransactions
    dde_graph_callbacks = $ddeGraphCallbacks
    dde_graph_exchanges = $ddeGraphExchanges
    dde_graph_conversation_links = $ddeGraphConversationLinks
    dde_graph_callback_links = $ddeGraphCallbackLinks
    ole_graph_operations = $oleGraphOperations
    ole_data_object_links = $oleDataObjectLinks
    rpcss_endpoint_records = $rpcssEndpointRecords
    rpcss_registrations = $rpcssRegistrations
    rpcss_unregistrations = $rpcssUnregistrations
    rpcss_active_registrations = $rpcssActiveRegistrations
    rpcss_unmatched_unregistrations = $rpcssUnmatchedUnregistrations
    rpcss_duplicate_registrations = $rpcssDuplicateRegistrations
    ole_validation_status = $oleValidationStatus
    ole_events = $oleEventCount
    ole_classified_events = $oleClassifiedEventCount
    ole_clipboard_operations = $oleClipboardOperations
    ole_drag_drop_operations = $oleDragDropOperations
    ole_do_drag_drop_invocations = $oleDoDragDropInvocations
    ole_timeline_matched = $oleTimelineMatched
    ole_timeline_matched_by_activity_id = $oleTimelineMatchedByActivity
    ole_timeline_matched_by_related_activity_id = $oleTimelineMatchedByRelatedActivity
    ole_timeline_matched_by_process_thread = $oleTimelineMatchedByProcessThread
    ole_timeline_incomplete_starts = $oleTimelineIncompleteStarts
    ole_timeline_unmatched_stops = $oleTimelineUnmatchedStops
    ole_timeline_ambiguous_stops = $oleTimelineAmbiguousStops
    ole_timeline_missing_activity_id = $oleTimelineMissingActivity
    ole_invalid_duration_orders = $oleInvalidDurationOrders
    ole_payload_properties_reported = $olePayloadPropertyCount
    ole_data_object_properties_reported = $oleDataObjectPropertyCount
    identity_values_reported = $identityValueCount
    com_timeline_matched = $comTimelineMatched
    com_timeline_matched_by_call_trace_id = $comTimelineMatchedByCallTrace
    com_timeline_matched_by_activity_id = $comTimelineMatchedByActivity
    com_timeline_matched_by_process_thread = $comTimelineMatchedByProcessThread
    com_timeline_missing_call_trace_id = $comTimelineMissingCallTrace
    com_timeline_missing_activity_id = $comTimelineMissingActivity
    com_activations_succeeded = $activationCount
    com_activation_failures = @($activationFailures.ToArray())
    checksum = "CRC32 valid"
    comparison_schema_version = $report.schema_version
    inspect_report = $inspectPath
    com_search_report = $searchPath
    com_rundown_search_report = $rundownSearchPath
    com_runtime_search_report = $comRuntimeSearchPath
    rpc_search_report = $rpcSearchPath
    rpcss_search_report = $rpcssSearchPath
    ole_search_report = $oleSearchPath
    ole_fixture_report = $oleFixtureReport
    archive_inspect_report = $archiveInspectPath
    comparison_report = $comparePath
}

$summary | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $summaryPath -Encoding UTF8

Write-Host ""
Write-Host "Real ETL validation: PASS"
Write-Host "Events: $($report.left.events)"
Write-Host "Distinct event types: $($report.left.event_types)"
Write-Host "Kernel Process Start events: $processStartCount"
Write-Host "Kernel Process End events: $processEndCount"
Write-Host "Kernel Process decode failures: $processDecodeFailures"
Write-Host "Graph Process generations: known=$processGraphKnownGenerations unknown=$processGraphUnknownGenerations"
Write-Host "COM Performance events: $comEventCount (classified=$comClassifiedEventCount)"
Write-Host "COM rundown validation status: $rundownValidationStatus"
Write-Host "COM rundown events: $rundownEventCount"
Write-Host "COM rundown identity values reported: $rundownIdentityValueCount"
Write-Host "COMRuntime events: $comRuntimeEventCount (classified=$comRuntimeClassifiedEventCount)"
Write-Host "COM PrematureStubRundown events: $comRuntimeStubRundownCount"
Write-Host "RPC events: $rpcEventCount (classified=$rpcClassifiedEventCount)"
Write-Host "RPC client calls: start=$rpcClientCallStartCount stop=$rpcClientCallStopCount stop_diagnostics=$rpcClientCallStopDiagnosticCount"
Write-Host "RPC server calls: start=$rpcServerCallStartCount stop=$rpcServerCallStopCount"
Write-Host "RPC FunctionTrace: start=$rpcFunctionTraceStartCount stop=$rpcFunctionTraceStopCount endpoint=$rpcFunctionTraceEndpointCount"
Write-Host "RPCSS events: $rpcssEventCount (classified=$rpcssClassifiedEventCount)"
Write-Host "RPC timeline: records=$rpcTimelineRecords matched=$rpcTimelineMatched incomplete=$rpcTimelineIncompleteStarts unmatched_stops=$rpcTimelineUnmatchedStops"
Write-Host "RPC client/server correlations: $rpcClientServerCorrelations (endpoint/time=$rpcClientServerEndpointTimeCorrelations) ambiguous=$rpcClientServerAmbiguous"
Write-Host "RPC evidence links: RPCSS endpoints=$rpcLinkedEndpoints COM operations=$rpcLinkedComOperations"
Write-Host "RPC outcomes: failed=$rpcFailedCalls missing_status=$rpcCallsWithoutStatus invalid_duration=$rpcInvalidDurations ambiguous_stops=$rpcAmbiguousStops"
Write-Host "RPCSS endpoint catalog: records=$rpcssEndpointRecords active=$rpcssActiveRegistrations unmatched_unregistrations=$rpcssUnmatchedUnregistrations"
Write-Host "Protocol graph: rpc_calls=$rpcGraphCalls rpc_pairs=$rpcGraphPairs rpc_com_links=$rpcComGraphLinks dde_exchanges=$ddeGraphExchanges dde_callbacks=$ddeGraphCallbacks dde_callback_links=$ddeGraphCallbackLinks ole_data_objects=$oleDataObjectLinks"
Write-Host "OLE validation status: $oleValidationStatus"
Write-Host "OLE Performance events: $oleEventCount (classified=$oleClassifiedEventCount)"
Write-Host "OLE clipboard operations: $oleClipboardOperations"
Write-Host "OLE drag and drop operations: $oleDragDropOperations (DoDragDrop=$oleDoDragDropInvocations)"
Write-Host "OLE start/stop pairs matched: $oleTimelineMatched"
Write-Host "OLE incomplete starts: $oleTimelineIncompleteStarts unmatched stops: $oleTimelineUnmatchedStops ambiguous stops: $oleTimelineAmbiguousStops"
Write-Host "OLE pairs matched by ActivityId: $oleTimelineMatchedByActivity"
Write-Host "OLE pairs matched by RelatedActivityId: $oleTimelineMatchedByRelatedActivity"
Write-Host "OLE pairs matched by process/thread/operation: $oleTimelineMatchedByProcessThread"
Write-Host "OLE events missing ActivityId: $oleTimelineMissingActivity"
Write-Host "OLE invalid duration timestamp orders: $oleInvalidDurationOrders"
Write-Host "OLE payload properties reported by TDH: $olePayloadPropertyCount"
Write-Host "OLE properties named DataObject: $oleDataObjectPropertyCount"
Write-Host "Identity values reported: $identityValueCount"
Write-Host "COM start/stop pairs matched: $comTimelineMatched"
Write-Host "Matched by CallTraceId: $comTimelineMatchedByCallTrace"
Write-Host "Matched by ActivityId: $comTimelineMatchedByActivity"
Write-Host "Matched by process/thread/operation: $comTimelineMatchedByProcessThread"
Write-Host "COM events missing CallTraceId: $comTimelineMissingCallTrace"
Write-Host "COM events missing ActivityId: $comTimelineMissingActivity"
Write-Host "CTRA checksum: CRC32 valid"
Write-Host "ETL and CTRA comparison: identical"
Write-Host "Validation summary: $summaryPath"

$global:LASTEXITCODE = 0
