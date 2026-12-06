[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$AbiProbeExe,
    [Parameter(Mandatory = $true)]
    [string]$OutputPath,
    [string]$HeaderDirectory
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($HeaderDirectory)) {
    $scriptDirectory = $PSScriptRoot
    if ([string]::IsNullOrWhiteSpace($scriptDirectory)) {
        $scriptPath = $MyInvocation.MyCommand.Path
        if ([string]::IsNullOrWhiteSpace($scriptPath)) {
            throw "Unable to determine the ABI exporter script directory."
        }
        $scriptDirectory = Split-Path -Path $scriptPath -Parent
    }
    $HeaderDirectory = Join-Path (Split-Path -Path $scriptDirectory -Parent) "include"
}

$probe = (Resolve-Path -LiteralPath $AbiProbeExe -ErrorAction Stop).Path
if (-not (Test-Path -LiteralPath $probe -PathType Leaf)) {
    throw "ABI probe executable is not a file: $AbiProbeExe"
}

$headerRoot = (Resolve-Path -LiteralPath $HeaderDirectory -ErrorAction Stop).Path
$headerNames = @(
    "comtrace_analysis.h",
    "comtrace_lifetime.h",
    "comtrace_dde.h"
)
$actualHeaderNames = @(Get-ChildItem -LiteralPath $headerRoot -File -Filter "*.h" |
    Sort-Object -Property Name |
    ForEach-Object { $_.Name })
if (($actualHeaderNames -join [Environment]::NewLine) -ne
    (@($headerNames | Sort-Object) -join [Environment]::NewLine)) {
    throw "The public header inventory changed. Update the ABI exporter and review the new header before exporting a baseline."
}
$headers = @()
$declarations = [ordered]@{}
foreach ($headerName in $headerNames) {
    $headerPath = Join-Path $headerRoot $headerName
    if (-not (Test-Path -LiteralPath $headerPath -PathType Leaf)) {
        throw "Public API header is missing: $headerPath"
    }

    $headerItem = Get-Item -LiteralPath $headerPath
    $headers += [pscustomobject]@{
        name = $headerName
        size_bytes = [long]$headerItem.Length
        sha256 = (Get-FileHash -LiteralPath $headerPath -Algorithm SHA256).Hash.ToLowerInvariant()
    }

    $headerText = [System.IO.File]::ReadAllText($headerPath)
    $headerText = [regex]::Replace($headerText, '(?s)/\*.*?\*/', '')
    $headerText = [regex]::Replace($headerText, '(?m)//[^\r\n]*', '')
    $declarationPattern = '(?ms)^\s*(?<declaration>(?:[A-Za-z_][A-Za-z0-9_]*\s+|\*\s*)+[A-Za-z_][A-Za-z0-9_]*\s*\([^;{}]*?\)\s*);'

    foreach ($match in [regex]::Matches($headerText, $declarationPattern)) {
        $declaration = [regex]::Replace($match.Groups["declaration"].Value, '\s+', ' ').Trim()
        $declaration = [regex]::Replace($declaration, '\s*([(),*])\s*', '$1')
        $nameMatch = [regex]::Match($declaration, '\b(?<name>comtrace_[A-Za-z0-9_]+)\s*\(')
        if (-not $nameMatch.Success) {
            continue
        }

        $functionName = $nameMatch.Groups["name"].Value
        if ($declarations.Contains($functionName)) {
            throw "Duplicate public API declaration found: $functionName"
        }
        $declarations.Add($functionName, $declaration)
    }
}

$probeOutput = & $probe
if ($LASTEXITCODE -ne 0) {
    throw "ABI probe failed with exit code $LASTEXITCODE."
}
$probeJson = [string]::Join([Environment]::NewLine, [string[]]$probeOutput)
try {
    $layout = ConvertFrom-Json -InputObject $probeJson -ErrorAction Stop
}
catch {
    throw "ABI probe did not produce valid JSON: $($_.Exception.Message)"
}

$typeCount = @($layout.types.PSObject.Properties).Count
$functionNames = @($layout.public_functions | ForEach-Object { [string]$_ } | Sort-Object -Unique)
$headerFunctionNames = @($declarations.Keys | Sort-Object -Unique)
$functionCount = $functionNames.Count
if (@($layout.public_functions).Count -ne $functionCount) {
    throw "ABI probe public function inventory contains duplicate names."
}
if ($layout.manifest_format -ne 1 -or $typeCount -eq 0 -or $functionCount -eq 0) {
    throw "ABI probe output is missing the expected manifest format, public type layouts, or public function names."
}
if (($functionNames -join [Environment]::NewLine) -ne ($headerFunctionNames -join [Environment]::NewLine)) {
    $probeOnly = @($functionNames | Where-Object { $_ -notin $headerFunctionNames })
    $headerOnly = @($headerFunctionNames | Where-Object { $_ -notin $functionNames })
    throw "Public function inventory differs from installed headers. Probe-only: [$($probeOnly -join ', ')]; header-only: [$($headerOnly -join ', ')]."
}
if ($layout.analysis_status.size -lt 1 -or $layout.analysis_status.alignment -lt 1 -or
    @($layout.analysis_status.values.PSObject.Properties).Count -eq 0) {
    throw "ABI probe output is missing the analysis status enum layout or values."
}

$outputDirectory = Split-Path -Path $OutputPath -Parent
if (-not [string]::IsNullOrWhiteSpace($outputDirectory) -and
    -not (Test-Path -LiteralPath $outputDirectory -PathType Container)) {
    New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
}

$manifest = [pscustomobject]@{
    manifest_format = 1
    generated_utc = [DateTime]::UtcNow.ToString("o")
    machine = $env:COMPUTERNAME
    os_version = [Environment]::OSVersion.Version.ToString()
    powershell_version = $PSVersionTable.PSVersion.ToString()
    msvc_toolset_version = $env:VCToolsVersion
    probe_executable = $probe
    probe_sha256 = (Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash.ToLowerInvariant()
    public_headers = $headers
    public_function_declarations = $declarations
    layout = $layout
}

$json = ConvertTo-Json -InputObject $manifest -Depth 16
$fullOutputPath = [System.IO.Path]::GetFullPath($OutputPath)
[System.IO.File]::WriteAllText(
    $fullOutputPath,
    $json,
    [System.Text.UTF8Encoding]::new($false)
)

Write-Host "Public API layout manifest: $fullOutputPath"
Write-Host ("Target architecture: {0}" -f $layout.target.architecture)
Write-Host ("Public types: {0}" -f $typeCount)
Write-Host ("Public functions: {0}" -f $functionCount)
Write-Host ("Function declarations: {0}" -f $declarations.Count)
