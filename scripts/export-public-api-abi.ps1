[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$AbiProbeExe,
    [Parameter(Mandatory = $true)]
    [string]$OutputPath,
    [string]$HeaderDirectory = (Join-Path (Split-Path $PSScriptRoot -Parent) "include")
)

$ErrorActionPreference = "Stop"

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
$headers = @()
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
$functionCount = @($layout.public_functions).Count
if ($layout.manifest_format -ne 1 -or $typeCount -eq 0 -or $functionCount -eq 0) {
    throw "ABI probe output is missing the expected manifest format, public type layouts, or public function names."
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
    layout = $layout
}

$json = ConvertTo-Json -InputObject $manifest -Depth 12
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
