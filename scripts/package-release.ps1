param(
    [Parameter(Mandatory = $true)]
    [string]$ConfigurationDirectory,

    [Parameter(Mandatory = $true)]
    [string]$ReleaseTag,

    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory
)

$ErrorActionPreference = "Stop"

$configurationDirectory = (Resolve-Path -LiteralPath $ConfigurationDirectory).Path
$configurationName = Split-Path -Path $configurationDirectory -Leaf
if ($configurationName -notin @("Debug", "Release", "RelWithDebInfo", "MinSizeRel")) {
    $configurationName = "Release"
}

$buildCandidates = @(
    $configurationDirectory,
    (Split-Path -Path $configurationDirectory -Parent)
)
$buildDirectory = $buildCandidates | Where-Object {
    Test-Path -LiteralPath (Join-Path $_ "CMakeCache.txt") -PathType Leaf
} | Select-Object -First 1
if (-not $buildDirectory) {
    throw "Could not locate CMakeCache.txt for configuration directory: $configurationDirectory"
}

New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path

$stage = Join-Path ([IO.Path]::GetTempPath()) ("ComTrace-release-" + [Guid]::NewGuid().ToString("N"))
$zipName = "ComTrace-$ReleaseTag-win-x64.zip"
$zipPath = Join-Path $OutputDirectory $zipName
$exeAsset = Join-Path $OutputDirectory "ComTrace.exe"
$archiveAsset = Join-Path $OutputDirectory "ComTraceArchive.exe"
$oleFixtureAsset = Join-Path $OutputDirectory "ComTraceOleActivityFixture.exe"
$checksumPath = Join-Path $OutputDirectory "SHA256SUMS.txt"

try {
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    & cmake --install $buildDirectory --config $configurationName --prefix $stage
    if ($LASTEXITCODE -ne 0) {
        throw "CMake install failed with exit code $LASTEXITCODE."
    }

    $requiredFiles = @(
        "ComTrace.exe",
        "ComTraceArchive.exe",
        "ComTraceOleActivityFixture.exe",
        "ComTraceComLifetimeFixture.exe",
        "README.md",
        "LICENSE",
        "include/comtrace_analysis.h",
        "include/comtrace_lifetime.h",
        "include/comtrace_dde.h",
        "lib/ComTraceDataModel.lib",
        "lib/ComTraceLifetimeInstrumentation.lib",
        "lib/ComTraceDdeInstrumentation.lib",
        "lib/cmake/ComTrace/ComTraceConfig.cmake",
        "lib/cmake/ComTrace/ComTraceConfigVersion.cmake",
        "lib/cmake/ComTrace/ComTraceTargets.cmake",
        "schemas/comtrace.analysis.v1.schema.json",
        "schemas/comtrace.com_registry.v1.schema.json",
        "docs/API_CONTRACTS.md",
        "docs/API_COMPATIBILITY.md",
        "docs/ARCHITECTURE.md",
        "docs/PRE_GHIDRA_COMPLETION_PLAN.md",
        "docs/DATA_MODEL.md",
        "docs/PE_ANALYSIS.md",
        "docs/USER_GUIDE.md",
        "docs/REAL_TRACE_VALIDATION.md",
        "scripts/validate-real-trace.ps1"
    )
    foreach ($relativePath in $requiredFiles) {
        $path = Join-Path $stage ($relativePath -replace "/", [IO.Path]::DirectorySeparatorChar)
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Release package is missing $relativePath"
        }
    }

    if (Test-Path -LiteralPath $zipPath) {
        Remove-Item -LiteralPath $zipPath -Force
    }
    Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zipPath -CompressionLevel Optimal

    Copy-Item -LiteralPath (Join-Path $stage "ComTrace.exe") -Destination $exeAsset -Force
    Copy-Item -LiteralPath (Join-Path $stage "ComTraceArchive.exe") -Destination $archiveAsset -Force
    Copy-Item -LiteralPath (Join-Path $stage "ComTraceOleActivityFixture.exe") -Destination $oleFixtureAsset -Force

    $checksumLines = @()
    foreach ($file in @($zipPath, $exeAsset, $archiveAsset, $oleFixtureAsset)) {
        $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        $checksumLines += "$hash  $(Split-Path -Path $file -Leaf)"
    }
    $checksumLines | Set-Content -LiteralPath $checksumPath -Encoding ascii
}
finally {
    if (Test-Path -LiteralPath $stage) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}

Write-Host "Release package: $zipPath"
Write-Host "SHA-256 checksums: $checksumPath"
