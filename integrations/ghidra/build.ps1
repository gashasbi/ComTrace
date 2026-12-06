param(
    [string]$GhidraInstallDir = $env:GHIDRA_INSTALL_DIR
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($GhidraInstallDir)) {
    throw "Set GHIDRA_INSTALL_DIR or pass -GhidraInstallDir."
}

$GhidraInstallDir = (Resolve-Path -LiteralPath $GhidraInstallDir).Path
$buildScript = Join-Path $GhidraInstallDir "supportuildExtension.gradle"
$applicationProperties = Join-Path $GhidraInstallDir "Ghidraapplication.properties"
if (-not (Test-Path -LiteralPath $buildScript -PathType Leaf)) {
    throw "Not a valid Ghidra installation: $GhidraInstallDir"
}
if (-not (Test-Path -LiteralPath $applicationProperties -PathType Leaf)) {
    throw "Ghidra application.properties was not found: $applicationProperties"
}

$gradle = Get-Command "gradle" -ErrorAction SilentlyContinue
if ($null -eq $gradle) {
    throw "A Gradle version compatible with this Ghidra installation must be on PATH."
}

$versionLine = Select-String -LiteralPath $applicationProperties -Pattern "^application.version=" |
    Select-Object -First 1
if ($null -eq $versionLine) {
    throw "Unable to read application.version from $applicationProperties"
}
$ghidraVersion = ($versionLine.Line -split "=", 2)[1].Trim()

$extensionDir = Join-Path $PSScriptRoot "extension"
Push-Location -LiteralPath $extensionDir
try {
    & $gradle.Source "-PGHIDRA_INSTALL_DIR=$GhidraInstallDir" "buildExtension"
    if ($LASTEXITCODE -ne 0) {
        throw "Ghidra extension build failed with exit code $LASTEXITCODE."
    }

    $distributionDir = Join-Path $extensionDir "dist"
    $archive = Get-ChildItem -LiteralPath $distributionDir -Filter "*.zip" -File |
        Where-Object { $_.Name -notlike "ComTrace-Ghidra-0.1.0-Ghidra-*.zip" } |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if ($null -eq $archive) {
        throw "Gradle completed but no extension ZIP was found in $distributionDir."
    }

    $packageName = "ComTrace-Ghidra-0.1.0-Ghidra-$ghidraVersion.zip"
    $packagePath = Join-Path $distributionDir $packageName
    if ($archive.FullName -ne $packagePath) {
        Copy-Item -LiteralPath $archive.FullName -Destination $packagePath -Force
    }

    Write-Output "Ghidra extension package: $packagePath"
}
finally {
    Pop-Location
}
