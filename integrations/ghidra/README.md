# ComTrace for Ghidra

ComTrace for Ghidra is an optional bridge between Ghidra and the ComTrace
Windows command-line tools. ComTrace remains responsible for trace decoding,
PE inspection, COM/OLE/RPC analysis, evidence, and correlation. The extension
imports the resulting `comtrace.analysis` JSON document, presents its entities
and relationships, and can apply supported static PE addresses to the active
Ghidra program.

The extension does not require ComTrace C libraries and does not change the
root CMake build.

## Requirements

- Windows x64 for the ComTrace command-line tools.
- Ghidra 12.2 and a 64-bit JDK 25.
- Gradle 9.1 or later, as required by Ghidra 12.2.
- The Gradle version supported by the selected Ghidra distribution.
- A matching ComTrace release containing `ComTrace.exe` and
  `ComTraceArchive.exe`.

Builds are tied to the Ghidra installation used at build time. Rebuild the
extension against a new Ghidra installation when upgrading Ghidra.

## Build

Open PowerShell in the repository root and run:

```powershell
.integrationsghidrauild.ps1 -GhidraInstallDir "C:Toolsghidra_12.2_PUBLIC"
```

The script uses a compatible Gradle executable on PATH and writes the generated
extension archive under `integrations/ghidra/extension/dist`.

The equivalent direct build command is:

```powershell
$env:GHIDRA_INSTALL_DIR = "C:Toolsghidra_12.2_PUBLIC"
Set-Location .integrationsghidraextension
gradle -PGHIDRA_INSTALL_DIR="$env:GHIDRA_INSTALL_DIR" buildExtension
```

The Gradle version must satisfy the version range declared by the selected
Ghidra installation. Do not use an arbitrary system Gradle version.

## Install

In Ghidra, open **File → Install Extensions**, use the add button to select the
generated ZIP, enable the ComTrace extension, and restart Ghidra.

After restart, open **Tools → ComTrace**.

## Configure and use

1. Select the location of `ComTrace.exe`. The extension expects
   `ComTraceArchive.exe` beside it for CTRA analysis.
2. Select **Analyze ETL**, **Analyze CTRA**, or **Inspect PE**, or import an
   existing analysis JSON document.
3. Review the Summary, Entities, Relationships, and Evidence tabs.
4. To enrich an ETL analysis with the active Ghidra program's PE metadata,
   enable **Enrich ETL with active program PE** and enter both the PID and the
   trace-local process generation. PID alone is not treated as a stable
   process identity.
5. For a matching PE source, select an address-bearing entity and use
   **Go to selected**, or select **Apply PE labels** to create analysis labels.

## Supported inputs

- ETL: `ComTrace.exe --inspect <trace.etl> --analysis-json`
- ETL with selected process/PE enrichment:
  `ComTrace.exe --inspect <trace.etl> --analysis-json --pe-image <image.exe> --pid <pid> --generation <generation>`
- CTRA: `ComTraceArchive.exe --inspect <trace.ctra> --analysis-json`
- PE: `ComTrace.exe --inspect-pe <image.exe> --json`
- Existing analysis document: import the `comtrace.analysis` JSON file directly.

## Safety and evidence rules

The extension validates schema ID/version and verifies source, entity,
relationship, and evidence references before displaying an imported document.
It keeps the original JSON document and does not upgrade candidate or ambiguous
relationships to confirmed relationships.

Static PE addresses are mapped only when the PE source locator identifies the
same file as the active Ghidra program. An RVA is applied to Ghidra's current
program image base, and the resulting address must be inside program memory.
The extension currently labels the PE entry point, non-forwarded exports,
section starts, and TLS callback addresses when those coordinates are present.

Import rows are displayed, but the current ComTrace model does not expose an
IAT RVA for each import. COM/OLE/RPC timeline records are displayed with their
process, thread, activity, interface, timing, result, and evidence data. They
are not attributed to assembly instructions because the model does not supply
a verified call-site program counter or COM vtable slot.

A TLS callback label identifies a callback pointer recorded in the PE TLS
directory; it does not prove that the callback executed. Import/runtime module
correlations retain their original candidate or ambiguous state.

## Tests

From the extension directory, run:

```powershell
gradle test
```

The tests use deterministic JSON fixtures and do not require a live ETW session.
A build and installation against the target Ghidra distribution is still
required for final host-API validation.
