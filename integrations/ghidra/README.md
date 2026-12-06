# ComTrace for Ghidra

ComTrace for Ghidra is an optional bridge between Ghidra and the ComTrace
Windows command-line tools. ComTrace remains responsible for trace decoding,
PE inspection, COM/OLE/RPC analysis, evidence, and correlation. The extension
imports the resulting `comtrace.analysis` JSON document, presents its entities
and relationships, and can apply supported static PE addresses to the active
Ghidra program.

The extension does not require the ComTrace C libraries and does not change the
root CMake build.

## Requirements

- Windows x64 for the ComTrace command-line tools.
- Ghidra 12.2 and the JDK version required by that Ghidra distribution (Java 21
  for Ghidra 12.2).
- The Gradle version supported by the selected Ghidra distribution.
- A matching ComTrace release containing `ComTrace.exe` and
  `ComTraceArchive.exe`.

Builds are tied to the Ghidra installation used at build time. Rebuild the
extension against a new Ghidra installation when upgrading Ghidra.

## Build

Open PowerShell in `integrations/ghidra/extension`, then run:

```powershell
$env:GHIDRA_INSTALL_DIR = "C:\Tools\ghidra_12.2_PUBLIC"
& "$env:GHIDRA_INSTALL_DIR\support\gradle\gradle.bat" buildExtension
```

When the distribution does not include its Gradle launcher, use a compatible
system Gradle executable:

```powershell
gradle -PGHIDRA_INSTALL_DIR="C:\Tools\ghidra_12.2_PUBLIC" buildExtension
```

The generated extension archive is written under `extension/dist`.

## Install

In Ghidra, open **File → Install Extensions**, use the add button to select the
generated ZIP, enable the ComTrace extension, and restart Ghidra.

## Data flow

- ETL: `ComTrace.exe --inspect <trace.etl> --analysis-json`
- ETL with selected process/PE enrichment:
  `ComTrace.exe --inspect <trace.etl> --analysis-json --pe-image <image.exe> --pid <pid> --generation <generation>`
- CTRA: `ComTraceArchive.exe --inspect <trace.ctra> --analysis-json`
- PE: `ComTrace.exe --inspect-pe <image.exe> --json`
- Existing analysis document: import the `comtrace.analysis` JSON file directly.

A PID and process generation are both required for the optional ETL/PE
enrichment. The extension must not infer a process generation from a PID alone.

## Source layout

- `src/main/java`: Ghidra plugin and UI.
- `src/test/java`: contract, process invocation, and address-mapping tests.
- `src/test/resources`: small deterministic analysis documents.
- `src/main/resources`: extension metadata and help resources.

See [the mapping contract](docs/MAPPING.md) for what can and cannot be mapped
into a Ghidra program.
