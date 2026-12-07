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
- A matching ComTrace distribution containing `ComTrace.exe` and
  `ComTraceArchive.exe` in the same directory.

Builds are tied to the Ghidra installation used at build time. Rebuild the
extension against a new Ghidra installation when upgrading Ghidra.

## Build

Open PowerShell in the repository root and run:

```powershell
./integrations/ghidra/build.ps1 -GhidraInstallDir "C:/Tools/ghidra_12.2_PUBLIC"
```

The script uses a compatible Gradle executable on PATH and writes the generated
extension archive under `integrations/ghidra/extension/dist`.

## Install

In Ghidra, open **File → Install Extensions**, use the add button to select the
generated ZIP, enable the ComTrace extension, and restart Ghidra.

After restart, open **Tools → ComTrace** from a CodeBrowser window.

## Low-friction configuration

The extension discovers `ComTrace.exe` in this order:

1. The previously selected executable path saved in Ghidra preferences.
2. The `COMTRACE_HOME` environment variable. It may point to the installation
   directory, the repository root, or directly to `ComTrace.exe`. The locator
   checks common release output locations, including `build/Release`.
3. Directories listed in `PATH`.

If discovery fails, use **Locate** once to select the ComTrace engine. This is
the engine executable, not the PE currently open in Ghidra. The selected engine
path is saved for future Ghidra sessions. `ComTraceArchive.exe` is discovered
beside `ComTrace.exe`.

To make a repository checkout discoverable without using Locate, set
`COMTRACE_HOME` to the ComTrace repository root before starting Ghidra.

## Use

- Opening a PE in CodeBrowser automatically starts a background ComTrace
  inspection using the executable path already known to Ghidra. The user does
  not need to browse for or enter the PE path.
- **Reinspect Active PE** reruns that inspection manually when needed.
- **Apply PE labels** remains an explicit operation because it changes the
  active Ghidra program's symbols. It only adds ComTrace labels and leaves
  existing labels unchanged.
- **Analyze ETL** asks only for the ETL trace. Optional PE enrichment still
  requires a PID and the trace-local process generation to avoid guessing
  process identity.
- **Analyze CTRA** asks only for the CTRA archive.
- **Import JSON** loads an existing `comtrace.analysis` document.
- **Apply PE labels** creates supported analysis labels after verifying that
  the document's PE source matches the active Ghidra program.
- **Go to selected** navigates to an entity only when a verified PE address
  mapping exists.

Open **Tools → ComTrace** to review the automatically loaded Summary, Entities,
Relationships, and Evidence. PE inspection is performed when the program is
activated, even if the provider panel is opened afterward.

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
gradle clean test
```

The tests use deterministic JSON fixtures and do not require a live ETW session.
A build and installation against the target Ghidra distribution is still
required for final host-API validation.
