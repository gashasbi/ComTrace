# ComTrace

**A Windows command-line tool for investigating COM, OLE, RPC, and related runtime activity.**

ComTrace captures and analyzes Windows Event Tracing for Windows (ETW) traces. It helps you understand which processes emitted relevant events, inspect COM and RPC activity, search for specific identifiers or event properties, and preserve trace data for later analysis.

It also provides read-only tools for inspecting COM registrations and Windows executable files (PE), comparing traces, and exporting structured JSON reports.

## What you can do with ComTrace

- **Capture activity:** record ETW events to an `.etl` file while you reproduce the behavior you want to investigate.
- **Explore traces:** inspect event summaries, process activity, COM/OLE operations, RPC calls, timelines, and relationships when the trace contains the required events and identifiers.
- **Search precisely:** filter by process, provider, event ID, COM identifiers (CLSID, IID, OID), Activity ID, or named event properties.
- **Compare runs:** compare two ETL or CTRA traces to help identify changes in observed activity.
- **Inspect COM registrations:** list registered COM classes and interfaces from the 32-bit and 64-bit registry views. This operation is read-only.
- **Inspect executables and DLLs:** examine PE headers, sections, imports, exports, resources, manifests, TLS metadata, load-configuration fields, and embedded PDB references without executing the file.
- **Create portable archives:** convert ETL traces to CTRA files, validate archive integrity, and perform best-effort recovery scans on damaged archives.
- **Export reports:** produce versioned JSON documents for further analysis or automation.

## Quick start

### 1. Download

Download the latest Windows x64 release from [ComTrace Releases](https://github.com/gashasbi/ComTrace/releases/latest) and extract the ZIP archive to a folder.

The release contains the command-line tools:

- `ComTrace.exe` — capture and analyze ETW traces, inspect PE files and COM registrations, search events, and compare traces.
- `ComTraceArchive.exe` — create, inspect, and recover-scan CTRA archives.

Open **64-bit PowerShell** in the extracted folder.

### 2. Capture a trace

Starting a new ETW capture normally requires an elevated PowerShell window (**Run as administrator**).

~~~powershell
.\ComTrace.exe --capture 60 .\capture.etl
~~~

This records a 60-second trace. While capture is running, reproduce the application behavior you want to investigate. Use a new output filename for each capture.

### 3. Inspect the trace

~~~powershell
.\ComTrace.exe --inspect .\capture.etl
~~~

To display a larger event sample:

~~~powershell
.\ComTrace.exe --inspect .\capture.etl 200
~~~

To export the trace and the available decoded analysis as a structured JSON document:

~~~powershell
.\ComTrace.exe --inspect .\capture.etl --analysis-json
~~~

You can also inspect, search, or compare an existing ETL file without administrator rights; elevation is normally needed only when starting a new capture.

## Common tasks

### Find COM or OLE activity

Search all COM events:

~~~powershell
.\ComTrace.exe --search .\capture.etl --com
~~~

Limit the search to one process (replace `1234` with its process ID):

~~~powershell
.\ComTrace.exe --search .\capture.etl --com --pid 1234
~~~

Search OLE-related events:

~~~powershell
.\ComTrace.exe --search .\capture.etl --ole
~~~

Search by a COM class identifier:

~~~powershell
.\ComTrace.exe --search .\capture.etl --clsid "{00000000-0000-0000-0000-000000000000}"
~~~

Search options can be combined. See [Search filters](docs/SEARCH.md) for provider, event, identity, Activity ID, and event-property examples.

### Compare two traces

~~~powershell
.\ComTrace.exe --compare .\before.etl .\after.etl
~~~

For machine-readable comparison output:

~~~powershell
.\ComTrace.exe --compare .\before.etl .\after.etl --json
~~~

### Inspect COM registrations

List registered COM classes and interfaces from both registry views:

~~~powershell
.\ComTrace.exe --com-registry
~~~

Select a specific view or request JSON output:

~~~powershell
.\ComTrace.exe --com-registry --view 32
.\ComTrace.exe --com-registry --view 64
.\ComTrace.exe --com-registry --view both --json
~~~

The inventory is read-only. Registration information describes configuration in the registry; it does not prove that a COM server is running, loadable, or successfully activated.

### Inspect an executable or DLL

Inspect a PE file without loading or executing it:

~~~powershell
.\ComTrace.exe --inspect-pe .\application.dll
~~~

Export the PE inspection as JSON:

~~~powershell
.\ComTrace.exe --inspect-pe .\application.dll --json
~~~

ComTrace reports static information found in the file. Imports describe declared dependencies; they do not prove that a module was loaded by a particular process. See [PE static inspection](docs/PE_ANALYSIS.md) for details and interpretation limits.

### Create and validate a CTRA archive

Convert an ETL trace to a portable CTRA archive:

~~~powershell
.\ComTraceArchive.exe .\capture.etl .\capture.ctra
~~~

Validate the archive:

~~~powershell
.\ComTraceArchive.exe --inspect .\capture.ctra
~~~

If an archive is damaged or incomplete, scan for complete readable records:

~~~powershell
.\ComTraceArchive.exe --recover .\damaged.ctra
~~~

Recovery is a best-effort scan. It does not repair or rewrite the original archive, and a successful recovery scan does not mean the archive is fully valid.

## Requirements

- Windows 10 or Windows 11, x64.
- 64-bit PowerShell for the examples above.
- Administrator privileges to start a new ETW capture.
- Existing ETL and CTRA files can be inspected without starting a capture session.

## Understanding the results

ComTrace reports evidence present in the input trace or file. A trace only contains events emitted during its capture window, by providers enabled for that capture. Provider availability, event fields, and emitted activity can vary by Windows version and system configuration.

Some relationships require identifiers that are not present in every event. ComTrace uses available evidence for correlations and leaves uncertain or ambiguous relationships unresolved rather than inventing missing identifiers. An absent event in a trace is not, by itself, proof that the corresponding activity did not occur.

PE inspection is static and does not execute the inspected file. COM registry inventory is read-only and does not register, unregister, load, or activate COM components.

## Build from source

To build ComTrace yourself, install Visual Studio 2022 with the **Desktop development with C++** workload, a Windows SDK, and CMake 3.21 or newer.

From an x64 Native Tools command prompt at the repository root:

~~~powershell
cmake --preset windows-vs2022-x64
cmake --build --preset windows-vs2022-x64-release --parallel
ctest --preset windows-vs2022-x64-release --output-on-failure
~~~

## Documentation

- [User guide](docs/USER_GUIDE.md) — capture, inspect, search, compare, and archive workflows.
- [Search filters](docs/SEARCH.md) — complete event-search syntax and examples.
- [PE static inspection](docs/PE_ANALYSIS.md) — supported PE data and limitations.
- [COM registrations](docs/COM_FOUNDATION.md) — registry inventory fields and interpretation.
- [CTRA archive format](docs/CTRA_FORMAT.md) — archive validation and recovery behavior.
- [Analysis JSON schema](schemas/comtrace.analysis.v1.schema.json).
- [COM registry JSON schema](schemas/comtrace.com_registry.v1.schema.json).

## License

ComTrace is distributed under the [MIT License](LICENSE).
