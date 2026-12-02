# ComTrace

**Capture, search, and analyze Windows COM/OLE activity.**

ComTrace is a Windows x64 command-line tool that reads ETW traces and helps investigate COM, OLE, and related RPC activity.

## What it does

- Capture COM/OLE activity and kernel process/image-load events from Windows.
- Inspect ETL traces for process-scoped runtime module load, unload, and image-rundown observations separately from static PE import declarations.
- Inspect events, processes, calls, and operation timelines.
- Search traces by process, provider, event, COM identifier, or event property.
- Compare two traces.
- Convert ETL traces into portable CTRA archives and check their integrity.
- Inventory registered COM classes and interfaces across 32-bit and 64-bit registry views.
- Inspect PE32 and PE32+ executables and DLLs for headers, sections, imports/exports, resources, manifests, TLS metadata, load configuration, and CodeView/PDB references.
- Export ETL, COM registry, PE, and trace-comparison results through a versioned JSON analysis model.

## Get started

Download the latest Windows build from [Releases](https://github.com/gashasbi/ComTrace/releases).

Open **64-bit PowerShell as Administrator** in the folder containing the executables.

Capture activity for 60 seconds:

```powershell
.\ComTrace.exe --capture 60 .\capture.etl
```

Inspect the trace:

```powershell
.\ComTrace.exe --inspect .\capture.etl
```

Search COM activity from a process (replace `1234` with its process ID):

```powershell
.\ComTrace.exe --search .\capture.etl --com --pid 1234
```

Compare two traces:

```powershell
.\ComTrace.exe --compare .\before.etl .\after.etl
```

Inspect an executable or DLL without running it:

```powershell
.\ComTrace.exe --inspect-pe .\application.dll
.\ComTrace.exe --inspect-pe .\application.dll --json
```

Create and inspect an archive:

```powershell
.\ComTraceArchive.exe .\capture.etl .\capture.ctra
.\ComTraceArchive.exe --inspect .\capture.ctra
```

For all command options, run `ComTrace.exe --help` or `ComTraceArchive.exe --help`.

## Requirements

- Windows 10 or Windows 11, x64
- Administrator rights to start a new ETW capture
- Existing ETL files can be inspected without starting a capture session

ComTrace analyzes the events recorded in a trace. Results depend on the activity and event data available in that trace; missing identifiers are not guessed. The current supported target is Windows x64.

## Build from source

Requirements: Visual Studio 2022 with Desktop development with C++, Windows SDK, and CMake 3.21 or newer.

From an x64 Native Tools Command Prompt:

```powershell
cmake --preset windows-vs2022-x64
cmake --build --preset windows-vs2022-x64-release --parallel
ctest --preset windows-vs2022-x64-release --output-on-failure
```

## Documentation

- [User guide](docs/USER_GUIDE.md)
- [Search filters](docs/SEARCH.md)
- [COM Foundation](docs/COM_FOUNDATION.md)
- [Developer and format reference](docs/DEVELOPERS.md)

## License

MIT
