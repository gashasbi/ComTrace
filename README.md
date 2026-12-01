# ComTrace

**Capture and analyze Windows COM/OLE activity from ETW traces.**

ComTrace is a Windows x64 command-line tool for investigating COM, OLE, and related RPC activity. It turns ETW trace files into searchable events, operation timelines, relationship summaries, and portable archives.

## What you can do

- **Capture** COM/OLE activity from a Windows machine.
- **Inspect** events, COM/OLE operations, RPC calls, process lifetimes, and relationships.
- **Search** traces by process, thread, provider, event, COM identifiers, activity, or event properties.
- **Compare** two traces to find changes in events, COM objects, and operation timings.
- **Archive** ETL traces in the CTRA format and validate archive integrity.

ComTrace is currently a **command-line analysis tool** for Windows x64. It is not a GUI application or a Ghidra plugin.

## Quick start

Download a build from [GitHub Releases](https://github.com/gashasbi/ComTrace/releases), or [build it from source](#build-from-source).

Open a terminal in the folder containing the executables.

Capture 60 seconds of activity (run the terminal as Administrator):

```powershell
.\ComTrace.exe --capture 60 .\capture.etl
```

Inspect the trace:

```powershell
.\ComTrace.exe --inspect .\capture.etl
```

Find COM events from a process:

```powershell
.\ComTrace.exe --search .\capture.etl --com --pid 1234
```

Create and inspect a portable archive:

```powershell
.\ComTraceArchive.exe .\capture.etl .\capture.ctra
.\ComTraceArchive.exe --inspect .\capture.ctra
```

Compare two captures:

```powershell
.\ComTrace.exe --compare .\before.etl .\after.etl
```

Run `ComTrace.exe --help` or `ComTraceArchive.exe --help` to see all available options.

## Build from source

### Requirements

- Windows 10 or Windows 11, x64
- Visual Studio 2022 with the **Desktop development with C++** workload
- Windows SDK
- CMake 3.21 or newer

From an x64 Native Tools Command Prompt in the repository directory:

```powershell
cmake --preset windows-vs2022-x64
cmake --build --preset windows-vs2022-x64-release --parallel
```

The executables are produced in the configured build directory. To run the test suite:

```powershell
ctest --preset windows-vs2022-x64-release --output-on-failure
```

Use the corresponding `debug` preset for a Debug build.

## Important notes

- Starting a new ETW capture may require an elevated terminal.
- Available events and identifiers depend on the Windows version, providers, and activity recorded during the trace. Enabling a provider does not guarantee that it emits events.
- Some COM/OLE identities may be absent from the source trace. ComTrace does not invent missing identifiers or infer undocumented payload fields.
- ComTrace reports trace evidence; it does not determine whether an operation is malicious or vulnerable.
- The supported target is Windows x64. x86 and ARM64 are not currently supported.

## Documentation

- [User guide](docs/USER_GUIDE.md) — common tasks and practical examples.
- [Search options](docs/SEARCH.md) — event and property filters.
- [Documentation index](docs/README.md) — user guides and technical references.
- [CTRA format](docs/CTRA_FORMAT.md) — archive compatibility and format details.

## License

See [LICENSE](LICENSE).
