# User Guide

## Capture a trace

Open **64-bit PowerShell as Administrator** and run:

```powershell
.\ComTrace.exe --capture 60 .\capture.etl
```

Reproduce the COM or OLE activity you want to investigate while capture is running. The output is an ETL trace.

## Inspect the trace

```powershell
.\ComTrace.exe --inspect .\capture.etl
```

ComTrace summarizes the events and displays a sample, including available COM/OLE operations, RPC calls, process activity, and relationships.

To display a larger sample:

```powershell
.\ComTrace.exe --inspect .\capture.etl 200
```

## Find events

Search COM events:

```powershell
.\ComTrace.exe --search .\capture.etl --com
```

Limit the search to a process:

```powershell
.\ComTrace.exe --search .\capture.etl --com --pid 1234
```

Search OLE activity:

```powershell
.\ComTrace.exe --search .\capture.etl --ole
```

Filters can be combined. See [Search filters](SEARCH.md) for examples.

## Compare traces

```powershell
.\ComTrace.exe --compare .\before.etl .\after.etl
```

Add `--json` for machine-readable output. Comparison is based on the events and identifiers available in each trace.

## Inspect COM registrations

List registered COM classes and interfaces from both 32-bit and 64-bit registry views:

```powershell
.\ComTrace.exe --com-registry
```

Select one registry view or emit JSON for automation:

```powershell
.\ComTrace.exe --com-registry --view 32
.\ComTrace.exe --com-registry --view 64
.\ComTrace.exe --com-registry --view both --json
```

The inventory is read-only. It reports registration metadata, not proof that a server is running or that activation will succeed. Check the partial-scan and truncation counters in JSON output. See [COM Foundation](COM_FOUNDATION.md) for field coverage and limitations.

## Save a portable archive

Convert ETL to CTRA:

```powershell
.\ComTraceArchive.exe .\capture.etl .\capture.ctra
```

Inspect and validate the archive:

```powershell
.\ComTraceArchive.exe --inspect .\capture.ctra
```

## Notes

- Starting a new capture requires permission to create an ETW session and normally needs an elevated terminal.
- Inspecting, searching, and comparing existing traces does not require starting a capture session.
- A trace only contains events emitted during its capture window. Missing events or identifiers cannot be reconstructed if the source trace did not record them.
- Provider availability and event fields can vary between Windows versions.

Run `ComTrace.exe --help` and `ComTraceArchive.exe --help` for the complete command syntax.

For implementation details and format specifications, see the [developer reference](DEVELOPERS.md).
