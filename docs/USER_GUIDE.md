# User Guide

This guide covers the everyday workflow: capture a trace, inspect it, find relevant activity, and compare or archive results.

## 1. Capture activity

Open **64-bit PowerShell as Administrator** and run:

```powershell
.\ComTrace.exe --capture 60 .\capture.etl
```

The first argument is the capture duration in seconds (1–3600). Choose a new output filename for each capture.

Reproduce the COM or OLE operation you want to investigate while the capture is running. The resulting ETL file contains the events Windows providers emitted during that period.

## 2. Inspect a trace

```powershell
.\ComTrace.exe --inspect .\capture.etl
```

Inspection summarizes the trace and displays a limited sample of events. The analysis includes available COM/OLE operations, RPC calls, process lifetimes, and relationships.

To change the number of displayed event samples:

```powershell
.\ComTrace.exe --inspect .\capture.etl 200
```

The sample limit changes the displayed event sample, not the amount of trace analyzed.

## 3. Search for activity

Search all COM events:

```powershell
.\ComTrace.exe --search .\capture.etl --com
```

Limit results to one process:

```powershell
.\ComTrace.exe --search .\capture.etl --com --pid 1234
```

Search by OLE activity:

```powershell
.\ComTrace.exe --search .\capture.etl --ole
```

You can combine filters such as provider, event ID, process ID, thread ID, CLSID, IID, OID, and Activity ID. Property filters are also available.

See [Search options](SEARCH.md) for the complete list and examples. Use `--max-events` to control the maximum number of matching events printed.

## 4. Compare two traces

```powershell
.\ComTrace.exe --compare .\before.etl .\after.etl
```

Inputs may be ETL or CTRA files. For machine-readable output:

```powershell
.\ComTrace.exe --compare .\before.etl .\after.etl --json
```

Comparison reports differences in event counts, available COM identities, timelines, and operation timings. Results depend on the events and identity fields present in each trace.

## 5. Create and inspect an archive

Convert an ETL file to CTRA:

```powershell
.\ComTraceArchive.exe .\capture.etl .\capture.ctra
```

Validate and summarize the archive:

```powershell
.\ComTraceArchive.exe --inspect .\capture.ctra
```

Scan recoverable records from a damaged or incomplete archive without modifying the source:

```powershell
.\ComTraceArchive.exe --recover .\capture.ctra
```

New archives use CTRA v2 with a CRC-32 integrity check. CTRA v1 archives remain readable. CRC-32 detects accidental corruption; it is not a security signature.

## 6. Understand missing events

A trace only contains events that were emitted while the trace was active. Results can vary with:

- Windows version and installed provider manifests.
- Permissions and whether the capture session could enable optional providers.
- Whether the application performed the operation during capture.
- Whether the provider exposed the identity or property in its event schema.

A provider being enabled does not mean it emitted events. Missing identifiers remain unknown; ComTrace does not guess them.

For an existing ETL file, inspection and search do not require starting a new ETW session. Capturing a new trace may require Administrator privileges.

## More information

- [Search options](SEARCH.md)
- [CTRA archive format](CTRA_FORMAT.md)
- [Real trace validation](REAL_TRACE_VALIDATION.md)
- [Technical documentation index](README.md)
