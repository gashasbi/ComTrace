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

Export all ETL events together with the decoded COM, OLE, RPC, DDE, process-lifecycle, and relationship-graph results in the central analysis document format:

```powershell
.\ComTrace.exe --inspect .\capture.etl --analysis-json
```

This writes one JSON document to standard output. Raw event evidence is retained for traceability; decoded process lifecycle, kernel image load/unload/rundown observations, COM/OLE/RPC/DDE records, and relationships are included when their providers and event fields are available. Runtime module events are independent observations and are not inferred from PE imports.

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

Export the same registry inventory through the versioned central analysis document:

```powershell
.\ComTrace.exe --com-registry --view both --analysis-json
```

The inventory is read-only. It reports registration metadata, not proof that a server is running or that activation will succeed. Check the partial-scan and truncation counters in JSON output. See [COM Foundation](COM_FOUNDATION.md) for field coverage and limitations.

## Inspect a PE image

Inspect a Windows executable or DLL without loading or executing it:

```powershell
.\ComTrace.exe --inspect-pe .\application.dll
```

The text report includes PE32/PE32+ headers, architecture, sections, named and ordinal imports/exports, delay imports, forwarded-export declarations, resources, manifest decode status, TLS directory and callback metadata, selected load-configuration fields, and CodeView/PDB identity.

Use `--json` to export the image through the shared, versioned analysis-document format:

```powershell
.\ComTrace.exe --inspect-pe .\application.dll --json
```

The JSON document uses schema ID `comtrace.analysis` version 1 and includes evidence-backed binary-module and metadata entities. Static imports are declarations in the image; they do not prove that a DLL was loaded by a particular process. TLS callback metadata does not prove that a callback ran. ComTrace does not execute the image or resolve runtime loader state.

To compare static imports with runtime image observations in the same trace, export a combined analysis document and supply the PID and process generation from that trace:

```powershell
.\\ComTrace.exe --inspect .\\capture.etl --analysis-json --pe-image .\\application.exe --pid 1234 --generation 1
```

The PE executable's full path must itself appear as an Image_Load or DCStart observation for that PID and generation. Only then are imported DLL basenames compared with runtime module observations in that same process generation. A single observed path is a `candidate`; multiple paths are `ambiguous`. The output is not proof of the Windows loader's exact resolution decision or of file identity. If the exact executable path is not observed in the trace, ComTrace refuses to create the links. Use the standalone PE inspection above when only static file metadata is available.

See [PE static inspection](PE_ANALYSIS.md) for parsing bounds and limitations.

## Create and validate a portable archive

Use `ComTraceArchive.exe` to convert an ETL trace into a portable CTRA archive. Run these commands from the folder containing the executable:

```powershell
.\ComTraceArchive.exe .\capture.etl .\capture.ctra
```

The ETL input is left unchanged. Quote paths that contain spaces.

Strictly validate the complete archive, including its records, completion footer, and CRC-32 checksum when present:

```powershell
.\ComTraceArchive.exe --inspect .\capture.ctra
```

Inspection is read-only. It reports the number of events read and lost, buffer statistics, trace clock type, pointer size, and checksum status. It fails when the archive is malformed, truncated, incomplete, has trailing data, or has an invalid checksum.

Export every archived event as raw evidence in the central analysis document format:

```powershell
.\ComTraceArchive.exe --inspect .\\capture.ctra --analysis-json
```

The JSON output preserves the CTRA source locator, event sequence, provider and event identity, ETW timestamp and clock frequency, process/thread identifiers, and a bounded hexadecimal preview of the first 64 bytes of each event's user data. Extended-data items are not yet represented in this raw-evidence export. Higher-level COM/OLE/RPC/DDE correlation is performed by the ETL inspection pipeline.

If an archive is damaged or incomplete, use recovery to scan for complete readable records:

```powershell
.\ComTraceArchive.exe --recover .\damaged.ctra
```

Recovery is a best-effort, read-only scan. It reports the number of records recovered, the byte offset where scanning stopped, and the reason. It does not repair, rewrite, or create another archive. A successful recovery scan does not mean the original archive is complete or fully valid. Only complete records that pass record validation are reported as recovered.

Run `ComTraceArchive.exe --help` for copyable examples. See [CTRA Format](CTRA_FORMAT.md) for the archive layout, checksum, validation rules, and recovery behavior.

## Notes

- Starting a new capture requires permission to create an ETW session and normally needs an elevated terminal.
- Inspecting, searching, and comparing existing traces does not require starting a capture session.
- A trace only contains events emitted during its capture window. Missing events or identifiers cannot be reconstructed if the source trace did not record them.
- Provider availability and event fields can vary between Windows versions.

Run `ComTrace.exe --help` and `ComTraceArchive.exe --help` for the complete command syntax.

For implementation details and format specifications, see the [developer reference](DEVELOPERS.md).
