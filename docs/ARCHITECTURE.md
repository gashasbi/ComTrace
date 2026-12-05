# ComTrace Architecture

## Purpose

ComTrace is a native Windows analysis toolkit. It captures and inspects ETW traces, extracts COM/OLE/RPC/DDE observations, builds timelines and a trace-local relationship graph, compares traces, and reads or writes the CTRA event archive.

Priority 1 stabilizes the existing C core and defines migration boundaries. It does not add speculative Ghidra/IDA integrations or replace the current evidence sources.

## Current production build graph

CMake now expresses the production code as focused static libraries. These are link-time module boundaries, not separate processes or independently versioned runtime services.

```text
ComTrace CLI
  ├── ComTraceInspection
  │     ├── ComTraceAnalysis
  │     │     ├── ComTraceEtw
  │     │     ├── ComTraceArchiveIO
  │     │     └── ComTraceDataModel
  │     ├── ComTraceEtw
  │     └── Ws2_32
  ├── ComTraceCapture
  │     └── Advapi32
  └── ComTraceComRegistry
        ├── Advapi32
        └── Ole32

ComTraceArchive CLI
  ├── archive_main.c
  ├── etl_archive.c
  ├── archive_writer.c
  └── ComTraceArchiveIO
        ├── archive_reader.c
        └── archive_checksum.c

ComTraceLifetimeInstrumentation
  └── Advapi32, Ole32

ComTraceDdeInstrumentation
  └── Advapi32
```

### Production targets

| Target | Sources/responsibility | Direct dependencies |
|---|---|---|
| `ComTraceEtw` | ETL event decoding and property formatting, owned event records, event catalog, COM/OLE/DDE event extraction, COM identity | `Tdh`, `Advapi32` |
| `ComTraceArchiveIO` | CTRA reader and checksum implementation | `Advapi32` |
| `ComTraceAnalysis` | COM lifetime analysis, process lifecycle, COM/OLE/RPC/DDE timelines, RPC endpoint model, relationship/protocol graphs, object identity comparison, trace comparison, defensive PE32/PE32+ inspection, metadata adapters, and PE-import/runtime-image candidate correlation | `ComTraceEtw`, `ComTraceArchiveIO`, `ComTraceDataModel` |
| `ComTraceInspection` | ETL inspection coordination, property rendering, search filtering, and graph/process/image summaries | `ComTraceAnalysis`, `ComTraceEtw`, `Ws2_32` |
| `ComTraceCapture` | ETW capture | `Advapi32` |
| `ComTrace` | Primary CLI entry point and orchestration | `ComTraceInspection`, `ComTraceCapture`, `ComTraceComRegistry`, `ComTraceAnalysis`, `ComTraceDataModel` |
| `ComTraceComRegistry` | Read-only CLSID/IID registration inventory with explicit hive and registry-view provenance | `Advapi32`, `Ole32` |
| `ComTraceArchive` | ETL-to-CTRA conversion and archive CLI; owns the writer/ETL adapter sources | `ComTraceArchiveIO`, `ComTraceAnalysis`, `Advapi32` |
| `ComTraceLifetimeInstrumentation` | Optional application-side COM lifetime instrumentation | `Advapi32`, `Ole32` |
| `ComTraceDdeInstrumentation` | Optional application-side DDE instrumentation | `Advapi32` |

The main executable is intentionally thin at the target level. COM/RPC/OLE/DDE timeline ingestion, endpoint linking, and timeline summaries live in `etl_timeline.c`; process/image/graph lifecycle collection lives in `etl_lifecycle.c`; provider event classification and sample rendering live in `etl_event_report.c`; COM lifetime ingestion and summaries live in `etl_lifetime.c`; and the versioned analysis-document/PE export lives in `etl_analysis_export.c`. The ETL coordinator intentionally retains the ProcessTrace boundary, ordered event callback routing, context ownership, and CLI output selection. Domain-specific analysis, correlation, and report logic is kept in the focused modules rather than in the coordinator.

### Test and fixture structure

Unit-test executables generally compile the implementation source they exercise directly. This keeps the test boundary focused and allows test-only fault injection without exporting test hooks from production libraries. CLI tests invoke the built executables through CMake scripts. Windows integration fixtures exercise ETW, COM activation/lifetime, OLE, and DDE behavior.

The archive test surface includes:
- `ComTraceArchiveChecksumTests`: CRC-32 algorithm and standard vector.
- `ComTraceArchiveWriterTests`: serialization, output handling, and deterministic allocation/write/flush failures.
- `ComTraceArchiveReaderTests`: strict v1/v2 parsing, corruption, truncation, footer validation, recovery, and reader allocation failure cleanup.
- `ComTraceArchiveEtlTests`: ETL → CTRA → reader integration using a real ETW session.
- `ComTraceArchiveStressTests`: large archive behavior and memory/resource checks.

## Source responsibility map

| Area | Current source files | Responsibility |
|---|---|---|
| CLI and orchestration | `main.c`, `archive_main.c` | Parse commands, coordinate capture/inspection/compare/archive workflows, print results |
| ETW capture | `etw_capture.c` | Configure and capture ETW providers |
| ETL inspection and decoding | `etl_inspect.c`, `etl_timeline.c`, `etl_lifecycle.c`, `etl_event_report.c`, `etl_lifetime.c`, `etl_analysis_export.c`, `etl_search_filter.c`, `etl_graph_report.c`, `etl_decoder.c`, `etl_property_format.c`, `etl_property_print.c`, `etl_value.c` | Coordinate ProcessTrace and event aggregation; collect process/image/graph lifecycle events; classify provider events; ingest COM lifetime; export analysis documents; pair COM/RPC/OLE/DDE observations; match search filters; decode TDH metadata/properties; format values and graph/lifecycle reports |
| Event representation | `event_record.c`, `event_catalog.c`, `com_event.c`, `ole_event.c`, `dde_event.c`, `com_identity.c` | Own event payloads, classify event kinds, extract protocol and COM identity fields |
| COM registration inventory | `com_registry_catalog.c` | Read-only CLSID/IID registration inventory across HKCU/HKLM and explicit 32/64-bit registry views |
| Lifecycle and analysis | `process_lifecycle.c`, `com_lifetime_analysis.c`, `object_identity_compare.c` | Resolve process generations, aggregate instrumented COM lifetimes, compare object identities |
| Timelines | `com_timeline.c`, `ole_timeline.c`, `rpc_timeline.c`, `rpc_endpoint.c`, `dde_timeline.c` | Pair observations, preserve unmatched/ambiguous cases, correlate protocol activity |
| Relationship graph | `relationship_graph.c`, `protocol_graph.c` | Build trace-local nodes and evidence-backed edges across COM/OLE/RPC/DDE/process observations |
| Static PE analysis | `pe_inspect.c`, `pe_metadata.c` | Validate PE images and extract sections, imports/exports, resources/manifests, TLS metadata, load configuration, and CodeView/PDB references |
| Trace comparison | `trace_compare.c` | Build per-trace summaries and compare event, object, lifetime, and timing data |
| CTRA | `etl_archive.c`, `archive_writer.c`, `archive_reader.c`, `archive_checksum.c` | Convert ETL events to CTRA and validate/read/recover archives |
| Application instrumentation | `com_lifetime.c`, `dde_instrumentation.c` | Optional APIs applications can use to emit additional lifecycle observations |

## Public and internal API boundaries

The installed public headers expose the application instrumentation APIs and the versioned analysis-document API:
- include/comtrace_lifetime.h
- include/comtrace_dde.h
- include/comtrace_analysis.h

ComTraceDataModel is installed as a static library with comtrace_analysis.h. The analysis adapters, timeline, graph, ETL, archive, and PE headers under src/ remain internal implementation interfaces; they are not part of the installed SDK. In particular, pe_inspect.h is deliberately not installed as a public API because the PE reader remains an internal CLI/library boundary. The COM registry catalog is also internal. Any broader SDK should be designed around explicit versioning, opaque handles where useful, ownership rules, and a deliberate C ABI.

The COM registry inventory is emitted as a separate versioned JSON document and does not extend CTRA. See [COM_FOUNDATION.md](COM_FOUNDATION.md) for scope and interpretation limits.

## Existing architectural contracts

### CTRA

The current CTRA contract is documented in [CTRA_FORMAT.md](CTRA_FORMAT.md):

- The writer emits version 2.
- The reader accepts versions 1 and 2.
- Both versions use a 24-byte file header, 24-byte record header, and 88-byte event metadata block.
- Version 2 adds a CRC-32 field to the footer; version 1 has no checksum.
- Strict reading validates the complete archive. Recovery is a read-only scan and does not repair or rewrite a file.

CTRA is currently an ETW event archive, not a general-purpose container for arbitrary static-analysis entities or analysis results. Any broader payload model must be introduced through an explicit versioned extension strategy without changing the existing v1/v2 interpretation.

### Analysis model

The current implementation has useful domain-specific structures:

- ETW event records and extracted COM identity values.
- COM, OLE, RPC, and DDE timeline records.
- Process lifetime generations.
- Instrumented COM lifetime records and native identity bindings.
- Relationship graph nodes and edges.
- Per-trace comparison summaries.

The versioned comtrace.analysis model now provides a shared exchange format alongside the domain-specific structures. Tested C adapters export raw ETW evidence, process lifecycle, COM lifetime and timelines, OLE/RPC/DDE timelines, RPC endpoints, relationship graphs, registry inventory, PE metadata, and trace comparisons. The combined ETL analysis CLI can also add a static PE source and link its imports to process-generation-scoped runtime module observations only when the executable's exact path was recorded in the same ETL trace. ETL inspection can emit a combined analysis document with --inspect capture.etl --analysis-json; specialized registry, PE, and trace-comparison commands can also emit the same model. Existing domain structures remain authoritative, and the original ETL/CTRA files remain the complete raw evidence sources. See [DATA_MODEL.md](DATA_MODEL.md) for the schema, provenance rules, and migration status.

### Error and ownership model

Subsystems retain their specific status enums and manual init/destroy APIs. [API_CONTRACTS.md](API_CONTRACTS.md) records the current status semantics, native error domains, ownership rules, borrowed getter lifetimes, and allocation/cleanup expectations. This is a documented cross-module convention, not a breaking replacement of existing enums or structure layouts.

## Intended dependency direction

The incremental target architecture follows this direction:

1. **Platform and primitives:** Windows/ETW types, checked size arithmetic, error representation, allocation helpers where justified.
2. **Event and archive I/O:** ETW event ownership, TDH decoding, CTRA serialization/deserialization. These layers must not depend on graph or presentation code.
3. **Domain observations:** COM identity, process lifecycle, COM/OLE/RPC/DDE event and timeline models.
4. **Analysis model:** common entities, evidence/provenance, correlation results, relationship graph, and trace comparison.
5. **Adapters and applications:** ETW/CTRA input adapters, CLI commands, instrumentation libraries, and future external-tool adapters.

Dependencies must point inward toward stable lower-level contracts. The core analysis model must not depend on CLI formatting or a future disassembler integration. The current target graph is acyclic; future dependencies must preserve that property.

## Priority 1 completion gates

- [x] Document the actual source and target dependency graph and current public/internal header boundary.
- [x] Split production build targets along stable module boundaries without changing CLI or CTRA format.
- [x] Specify current ownership, lifetime, error-domain, and failure conventions.
- [x] Add deterministic allocation-failure regression coverage for event-record ownership, archive reader allocation, and archive writer allocation/write/flush paths.
- [x] Freeze and regression-document CTRA v1/v2 strict and recovery semantics, with reader/writer/checksum and ETL round-trip test coverage.
- [x] Specify a versioned central data model, machine-readable JSON Schema, referential-integrity rules, and an incremental migration plan.
- [x] Complete Windows x64 Debug and Release builds/tests and an elevated ETL → CTRA → reader run for this branch.

The `dev` branch has completed this infrastructure gate: Windows CI passes both Debug and Release builds/tests (89 tests per configuration), the elevated ETL → CTRA → reader integration, large-archive stress validation, and real-trace analysis JSON export. The local Debug build and all 89 tests also pass on the validated Windows x64 development machine. Domain adapters now export the supported COM, OLE, RPC, DDE, process, lifetime, endpoint, graph, registry, PE, and comparison data into the shared model. Source-specific structures remain authoritative within their analyzers, and an entity family may legitimately be absent when its provider or evidence was not present in the input trace. In the headless CI trace, OLE Performance and COM rundown providers did not emit events; their absence is reported as `NOT_EMITTED` rather than treated as proof of runtime OLE/rundown coverage.

## Migration rules

- Preserve the current C implementation unless a concrete module has a technical reason to use C++. Any C++ module must expose a clear C ABI at the boundary.
- Prefer small commits with tests over a broad rewrite.
- Keep capture, parsing, analysis, storage, and presentation responsibilities distinct.
- Do not turn uncertain correlations into confirmed relationships. Preserve missing and ambiguous evidence explicitly.
- Do not expose internal headers as public SDK merely because they are currently included by another source file.
- Do not change CTRA v1/v2 semantics in place.
- Do not add empty Ghidra/IDA integration scaffolding as part of infrastructure stabilization.
