# ComTrace Architecture

## Purpose

ComTrace is a native Windows analysis toolkit. Its current implementation captures and inspects ETW traces, extracts COM/OLE/RPC/DDE observations, builds timelines and a trace-local relationship graph, compares traces, and reads or writes the CTRA event archive.

This document records the current architecture and the intended direction for Priority 1. It is not a promise that planned modules already exist.

## Current build structure

### Executables

- `ComTrace` is the primary CLI. Its target currently compiles ETW capture, ETL inspection and decoding, event/property handling, COM identity and lifetime analysis, process lifecycle, COM/OLE/RPC/DDE timelines, relationship/protocol graph code, trace comparison, and CTRA reader/checksum code into one executable.
- `ComTraceArchive` is a separate CLI for ETL-to-CTRA conversion, strict archive inspection, and recovery scanning. It compiles the ETL archive adapter, CTRA writer/reader, and checksum implementation.

### Libraries and fixtures

- `ComTraceLifetimeInstrumentation` is a static library with an installed public header under `include/`.
- `ComTraceDdeInstrumentation` is a static library with an installed public header under `include/`.
- COM lifetime, COM server/client, DDE instrumentation, and OLE activity fixtures exercise real Windows APIs and ETW behavior.
- Most analysis and archive headers currently live under `src/` and are implementation-facing rather than installed SDK headers.

### Source responsibility map

| Area | Current source files | Responsibility |
|---|---|---|
| CLI and orchestration | `main.c`, `archive_main.c` | Parse commands, coordinate capture/inspection/compare/archive workflows, print results |
| ETW capture | `etw_capture.c` | Configure and capture ETW providers |
| ETL inspection and decoding | `etl_inspect.c`, `etl_decoder.c`, `etl_property_format.c`, `etl_property_print.c`, `etl_value.c` | Read ETL events, decode TDH metadata/properties, format and print values |
| Event representation | `event_record.c`, `event_catalog.c`, `com_event.c`, `ole_event.c`, `dde_event.c`, `com_identity.c` | Own event payloads, classify event kinds, extract protocol and COM identity fields |
| Lifecycle and analysis | `process_lifecycle.c`, `com_lifetime_analysis.c`, `object_identity_compare.c` | Resolve process generations, aggregate instrumented COM lifetimes, compare object identities |
| Timelines | `com_timeline.c`, `ole_timeline.c`, `rpc_timeline.c`, `rpc_endpoint.c`, `dde_timeline.c` | Pair observations, preserve unmatched/ambiguous cases, correlate protocol activity |
| Relationship graph | `relationship_graph.c`, `protocol_graph.c` | Build trace-local nodes and evidence-backed edges across COM/OLE/RPC/DDE/process observations |
| Trace comparison | `trace_compare.c` | Build per-trace summaries and compare event, object, lifetime, and timing data |
| CTRA | `etl_archive.c`, `archive_writer.c`, `archive_reader.c`, `archive_checksum.c` | Convert ETL events to CTRA and validate/read/recover archives |
| Application instrumentation | `com_lifetime.c`, `dde_instrumentation.c` | Optional APIs applications can use to emit additional lifecycle observations |

## Existing architectural contracts

### CTRA

The current CTRA contract is documented in [CTRA_FORMAT.md](CTRA_FORMAT.md):

- The writer emits version 2.
- The reader accepts versions 1 and 2.
- Both versions use a 24-byte file header, 24-byte record header, and 88-byte event metadata block.
- Version 2 adds a CRC-32 field to the footer; version 1 has no checksum.
- Strict reading validates the complete archive. Recovery is a read-only scan and does not repair or rewrite a file.

CTRA is currently an ETW event archive, not yet a general-purpose container for arbitrary static-analysis entities or analysis results. Any broader payload model must be introduced through an explicit versioned extension strategy without changing the existing v1/v2 interpretation.

### Analysis model

The current implementation has useful domain-specific structures:

- ETW event records and extracted COM identity values.
- COM, OLE, RPC, and DDE timeline records.
- Process lifetime generations.
- Instrumented COM lifetime records and native identity bindings.
- Relationship graph nodes and edges.
- Per-trace comparison summaries.

The relationship graph intentionally avoids inventing causality: missing identifiers remain unlinked, and ambiguous candidates do not produce edges. See [RELATIONSHIP_GRAPH.md](RELATIONSHIP_GRAPH.md).

These structures are not yet one shared, versioned analysis data model. They are separate subsystem models connected by orchestration code and graph-building functions.

## Initial architecture findings

1. The primary analysis executable is a large aggregate target. Most analysis subsystems are compiled directly into `ComTrace` rather than exposed as independently testable internal libraries.
2. The CLI/orchestration layer and core analysis implementation are not yet cleanly separated at the build-target level.
3. `etl_inspect.c` is substantially larger than the other source files (about 163 KB in the current tree), so its responsibilities should be mapped before any split.
4. `CMakeLists.txt` is also large (about 35 KB) and contains production targets, test targets, fixtures, CLI tests, and installation rules in one file.
5. Most internal analysis headers are under `src/`; the installed public header surface is currently limited to the lifetime and DDE instrumentation APIs.
6. Subsystems define their own status enums and use explicit init/destroy or open/close functions. This is a workable C pattern, but ownership, reset behavior, failure-state guarantees, and native error preservation need to be documented consistently.
7. The current analysis model stores domain-specific observations and correlation outcomes, but there is no single versioned entity/evidence model shared by all subsystems.
8. The CI workflow currently runs on pushes to `dev` and manual dispatch; it does not declare a `pull_request` trigger.

## Intended dependency direction

The incremental target architecture should follow this direction:

1. **Platform and primitives:** Windows/ETW types, checked size arithmetic, error representation, allocation helpers where justified.
2. **Event and archive I/O:** ETW event ownership, TDH decoding, CTRA serialization/deserialization. These layers must not depend on graph or presentation code.
3. **Domain observations:** COM identity, process lifecycle, COM/OLE/RPC/DDE event and timeline models.
4. **Analysis model:** common entities, evidence/provenance, correlation results, relationship graph, and trace comparison.
5. **Adapters and applications:** ETW/CTRA input adapters, CLI commands, instrumentation libraries, and future external-tool adapters.

Dependencies must point inward toward stable lower-level contracts. The core analysis model must not depend on CLI formatting or a future disassembler integration.

## Priority 1 completion gates

- [ ] Document the actual source and target dependency graph, including cycles or layering violations.
- [ ] Split production build targets along stable module boundaries without changing CLI behavior.
- [ ] Define ownership and lifetime contracts for every public/internal aggregate type.
- [ ] Define a consistent error-reporting convention that preserves useful Win32 and TDH error values.
- [ ] Add deterministic allocation-failure and cleanup tests to critical modules.
- [ ] Freeze and regression-test CTRA v1/v2 strict and recovery semantics.
- [ ] Specify a versioned central data model for entities, relationships, evidence, provenance, timestamps, process generations, and ambiguity/confidence.
- [ ] Migrate existing observations incrementally, preserving source evidence and existing CLI/archive compatibility.
- [ ] Run Release and Debug CI on supported Windows x64 configurations.

## Migration rules

- Preserve the current C implementation unless a concrete module has a technical reason to use C++. Any C++ module must expose a clear C ABI at the boundary.
- Prefer small commits with tests over a broad rewrite.
- Keep capture, parsing, analysis, storage, and presentation responsibilities distinct.
- Do not turn uncertain correlations into confirmed relationships. Preserve missing and ambiguous evidence explicitly.
- Do not expose internal headers as public SDK merely because they are currently included by another source file.
- Do not change CTRA v1/v2 semantics in place.
- Do not add empty Ghidra/IDA integration scaffolding as part of infrastructure stabilization.
