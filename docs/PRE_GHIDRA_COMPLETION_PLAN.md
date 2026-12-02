# Pre-Ghidra Completion Plan

## Goal

Make ComTrace a dependable, independently usable Windows reverse-engineering analysis tool before starting any Ghidra integration. This plan deliberately excludes Ghidra plugins, Ghidra APIs, and Ghidra-specific data exchange.

## Completion principles

- Implement capabilities, not documentation-only placeholders.
- Preserve raw ETL/CTRA evidence and source provenance.
- Never turn missing identifiers or temporal proximity into confirmed identity or causality.
- Keep the core implementation in C unless a concrete technical requirement justifies another language.
- Preserve existing CTRA v1/v2 compatibility.
- Keep the supported release target Windows x64 until other architectures have their own configure, build, test, and real-trace evidence.
- Keep existing subsystem APIs source-compatible while introducing new versioned public APIs.
- Treat privileged and interactive validation as separate gates; a skipped test is not a pass.

## Workstreams and exit criteria

### 1. Shared analysis model

- Implement an ownership-safe, versioned analysis document library.
- Implement schema validation and cross-record referential-integrity validation.
- Add adapters for process lifecycle, COM identity and lifetime, COM/RPC/OLE/DDE timelines, relationship graphs, registry inventory, and trace comparison.
- Preserve unmatched, candidate, ambiguous, unknown, and truncated states.
- Preserve source references, raw coordinates, decoder provenance, and correlation rule versions.
- Add deterministic JSON serialization, round-trip tests, malformed-input tests, and compatibility fixtures.

Exit gate: every supported analysis subsystem can be exported through the shared model; exported documents pass schema and referential-integrity validation; round-trip tests preserve unknown extensions and evidence references.

### 2. ETW capture and decoding reliability

Current implementation preserves ETL clock type and trace-header metadata in the shared analysis source, maps QPC/system-timer/CPU-cycle clocks without relabeling unknown timestamps, and reports final event, log-buffer, and real-time-buffer loss counters. This is progress toward the gate, not evidence that every provider emitted events or that all TDH payloads are decoded. Provider semantics, unsupported payload preservation, and interactive OLE/COM rundown validation remain open.

- Audit provider enablement, session configuration, event loss counters, buffer loss, clock metadata, and capture shutdown.
- Make capture summaries distinguish provider registration, provider enablement, emitted events, captured events, and missing telemetry.
- Audit TDH decoding for scalar, array, structure, map, binary, Unicode, UTF-8, XML, JSON, pointer-sized, and malformed properties.
- Record unsupported or undecodable properties without silently dropping evidence.
- Expand provider/event catalog coverage based on real Windows traces and documented provider metadata.

Exit gate: fixture tests cover supported TDH shapes and malformed inputs; capture reports loss and provider state accurately; real ETL-to-CTRA conversion preserves event descriptors, payloads, timestamps, activity identifiers, and capture metadata.

### 3. COM/OLE/RPC/DDE analysis

- Audit COM activation, class-factory, object, interface, proxy/stub, rundown, and server registration observations.
- Improve the evidence-backed mapping between CLSID, AppID, server executable, IID, IPID, OID, process generation, and activation observations.
- Keep native observations separate from optional application instrumentation.
- Expand RPC endpoint/interface/procedure and client/server correlation without assuming every RPC interface is a COM IID.
- Expand OLE clipboard, IDataObject, drag/drop, and operation lifecycle coverage.
- Preserve DDE conversation and transaction identity, role, metadata mismatch, and ambiguous correlation.
- Add explicit diagnostics for unavailable provider events and incomplete traces.

Exit gate: deterministic unit fixtures cover positive, negative, unmatched, ambiguous, and malformed cases; real interactive Windows validation demonstrates the event families that the OS actually emits; limitations are explicit and machine-readable.

### 4. Static PE analysis

- Add a bounded, defensive PE reader for DOS, COFF, optional headers, sections, data directories, and architecture.
- Extract imports, delay imports, exports, forwarded exports, resources, manifests, TLS callbacks, load configuration, and debug-directory/PDB references where present.
- Validate all offsets, RVAs, sizes, integer arithmetic, and section mappings before reading.
- Handle PE32 and PE32+; report unsupported or malformed constructs without crashing.
- Capture kernel Image_Load/Image_Unload/DCStart/DCEnd events and export their process-scoped runtime module observations separately from static import declarations.
- Build a dependency view that distinguishes declared imports from observed runtime module loads and links them only when evidence and process identity support the connection.
- Define source references and binary-module entities in the shared analysis model.

Exit gate: fixture corpus covers PE32/PE32+, malformed/truncated files, unusual section layouts, forwarded exports, delay imports, and debug data; output is deterministic and fuzz/stress-safe.

### 5. Public API and modular architecture

- Separate ETL ingestion, domain analysis, model serialization, static PE inspection, and presentation.
- Decompose the oversized ETL inspection implementation by responsibility without changing observable CLI behavior.
- Publish stable headers and documented ownership/error/versioning contracts.
- Provide library targets and install/package rules for supported public APIs.
- Keep CLI output as a client of the analysis APIs rather than the only way to access results.

Exit gate: external sample client builds using installed headers/libraries; API compatibility checks and package-content tests pass; CLI regression tests remain green.

### 6. Validation, performance, and release readiness

- Maintain unit, integration, stress, malformed-input, and end-to-end test layers.
- Add representative anonymized or synthetic trace fixtures with known expected results.
- Measure large ETL/CTRA/PE inputs, peak memory, throughput, and repeated-run resource stability.
- Validate Debug and Release on supported Windows x64 CI.
- Maintain a manual Windows 10, Windows 11, and Windows Server matrix with exact build numbers and elevated/interactive test outcomes.
- Verify release packaging, clean-machine installation, CLI help, and version metadata.

Exit gate: CI is green; elevated ETW integration has passed on a supported environment; interactive OLE validation has passed on a desktop where those events are emitted; stress and package checks pass; all unavailable matrix cells are explicitly marked unverified.

## Suggested implementation order

1. Shared model foundation and schema validation.
2. First adapters: process lifecycle and COM identity.
3. Timeline, graph, registry, and comparison adapters.
4. ETW capture/decoder reliability.
5. COM/OLE/RPC/DDE coverage improvements.
6. Defensive PE analysis and runtime module observations.
7. Public API, ETL inspection decomposition, and packaging.
8. Full validation matrix and release readiness review.

Implementation and validation work is performed directly on `dev`, in a small number of meaningful commits per coherent milestone. Ghidra integration starts only after all applicable exit gates pass.
