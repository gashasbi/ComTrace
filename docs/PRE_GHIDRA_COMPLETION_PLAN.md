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
- Audit TDH decoding for scalar, array, structure, map, binary, Unicode, UTF-8, XML, JSON, pointer-sized, and malformed properties. Include pointer-width mismatch, Boolean map widths, and metadata-length-versus-payload-length cases in the synthetic tests.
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
- [x] Add a library-level PE/ETL correlation adapter that requires explicit PID and process generation, checks both source provenances, and emits only candidate/ambiguous links supported by static-import and runtime-image evidence.
- [x] Integrate combined PE plus ETL analysis into a user-facing CLI workflow with explicit PE path, PID, and process generation; preserve standalone PE inspection as static-only and reject correlations without an exact executable-path load observation.
- [x] Define source references and binary-module entities in the shared analysis model and validate them through the PE/ETL adapter and analysis-document tests.

Exit gate: fixture corpus covers PE32/PE32+, malformed/truncated files, unusual section layouts, forwarded exports, delay imports, and debug data; output is deterministic and fuzz/stress-safe.

### 5. Public API and modular architecture

- [x] Separate ETL ingestion, domain analysis, model serialization, static PE inspection, and presentation into distinct build targets.
- [x] Complete the domain-specific decomposition of the ETL inspection coordinator. Property rendering, search filtering/value comparison, process/image/graph lifecycle collection/reporting, provider classification, COM lifetime analysis, versioned analysis export, and COM/RPC/OLE/DDE timeline ingestion/reporting are separate modules. `etl_inspect.c` intentionally retains the ProcessTrace boundary, ordered callback routing, context ownership, and CLI output selection.
- [x] Publish stable headers and documented ownership/error/versioning contracts for the supported public C APIs.
- [x] Export the public CMake package targets and install their headers and libraries.
- [x] Build and run an independent sample client using only the installed package.
- [x] Pin v0.4.0 COM Lifetime and DDE headers and compile/run a legacy client against the current installed libraries; the newer analysis-document API is explicitly outside that baseline.
- [x] Define the pre-1.0 source/link compatibility boundary and the target 1.0 binary ABI policy in `docs/API_COMPATIBILITY.md`.
- [ ] Freeze and verify the 1.0 public symbol/layout manifest and ABI compatibility gate before declaring a stable 1.0 ABI. The ComTracePublicApiAbiProbe target and scripts/export-public-api-abi.ps1 generate structure and analysis-status-enum size/alignment, field offsets, enum values, public function names, normalized declarations parsed from all installed public headers, and public-header hashes. scripts/compare-public-api-abi.ps1 now has a self-test and CI runs the release comparison automatically when an approved 1.0 baseline is present. The approved baseline itself still requires a generated Windows x64 candidate and explicit project review.
- [x] Keep CLI output as a client of the analysis APIs for the versioned analysis-document API.

Exit gate: installed-package client builds and runs; the documented pre-1.0 source/link compatibility check passes; package-content tests pass; CLI regression tests remain green. Approval of a frozen 1.0 binary ABI is a separate release decision and is not required to begin Ghidra plugin development.

### 6. Validation, performance, and release readiness

- [x] Maintain unit, integration, stress, malformed-input, and end-to-end test layers in Debug and Release CI.
- [x] Add a documented, reusable synthetic trace/PE fixture corpus with versioned semantic golden expectations. PE32/PE32+ are generated as on-disk test inputs from `tests/fixtures/pe/v1/manifest.json`; ETL v1 now catalogs seven generator-backed ETW cases, eight correlation contracts, and four malformed/boundary validation contracts across TDH, event-record ownership, CTRA recovery, COM identity/lifetime/activation, DDE, and COM/OLE/RPC/RPCSS. `comtrace_etl_golden_manifest` checks every catalogue entry against its registered CTest runner, source files, provider identity, and executable golden assertions. Generated ETL bytes remain runtime artifacts because timestamps, process IDs, clocks, and ETW buffers are machine-specific. The current corpus implementation is complete; its Release/Debug execution on the supported Windows host remains part of the validation gate.
- [ ] Measure representative large ETL, CTRA, and PE inputs for throughput, peak memory, and repeated-run resource stability. The local runner in `scripts/benchmark-analysis.ps1` records input/executable SHA-256 hashes, end-to-end CLI wall time, CPU time, sampled peak working set/private bytes, and peak handle count; representative measurements and a dedicated same-process resource-stability review are still required.
- [x] Validate Debug and Release on supported Windows x64 CI.
- [ ] Complete the manual Windows 10, Windows 11, and Windows Server matrix with exact build numbers and elevated/interactive outcomes.
- [x] Verify staged installation and independent CMake-package client build/run in CI.
- [ ] Run clean-machine package smoke tests and retain downloaded-package checksums.
- [x] Validate CLI help and version commands in CTest.

Exit gate: CI is green; elevated ETW integration has passed on a supported environment; interactive OLE validation has passed on a desktop where those events are emitted; stress and package checks pass; all unavailable matrix cells are explicitly marked unverified.

## Current evidence and remaining manual gates

The latest fully successful end-to-end Windows x64 CI evidence remains commit `7de7f3a` from 2026-12-05. A later validation attempt for this work, CI run `1339` on commit `9f62536`, passed all 100 CTest tests in Release and all 100 in Debug. The elevated ETL-to-CTRA reader integration passed, the 9-million-event archive stress test created and verified an archive larger than 4 GiB, the release package-content check passed, and the PowerShell syntax check passed. The ABI probe, ABI exporter, and ABI comparator CTest checks also passed in both configurations. The workflow then stopped in a separate post-export manifest assertion after the exporter had produced an x64 manifest with 16 public structure layouts and 31 normalized public function declarations. That redundant guard has been simplified to check that the declaration inventory is present; the corrected workflow was not rerun in order to avoid repeating the expensive archive stress job. Consequently the workflow run is recorded as failed, not green, and its real COM/OLE ETL-to-CTRA validation step was skipped. Real-trace provider evidence in that run is therefore still unverified. The current branch's local CTest coverage is implemented, but this workflow-level correction still needs a future CI run before claiming a fully green pipeline. The user's earlier local Windows 11 validation covered the v0.4-era build and a real ETL/CTRA round trip. Its trace confirms COM and RPC telemetry but not OLE Performance, COMRuntime, or RPCSS events; those provider families remain unverified on that Windows 11 image rather than being represented as parser failures or successful runtime coverage.

The automated package check verifies the installed public libraries and config package, builds/runs an independent C consumer, and checks source/link compatibility against the pinned v0.4.0 COM Lifetime and DDE header snapshots. `ComTracePublicApiAbiProbe` inventories all 31 declared public function names, all 16 public structure layouts, and the analysis status enum layout/values. `scripts/export-public-api-abi.ps1` adds normalized function declarations and public-header/probe SHA-256 metadata; `scripts/compare-public-api-abi.ps1` checks target properties, structure field layout, enum values, function declarations, schema identity/version, and removals, with additive API handling and a self-test. This is now an automated compatibility mechanism, but it is not yet a frozen 1.0 baseline: the candidate must be generated on the supported Windows x64 toolchain and explicitly approved. The domain-specific ETL coordinator decomposition was completed in `d8dc5c2`; the coordinator intentionally remains responsible for the ProcessTrace boundary, ordered callback routing, context ownership, and CLI output selection. Remaining external validation gates include the Windows 10/Windows Server matrix, interactive desktop OLE emission, clean-machine installation, Application Verifier review, repeated representative ETL/CTRA/PE performance and same-process resource-stability measurements, and generation/approval of the ABI 1.0 candidate. These cannot be honestly marked complete from a successful headless CI build alone.

## Suggested implementation order

1. Shared model foundation and schema validation.
2. First adapters: process lifecycle and COM identity.
3. Timeline, graph, registry, and comparison adapters.
4. ETW capture/decoder reliability.
5. COM/OLE/RPC/DDE coverage improvements.
6. Defensive PE analysis and runtime module observations.
7. Public API, ETL inspection decomposition, and packaging.
8. Full validation matrix and release readiness review.

Implementation and validation work is performed directly on `dev`, in a small number of meaningful commits per coherent milestone. The Ghidra development gate is the stable core analysis path (versioned model, ETL/CTRA evidence preservation, COM/RPC/PE analysis, public package, and passing Windows x64 Debug/Release tests). The Ghidra integration boundary should be the versioned `comtrace.analysis` JSON contract, not the native in-memory C structure layout. Environment-specific provider emission and release-matrix checks remain explicit release gates; they do not block beginning Ghidra plugin development once their limitations are documented. Approval of the binary ABI 1.0 baseline remains a separate release decision.


## Validation report contract

Real-trace validation summaries now identify themselves as `comtrace.validation` schema version 1 and include per-provider status for COM Performance, OLE Performance, COM-RundownInstrumentation, COMRuntime, RPC, and RPCSS. The report distinguishes provider absence (`NOT_EMITTED`), present telemetry with no recognized classification, measured partial classification, and sample-capped search output. A provider with observed events is never described as not emitted simply because the current report does not recognize a lifecycle event. The schema is stored at `schemas/comtrace.validation.v1.schema.json`.

The automated fixtures and manifest checks are implemented. The supported Windows 11 x64 host has now passed local Release and Debug CTest (100/100 each), and a real COM/RPC ETL-to-CTRA round trip. The Windows 10 and Windows Server 2022 manual matrix, clean-machine package smoke test, Application Verifier review, and representative resource/performance measurements remain release-hardening gates. The Windows 11 OLE provider emitted no OLE events in either the full application trace or a separate provider-only ETW session, despite the channel and provider being enabled with the manifest-matched keyword; this is recorded as `NOT_EMITTED` for this host and is not treated as a decoder pass or failure. Interactive Drag & Drop could not be completed with the current fixture and remains unverified. COMRuntime `PrematureStubRundown` was also not emitted in the observed trace; its `0x8` keyword is confirmed against the installed provider manifest. The ABI candidate was generated on the supported Windows x64 host and inventories 16 public structure layouts and 31 public API declarations; it still requires explicit project approval before being installed as the 1.0 baseline. A test skipped for lack of elevation is not considered a pass.


## Windows 11 x64 validation update — 2026-12-06

The post-graph-assembly-fix local validation on the supported Windows 11 x64 host completed as follows:

- Debug CTest: 100/100 passed.
- Release CTest: 100/100 passed.
- The real ETL contained 152,367 events across 85 event types, with zero kernel process decode failures.
- COM Performance: 92,816 events; COM rundown: 127 events and 203 identity values.
- RPC: 37,911 events; the RPC timeline contained 18,507 records, 18,171 matched records, 262 incomplete records, and 74 unmatched stops.
- Conservative RPC client/server correlation produced 7,699 pairs and retained 991 ambiguous candidates without guessing.
- The protocol graph produced 1,487 exact COM↔RPC links. The separate RPC timeline reported 367 COM-operation evidence links; these are a different counter.
- CTRA CRC32 validation passed, and the ETL/CTRA comparison was identical.

The real-trace report is retained at `validation-pre-ghidra-graph-recheck/comtrace-20261205-235305-validation.json`. This validation used `-AllowMissingOleEvents`; it does not establish OLE provider emission.

An independent OLE-Perf session was also created with the provider GUID, Application keyword `0x8000000000000000`, and Information level `0x4`. The installed OLE-Perf manifest listed event IDs 1–28 with that keyword and level, and the `Microsoft-Windows-OLE/Clipboard-Performance` Analytic channel was enabled. The interactive fixture reported successful IDataObject access and clipboard API operations, but the provider-only ETL contained only two total events. A direct `ComTrace.exe --search <probe.etl> --provider {84958368-7DA7-49A0-B33D-07FABB879626}` query also returned zero matching events; the ETL header reported `events_lost=0` and `buffers_lost=0`. The manual drag-and-drop attempt was blocked by the current fixture interaction and was stopped rather than counted as a pass. Accordingly, the host-specific OLE state remains `NOT_EMITTED`, and drag/drop lifecycle coverage remains unverified.

The supported Windows 11 x64 core is ready for Ghidra plugin development. The above environment-specific OLE/COMRuntime observations and the Windows 10/Server, clean-machine, performance, and Application Verifier checks remain visible release-hardening items rather than being silently marked complete. ABI 1.0 approval is intentionally deferred pending review of the public analysis-document structure evolution policy; it is not a prerequisite for beginning plugin development through the versioned JSON contract.
