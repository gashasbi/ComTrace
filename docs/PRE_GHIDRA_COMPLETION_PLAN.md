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
- [ ] Freeze and verify the 1.0 public symbol/layout manifest and ABI compatibility gate before declaring a stable 1.0 ABI. The ComTracePublicApiAbiProbe target and scripts/export-public-api-abi.ps1 now generate structure and analysis-status-enum size/alignment, field offsets, enum values, public function names, and public-header hashes; CI exercises the exporter, but the approved 1.0 baseline and automated release comparison are still required.
- [x] Keep CLI output as a client of the analysis APIs for the versioned analysis-document API.

Exit gate: installed-package client builds and runs; API compatibility baseline is checked; package-content tests pass; CLI regression tests remain green.

### 6. Validation, performance, and release readiness

- [x] Maintain unit, integration, stress, malformed-input, and end-to-end test layers in Debug and Release CI.
- [ ] Complete a documented, reusable synthetic trace/PE fixture corpus with expected outputs across malformed and boundary cases. PE32/PE32+ are now generated as on-disk test inputs from the versioned `tests/fixtures/pe/v1/manifest.json` contract, and their actual CLI JSON outputs are retained in the build tree. A versioned ETL fixture corpus and full stable golden outputs across the other subsystems are still needed.
- [ ] Measure representative large ETL, CTRA, and PE inputs for throughput, peak memory, and repeated-run resource stability. The local runner in `scripts/benchmark-analysis.ps1` records input/executable SHA-256 hashes, end-to-end CLI wall time, CPU time, sampled peak working set/private bytes, and peak handle count; representative measurements and a dedicated same-process resource-stability review are still required.
- [x] Validate Debug and Release on supported Windows x64 CI.
- [ ] Complete the manual Windows 10, Windows 11, and Windows Server matrix with exact build numbers and elevated/interactive outcomes.
- [x] Verify staged installation and independent CMake-package client build/run in CI.
- [ ] Run clean-machine package smoke tests and retain downloaded-package checksums.
- [x] Validate CLI help and version commands in CTest.

Exit gate: CI is green; elevated ETW integration has passed on a supported environment; interactive OLE validation has passed on a desktop where those events are emitted; stress and package checks pass; all unavailable matrix cells are explicitly marked unverified.

## Current evidence and remaining manual gates

The latest complete Windows x64 CI run completed successfully at commit `7de7f3a` on 2026-12-05. It passed all 97 CTest tests in both Release and Debug, including the public API ABI probe and the versioned PE32/PE32+ file-CLI fixture contract. The ABI export step also ran successfully and validated a manifest containing 16 public structure layouts, 31 declared public function names, and hashes for all three installed public headers. Elevated ETL-to-CTRA reader integration, multi-gigabyte archive stress, staged package verification, PowerShell syntax checks, the real COM/OLE ETL-to-CTRA workflow, and provider schema inspection also passed. The real-trace workflow runs a COM/OLE fixture and validates the ETL/CTRA path, but it uses `-AllowMissingOleEvents`; it does not prove that OLE-Perf events are emitted on the headless runner. The user's earlier local Windows 11 validation covered the v0.4-era build and a real ETL/CTRA round trip. Its trace confirms COM and RPC telemetry but not OLE Performance, COMRuntime, or RPCSS events; those provider families remain unverified on that Windows 11 image rather than being represented as parser failures or successful runtime coverage.

The automated package check verifies the installed public libraries and config package, builds/runs an independent C consumer, and checks source/link compatibility against the pinned v0.4.0 COM Lifetime and DDE header snapshots. `ComTracePublicApiAbiProbe` inventories all 31 declared public function names and all 16 public structure layouts; `scripts/export-public-api-abi.ps1` adds public-header and probe SHA-256 metadata when producing a snapshot. This inventory is not yet a frozen 1.0 baseline or an automated release-to-release comparison, and the enum type's own size/alignment is not listed, so the 1.0 ABI gate remains open. The domain-specific ETL coordinator decomposition was completed in `d8dc5c2`; the coordinator intentionally remains responsible for the ProcessTrace boundary, ordered callback routing, context ownership, and CLI output selection. The remaining gates are the Windows 10/Windows Server matrix, an interactive desktop trace with OLE events actually emitted, clean-machine installation, Application Verifier review, representative PE/ETL/CTRA performance measurements plus a same-process resource-stability review, and a versioned ETL fixture/golden-output corpus. These cannot be honestly marked complete from a successful headless CI build alone.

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
