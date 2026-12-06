# Public API compatibility

## Baseline

The v0.4.0 release included two supported public C instrumentation headers:

- `include/comtrace_lifetime.h`
- `include/comtrace_dde.h`

Exact header snapshots from that release are retained under `tests/public_api_client/api_baseline/v0.4.0/include`. The external package test compiles and runs the same downstream C consumer twice: once against the current installed headers and once against the v0.4.0 header snapshots. Both consumers link only the current installed CMake package targets.

This guards source and link compatibility for the two v0.4.0 instrumentation APIs. The analysis-document API and its header were introduced after v0.4.0 and are covered by the current-header installed-client test, not by the v0.4.0 snapshot.

## What this check does not guarantee

The legacy-header test is not a binary ABI checker. It does not prove that an executable built with old structure layouts can safely use a newer library, and it does not establish a stable ABI contract for the pre-1.0 product. The package exports `SameMajorVersion` CMake version compatibility, but consumers must not interpret that as a binary ABI promise.

## Current release policy

ComTrace 0.x is pre-1.0. No binary ABI compatibility is promised between separate 0.x releases. Consumers must use headers and static libraries from the same package release and rebuild their applications when updating the package. The exported CMake package's `SameMajorVersion` setting describes package-config compatibility only; it is not permission to mix headers, static libraries, compiler toolsets, CRT settings, or architecture targets.

The installed analysis and instrumentation libraries are currently static libraries. Their archive format and linker symbols are implementation details of the package build, not a separately versioned DLL ABI. The supported public surface consists of the installed headers under `include/` and the exported `ComTrace::` CMake targets. Headers under `src/` are internal and carry no compatibility promise.

Before 1.0, public API changes may require source updates and are documented in the release notes. The v0.4.0 COM Lifetime and DDE header test remains a specific source/link compatibility exception for those two APIs; it does not extend to the post-v0.4.0 analysis-document API or to binary compatibility.

## Policy proposed for 1.0 and later

The 1.0 release must freeze a documented Windows x64 C ABI for the installed public surface. Within a major ABI version, patch and minor releases must preserve existing public function signatures, calling conventions, enum numeric values, structure size/alignment/field offsets, ownership rules, and error semantics. Additive functions and new types are preferred. A change that cannot preserve those properties requires a new versioned type/function or a new major ABI version.

Before 1.0, any public structure that must evolve should be reviewed for an explicit size/version field or replaced with an opaque handle plus accessors. Existing by-value structures without a size/version field must not be silently extended after the ABI is frozen. ABI guarantees will be scoped to the documented Windows architecture and compiler/runtime configuration; cross-architecture and cross-toolchain binary compatibility are not implied.

## Verification required before 1.0

- Retain a machine-readable manifest of public headers, exported symbols, enum values, and public structure sizes, alignments, and field offsets for the supported toolchain.
- Compile and run independent C clients against the installed package, including clients built from the frozen 1.0 headers.
- Compare public symbol and layout manifests for every release candidate; fail the release gate on an unexplained ABI change.
- Keep the existing v0.4.0 source/link compatibility client as a separate legacy guarantee.

The current repository does not yet claim a frozen 1.0 ABI. The policy above defines the target contract; verification remains an explicit 1.0 release gate.

## Generating a layout snapshot

The `ComTracePublicApiAbiProbe` target links the actual DataModel, LifetimeInstrumentation, and DdeInstrumentation static libraries and takes a link-time reference to every public function declared in the three installed headers. It emits a JSON inventory of the public analysis structures, including size, alignment, and every public field offset/size, together with the schema constants, the analysis status enum's size/alignment/numeric values, and the linked public function names. A missing public implementation therefore fails the probe at link time. The PowerShell exporter also parses each installed header and records a normalized declaration for every public function; export fails if that declaration inventory differs from the function names compiled into the probe. It adds SHA-256 hashes for the three installed public headers and the probe executable, plus host/toolset metadata:

```powershell
cmake --build .\build --config Debug --target ComTracePublicApiAbiProbe
.\scripts\export-public-api-abi.ps1 -AbiProbeExe .\build\Debug\ComTracePublicApiAbiProbe.exe -OutputPath .\validation\public-api-abi-x64.json
```

Generate snapshots with the same target architecture and compiler configuration before comparing them. Header hashes make source changes visible even when structure layouts do not change; the comparer reports them for review while using normalized declarations and measured layouts as the compatibility checks. The probe and exporter generate the ABI inventory; the separate comparator is the compatibility gate when an approved 1.0 baseline is present. Neither tool on its own creates a binary ABI promise. The baseline remains open until the candidate is reviewed and the project explicitly adopts the 1.0 ABI.


## Candidate comparison and approval

The script scripts/compare-public-api-abi.ps1 compares a generated candidate with an explicitly approved baseline. It rejects changes to target ABI properties, existing public structure size/alignment/field layout, existing enum size/alignment/numeric values, removed public function names, and changes to existing function declarations. New public types and functions are additive. Header hash changes are warnings rather than automatic failures because hashes also change for comments and formatting; the parsed declaration/layout inventory remains the compatibility authority.

The comparer has a built-in self-test for additive changes and representative breaking changes, including structure field reordering, type removal, enum layout/value changes, function signature changes, and target/schema changes. A toolset-version difference is reported as a review warning; it is not silently treated as a proven ABI break or as an automatic compatibility guarantee. CI runs that self-test and, only when abi/baselines/1.0/windows-x64.json exists, runs the actual compatibility comparison. The repository does not yet include an approved baseline. Generate the Windows x64 candidate using the supported Visual Studio build, review it, and obtain explicit project approval before placing it at that path. Until then, generated manifests are inventory candidates and no stable 1.0 ABI is claimed.


## ABI 1.0 design review note

The current ABI candidate is a useful measured inventory, but I do not recommend approving it as the frozen 1.0 baseline yet. In particular, `COMTRACE_ANALYSIS_DOCUMENT` and its nested public model structures expose pointers, counts, and capacities directly and do not have a size/version field or opaque-handle boundary. Freezing these layouts now would make later model evolution a binary-compatibility break or force permanently additive V2 structures and APIs. Before the 1.0 ABI freeze, either explicitly accept that constraint and document the structs as permanently frozen, or introduce a versioned/opaque public API for mutable analysis documents while retaining the current structures as a legacy surface.

This does not block Ghidra plugin development. The plugin should exchange `comtrace.analysis` JSON schema v1 through the CLI/import-export contract, which is independently versioned from the Windows C ABI. The ABI candidate remains available for review; do not copy it into `abi/baselines/1.0/windows-x64.json` until the structure-evolution decision is made and approved.
