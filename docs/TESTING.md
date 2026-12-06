# ComTrace Test Strategy

## Test layers

| Layer | Representative tests | What it protects |
|---|---|---|
| Value and decoding | ETL value/property format, event record, event catalog, COM/OLE/DDE event tests | Input validation, typed value handling, event ownership, classification |
| Domain analysis | COM lifetime analysis, process lifecycle, COM/OLE/RPC/DDE timelines | Lifecycle boundaries, unmatched observations, ambiguous correlations, timestamp ordering |
| Graph and comparison | Relationship graph, protocol graph, object identity comparison, trace comparison | Identity keys, index consistency, evidence-backed relationships, growth and invalid-input handling |
| Shared analysis and PE inspection | Analysis document/parser/serializer tests, domain-adapter tests, PE32/PE32+ in-memory fixtures, versioned on-disk PE32/PE32+ CLI contract (`comtrace_pe_file_cli`), PE CLI self-inspection, kernel image-event fixture tests | Schema alignment, referential integrity, bounded binary parsing, file-based inspection, static metadata provenance, pointer-width-aware runtime image decoding, malformed-event rejection |
| Public API compatibility | Installed-package C client, v0.4.0 legacy-header client, `comtrace_public_api_abi_probe` | Installed CMake targets, source/link compatibility for the pinned legacy APIs, and target-toolset public structure sizes, alignments, and field offsets; this probe is not yet the frozen 1.0 ABI gate |
| CTRA primitives | Archive checksum, writer, reader | CRC-32, serialization limits, v1/v2 compatibility, strict validation, recovery, failure cleanup |
| End-to-end | ETL archive integration, CLI capture/inspect/archive tests, real COM/OLE validation | Windows API integration and cross-module behavior |
| Stress | Archive stress tests | Large-file behavior, resource use, and repeated read/write paths |

See [SYNTHETIC_FIXTURES.md](SYNTHETIC_FIXTURES.md) for the concrete generated fixture catalog, malformed-input boundaries, and expected behavior. The versioned `comtrace_pe_file_cli` test generates temporary PE32/PE32+ files and validates their file-based JSON inspection path. Most other unit fixtures remain generated in memory; real ETL/provider validation and the reusable ETL/golden-fixture corpus are tracked separately.

## Archive regression requirements

- Keep v1 fixtures readable and v2 writer output readable.
- Reject invalid magic, version, header/record/footer sizes, flags, reserved values, sequence numbers, payload lengths, record counts, completion markers, and trailing bytes in strict mode.
- Validate v2 CRC-32 and keep v1 checksum-free.
- Recovery must retain only complete valid records, report the precise stop reason/offset, and never modify the source archive.
- Exercise writer allocation/write/flush failures and reader allocation failure. A failed operation must not expose a partial event or completed archive.
- Keep the ETL → CTRA → reader integration test in the suite; it must verify provider identity, event descriptors, payload bytes, record count, and completion metadata.

## Windows ETW integration tests

The ETL archive test starts a real ETW session and therefore requires permission to create a trace session. When Windows returns `ERROR_ACCESS_DENIED`, the test reports `SKIP: elevated privileges required`; CTest marks it skipped through the configured skip expression. Run the test from an elevated terminal when validating the real ETL path.

A skipped privileged test is not a passing end-to-end validation. Record the skip separately and run it elevated before declaring the integration gate complete.

## Local build and test commands

Configure the supported Windows x64 preset:

```powershell
cmake --preset windows-vs2022-x64
```

Build and test both configurations:

```powershell
cmake --build --preset windows-vs2022-x64-debug --parallel
ctest --preset windows-vs2022-x64-debug
cmake --build --preset windows-vs2022-x64-release --parallel
ctest --preset windows-vs2022-x64-release
```

For a previously configured build directory:

```powershell
cmake --build build --config Debug --parallel
ctest --test-dir build -C Debug --output-on-failure
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

## CI requirements

The GitHub Actions workflow runs Release and Debug builds/tests on Windows x64 for pushes to `dev`, pull requests targeting `dev`, and manual dispatch. It also runs the large archive stress validation, package-content checks, PowerShell syntax checks, PE CLI self-inspection, referential-integrity checks on the real ETL analysis JSON export, and the real COM/OLE ETL-to-CTRA validation workflow. Provider families that do not emit events on a headless runner remain explicitly reported as `NOT_EMITTED`.

Do not mark Priority 1 validation complete until the pull-request CI is green and the local elevated ETW integration path has either passed or been explicitly recorded as unavailable.

## Local performance measurements

Use [PERFORMANCE_BASELINE.md](PERFORMANCE_BASELINE.md) and `scripts/benchmark-analysis.ps1` to capture repeatable ETL, CTRA, and PE command-level wall time, CPU time, and sampled peak working set. Retain the JSON/CSV report with the input hashes and build configuration. The benchmark runner does not replace the large CTRA stress test or the manual OS/provider validation matrix.
