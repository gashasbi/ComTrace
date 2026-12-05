# Public API compatibility

## Baseline

The v0.4.0 release included two supported public C instrumentation headers:

- `include/comtrace_lifetime.h`
- `include/comtrace_dde.h`

Exact header snapshots from that release are retained under `tests/public_api_client/api_baseline/v0.4.0/include`. The external package test compiles and runs the same downstream C consumer twice: once against the current installed headers and once against the v0.4.0 header snapshots. Both consumers link only the current installed CMake package targets.

This guards source and link compatibility for the two v0.4.0 instrumentation APIs. The analysis-document API and its header were introduced after v0.4.0 and are covered by the current-header installed-client test, not by the v0.4.0 snapshot.

## What this check does not guarantee

The legacy-header test is not a binary ABI checker. It does not prove that an executable built with old structure layouts can safely use a newer library, and it does not establish a stable ABI contract for the pre-1.0 product. The package exports `SameMajorVersion` CMake version compatibility, but consumers must not interpret that as a binary ABI promise.

Before a stable 1.0 ABI is declared, the project must define structure-layout and symbol-compatibility rules, version the ABI explicitly, and add an ABI comparison gate appropriate for the supported Windows toolchain.
