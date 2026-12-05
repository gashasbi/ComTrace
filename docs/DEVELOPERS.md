# Developer Reference

This section is for contributors and developers integrating with ComTrace. Most users do not need these documents.

## COM Foundation

The COM registry inventory and its scope limits are documented in [COM_FOUNDATION.md](COM_FOUNDATION.md).

## Consuming the installed C SDK

The install tree exports the supported public C libraries through the `ComTrace` CMake package. The public targets are `ComTrace::DataModel`, `ComTrace::LifetimeInstrumentation`, and `ComTrace::DdeInstrumentation`; their corresponding headers are installed under `include`.

A downstream CMake project can use:

```cmake
find_package(ComTrace 0.4 CONFIG REQUIRED)
target_link_libraries(MyTool PRIVATE ComTrace::DataModel)
```

The CI suite installs the package into a clean staging prefix, configures and builds an independent C client using only the installed files, then runs a JSON serialization and parsing round trip. This verifies the installed package rather than relying on source-tree include paths.

## Architecture and APIs

- [Architecture](ARCHITECTURE.md)
- [API contracts and ownership](API_CONTRACTS.md)
- [Analysis data model](DATA_MODEL.md)
- [Relationship graph](RELATIONSHIP_GRAPH.md)

## Trace and archive formats

- [CTRA archive format](CTRA_FORMAT.md)
- [Comparison JSON output](COMPARISON_JSON.md)
- [ETL decoder](ETL_DECODER.md)
- [COM and RPC event interpretation](COM_RPC_EVENTS.md)
- [COM rundown events](COM_RUNDOWN_EVENTS.md)

## Instrumentation

- [COM lifetime instrumentation](COM_LIFETIME_INSTRUMENTATION.md)
- [DDE instrumentation](DDE_INSTRUMENTATION.md)

## Testing and release

- [Test strategy](TESTING.md)
- [Real trace validation](REAL_TRACE_VALIDATION.md)
- [Archive performance](ARCHIVE_PERFORMANCE.md)
- [Release checklist](RELEASE_CHECKLIST.md)

## API compatibility and version identity

The installed package currently exports source-compatible C targets for the DataModel, COM Lifetime, and DDE instrumentation libraries. CI compiles a clean downstream client against installed headers and targets; it also recompiles that client against the pinned v0.4.0 COM Lifetime and DDE headers to guard their source/link compatibility.

The product version is generated from the CMake project version and is shared by the ComTrace CLI, ComTraceArchive, and ETW capture startup output. The current test suite checks the public CLI version strings. This does not constitute a stable binary ABI promise.


## ETL inspection module boundaries

The ETL inspection coordinator retains session-level orchestration and event aggregation. ETW property rendering, property search/filter matching, and process/image/relationship-graph summary rendering are implemented in separate internal modules. These are internal implementation boundaries; the command-line contract and public analysis API remain unchanged.
