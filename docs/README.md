# Documentation

Choose the guide that matches what you want to do.

## Using ComTrace

- [User guide](USER_GUIDE.md) — capture, inspect, search, compare, and archive traces.
- [Search options](SEARCH.md) — filters and property matching.
- [Real trace validation](REAL_TRACE_VALIDATION.md) — validate a trace on a Windows machine.

## Formats and output

- [CTRA format](CTRA_FORMAT.md) — archive layout, versions, and integrity checks.
- [Comparison JSON](COMPARISON_JSON.md) — machine-readable comparison output.
- [Analysis data model](DATA_MODEL.md) — shared analysis entities and relationships.

## Developer reference

These documents describe implementation contracts and are intended for contributors or people integrating with ComTrace.

- [Architecture](ARCHITECTURE.md)
- [API contracts](API_CONTRACTS.md)
- [Relationship graph](RELATIONSHIP_GRAPH.md)
- [ETL decoder](ETL_DECODER.md)
- [COM/RPC event interpretation](COM_RPC_EVENTS.md)
- [COM rundown events](COM_RUNDOWN_EVENTS.md)
- [Archive performance](ARCHIVE_PERFORMANCE.md)
- [Testing](TESTING.md)
- [Release checklist](RELEASE_CHECKLIST.md)

## Application instrumentation

These APIs are optional. They are for developers instrumenting applications they control; they do not automatically intercept arbitrary application calls.

- [COM object lifetime instrumentation](COM_LIFETIME_INSTRUMENTATION.md)
- [DDE instrumentation](DDE_INSTRUMENTATION.md)
