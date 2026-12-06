# ComTrace integrations

This directory contains optional adapters for external analysis tools. The ComTrace
core, command-line executables, ETW capture, archive handling, and analysis model
remain independent of every adapter.

Adapters consume the versioned `comtrace.analysis` JSON contract. They must not
link private ComTrace libraries or reproduce ETL, CTRA, COM, OLE, RPC, PE, or
correlation analysis.

Each adapter owns its tool-specific build, tests, documentation, and package.
The root CMake build and the standalone ComTrace release must not require an
external analysis tool or its SDK.

## Current adapter

- [Ghidra](ghidra/README.md) — optional Ghidra extension backed by
  `ComTrace.exe` and `ComTraceArchive.exe`.
