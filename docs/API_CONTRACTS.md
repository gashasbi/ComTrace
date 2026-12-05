# Core API, Error, and Ownership Contracts

This document defines the current cross-module conventions for the native C API. It does not replace subsystem-specific status enums or change existing function signatures.

## Status values

- Each subsystem keeps its own `COMTRACE_*_STATUS` enum. A status value is meaningful only with the function that returned it; values from different enums must not be compared or cast to one another.
- Where a status enum defines a success value, success is zero.
- `COMTRACE_ARCHIVE_READER_END` is a normal end-of-stream result, not a failure. Callers must handle it separately from reader errors.
- Boolean and integer-returning helpers retain their existing contracts. Do not infer a detailed failure reason from a generic false/zero result.

## Native error preservation

- Archive writer and reader objects expose `win32_error`. When an operation fails because of a Win32 file or memory operation, the implementation records the corresponding Win32 error there. Callers should inspect it before destroying or reusing the object.
- The archive footer's `process_trace_status` is the native ProcessTrace result and is distinct from the archive reader/writer status.
- ETW/TDH, HRESULT, RPC, and Win32 values belong to different error domains. Preserve the original domain and numeric value when translating them into a higher-level result. Do not reinterpret an HRESULT or TDH status as a Win32 error.
- A subsystem status communicates the operation-level outcome; a native error value, when available, supplies the platform-specific cause.

## Initialization and destruction

- Aggregate objects with an `*_init` function must be initialized before any other operation. Initialization establishes the empty state; it is not a reset operation for an object that already owns memory.
- Pair every successful initialization/use lifecycle with its matching `*_destroy`, `*_close`, or `*_abort` function. Destruction functions accept null where their implementation currently does so.
- Do not copy an initialized aggregate by value. Its pointers refer to owned allocations and a shallow copy can cause double-free or use-after-free.
- After destruction, initialize the object again before reuse unless the specific API documents a post-destroy state.
- For archive writers, call `comtrace_archive_writer_finalize` to complete the archive. Use `abort` for an incomplete write and `destroy` to release writer-owned resources. A partial archive is not a completed archive.
- For archive readers, close the reader independently of destroying each event returned by `comtrace_archive_reader_next`.

## Ownership by current API

| API/object | Ownership rule |
|---|---|
| `COMTRACE_OWNED_EVENT_RECORD` | `comtrace_event_record_copy` deep-copies event user data and extended-data payloads. The returned object owns those copies and must be released with `comtrace_event_record_destroy`. |
| `COMTRACE_ARCHIVE_EVENT` | A successful reader result owns one allocation containing the extended-data descriptors and serialized payload. `record.ExtendedData`, `record.UserData`, and `payload` are views into that allocation. Release it with `comtrace_archive_event_destroy`; do not free the views separately. |
| `COMTRACE_ARCHIVE_READER` | Owns its file handle and reader state until `comtrace_archive_reader_close`. Event allocations are independent of the reader and must still be destroyed separately. |
| `COMTRACE_ARCHIVE_WRITER` | Owns its file handle and path allocations. `comtrace_archive_writer_partial_path` returns a borrowed pointer valid only while the writer retains that path. |
| `COMTRACE_TIMELINE`, RPC/OLE/DDE timelines | Own their dynamic record and pending-index arrays. Input event structures are borrowed for the duration of the add call; records store their own fixed-size values. Getter pointers are borrowed and may be invalidated by later mutation or destruction. |
| `COMTRACE_PROCESS_LIFECYCLE_CATALOG` | Owns its lifetime array. Input process events are borrowed for the add call. |
| `COMTRACE_COM_LIFETIME_ANALYSIS` | Owns its records and each record's interface, native-identity, and activity arrays. Getter pointers and nested arrays are borrowed until mutation or destruction. |
| `COMTRACE_RELATIONSHIP_GRAPH` | Owns nodes, edges, and index arrays. Node/edge getter pointers are borrowed and may be invalidated by graph mutation or destruction. |
| `COMTRACE_RPC_ENDPOINT_CATALOG` | Owns its endpoint record array. Input endpoint events and getter pointers are borrowed; getter pointers remain valid only until catalog mutation or destruction. |
| `COMTRACE_ANALYSIS_DOCUMENT` | Owns all copied strings, properties, references, entities, evidence, and relationships. Destroy it with `comtrace_analysis_document_destroy`. JSON buffers returned by serialization are caller-owned and released with `comtrace_analysis_json_free`. |

Unless a function explicitly documents otherwise, input pointers are borrowed and are not retained after the call.

## Allocation and size safety

- Validate caller-provided pointers, counts, and enum values before dereferencing or indexing.
- Before allocation or serialization, check every addition and multiplication against `SIZE_MAX` or the destination format's integer limit.
- Do not truncate a size when converting between `size_t`, Windows integer types, and on-disk fixed-width fields.
- On allocation failure, return the subsystem's allocation-failure status, preserve the relevant native error when the object exposes one, and leave caller-owned input untouched.
- A failed operation must not publish a partially initialized output object. Output pointers and result structures should be initialized to an empty state before work where the API contract permits it.
- Cleanup paths must be safe after partial initialization and must release each allocation/handle exactly once.

## Analysis document JSON contract

- Call `comtrace_analysis_document_init` on an empty destination before `comtrace_analysis_document_from_json`. The parser builds a temporary document and publishes it only after parsing and semantic validation succeed. On failure, the destination remains unchanged.
- The input is UTF-8 JSON and the supplied length is measured in bytes. The parser does not require a trailing NUL byte. Inputs are limited to 64 MiB, nesting depth to 64, and parsed node count to 1,000,000.
- Duplicate object keys, unknown properties outside the root `extensions` object, malformed escapes, unpaired UTF-16 surrogates, invalid UTF-8, trailing non-whitespace, invalid JSON number syntax, and integer overflow are rejected. Root extension data is preserved as JSON and must be an object.
- Timestamp and other integer-valued model fields must be JSON integers representable by their destination C types. Floating-point values are not coerced to integers.
- JSON strings containing U+0000 are rejected because the native analysis model represents strings as NUL-terminated C strings.
- A successful parse owns all data copied into the destination. Release it with `comtrace_analysis_document_destroy`. The input buffer remains caller-owned.
- The parser also runs model validation, including duplicate identifiers and source/entity/evidence reference resolution. A syntactically valid document with unresolved references is not accepted.

## Mutation and concurrency

The current aggregate APIs are mutable, in-memory C structures. They do not promise internal synchronization. Callers must serialize mutation and destruction. A borrowed getter pointer must not be used concurrently with mutation or destruction.

RPC, DDE, and OLE timeline ingestion and cross-layer graph-link operations are transactional. If one of these operations returns a failure status, the graph's logical nodes, edges, and existing node metadata remain unchanged.

## Compatibility policy

These conventions are additive. Existing subsystem-specific enums, structures, and function signatures remain source-compatible. Any future common error object or allocator abstraction must be introduced through new APIs or a versioned public surface, not by silently changing existing layouts.

The source-compatibility baseline currently covers the COM Lifetime and DDE public headers from release v0.4.0. CI compiles and runs a downstream consumer against those pinned headers and the current installed libraries. This is a source/link compatibility check, not a binary ABI guarantee. The analysis-document API was introduced after v0.4.0 and has no v0.4.0 header baseline. The pre-1.0 and target 1.0 binary compatibility rules are specified in [API_COMPATIBILITY.md](API_COMPATIBILITY.md); a frozen ABI is not claimed before the 1.0 manifest and verification gate exist.
