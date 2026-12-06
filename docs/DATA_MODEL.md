# ComTrace Analysis Data Model

## Status and scope

This document specifies the first version of ComTrace's shared, exchange-oriented analysis model. The machine-readable JSON Schema is [comtrace.analysis.v1.schema.json](../schemas/comtrace.analysis.v1.schema.json). The native document API, JSON parser/serializer, and tested domain adapters implement this exchange layer alongside the existing subsystem models. Domain-specific structures remain authoritative within their analyzers; adapters project supported observations into the shared format. This work does not change CTRA v1/v2, and an entity family is absent when the input source contains no corresponding evidence.

The model is intended to represent observations and their provenance, not to replace raw ETL/CTRA evidence or make uncertain correlations appear certain.

## Document envelope

Every serialized model document has:

| Field | Meaning |
|---|---|
| `schema_id` | Stable identifier: `comtrace.analysis` |
| `schema_version` | Integer major version; initial version is `1` |
| `document_id` | Identifier for this analysis result |
| `created_at` | Document creation time in an explicitly declared time representation |
| `sources` | Input-source records |
| `entities` | Typed entities |
| `relationships` | Typed links between entities |
| `evidence` | Source-backed observations supporting entities or relationships |
| `extensions` | Optional namespaced extension data |

A document must declare its schema version. A consumer must reject an unsupported major version rather than guessing at field meanings.

## Sources and source references

A source record identifies an input artifact or observation stream:

- `source_id`: unique within the document.
- `kind`: `etl`, `ctra`, `pe`, `registry`, `runtime_instrumentation`, or `other`.
- `locator`: path, URI, or caller-defined locator; it is descriptive and is not an identity key.
- `content_hash`: optional digest and algorithm identifier.
- `architecture`: optional machine type such as x86, x64, or ARM64.
- `metadata`: optional source-specific metadata.

Every evidence item contains one or more source references. A source reference identifies the exact observation location when available:

- `source_id` (required).
- `record_index` (optional; for ETL/CTRA records).
- `byte_offset` and `byte_length` (optional; for binary evidence).
- `provider_id`, `event_id`, and `event_version` (optional ETW coordinates).
- `field_path` (optional decoded field name).
- `timestamp` (optional typed timestamp).
- `raw_value` (optional bounded representation of the observed value).

A missing coordinate remains missing. Consumers must not synthesize record numbers, timestamps, or field values.

## Timestamps and process generations

A timestamp is a value plus its clock domain, not just an integer. Version 1 supports a numeric value and a declared domain such as `etw_qpc`, `system_time`, `etw_cpu_cycle`, `file_time`, or `unknown`. ETL clock type is taken from the trace header; ComTrace must not label arbitrary raw ETL timestamps as QPC. A frequency is attached only when it is known for the timestamp clock. A conversion to wall-clock time must preserve the original value and the conversion metadata.

A process identity is the pair `process_id` and `process_generation` when generation is known. PID alone is not a stable process identity because PIDs are reused. Generation is trace-local and must carry an explicit known/unknown state. Do not assign a generation when the process lifecycle evidence cannot resolve one.

Thread identity is scoped to its process identity. Activity identifiers and COM/RPC identifiers remain separate typed namespaces; equal numeric values from different namespaces are not interchangeable.

## Entity types

Version 1 defines these entity families:

| Family | Identity attributes |
|---|---|
| `process` | PID and optional process generation |
| `thread` | TID and owning process identity |
| `activity` | Activity GUID and optional related Activity GUID |
| `call` | Trace-local COM call identifier plus available process/thread, activity, and interface identifiers |
| `com_object` | Process identity plus OID or a trace-local instrumentation object ID |
| `clsid`, `iid`, `ipid` | GUID in its explicit COM identifier namespace |
| `rpc_call` | Source reference plus process/thread and available activity/call identifiers |
| `rpc_interface` | Interface UUID and optional version |
| `dde_conversation`, `dde_transaction`, `dde_callback` | Existing DDE instance/conversation/transaction identifiers with process generation where known |
| `ole_operation` | Source reference plus process/thread, operation kind, and activity identifiers |
| `binary_module` | Source reference, image identity, architecture, and image range when known |
| `runtime_module_event` | Kernel Image_Load/Image_Unload/DCStart/DCEnd observation with ETL record reference, process ID, image base/size, timestamp, and image path |
| `binary_import`, `binary_section`, `binary_export` | Static import, section, and export table entries |
| `binary_resource`, `binary_tls_directory`, `binary_tls_callback`, `binary_load_configuration`, `binary_debug_entry` | Static PE resource, manifest, TLS directory/callback, loader configuration, and debug-directory observations |
| `registry_activation` | Registry source reference and the observed activation/registration values |

An entity may contain multiple identity attributes and explicit `has_*`/presence semantics. An absent field is unknown, not zero, empty GUID, or a wildcard. Identity keys must include their namespace and scope.

## Relationships

A relationship contains:

- `relationship_id`
- `source_entity_id`
- `target_entity_id`
- `type`
- `state`: `observed`, `inferred`, `candidate`, or `ambiguous`
- `confidence`: `high`, `medium`, `low`, or `unknown`
- `evidence_ids`
- optional typed attributes

Version 1 relationship types cover the current graph edges: process-owns-thread, process-calls-process, thread-initiates-call, call-targets-thread, thread-has-activity, activity-related-to, call-has-activity, process-owns-object, process-owns-lifetime-object, lifetime-object-has-CLSID, lifetime-object-exposes-IID, lifetime-object-has-activity, call-uses-object, object-has-CLSID, object-has-IPID, IPID-supports-IID, lifetime-object-maps-to-native-object, process-owns-RPC-call, thread-initiates-RPC-call, RPC-call-has-activity, RPC-call-uses-interface, RPC-call-correlates-with-RPC-call, process-completes-RPC-call, thread-completes-RPC-call, process-owns-DDE-conversation, process-owns-DDE-transaction, thread-initiates-DDE-transaction, DDE-transaction-in-conversation, DDE-transaction-has-correlation, DDE-transaction-exchanges-with, DDE-conversation-correlates-with, process-owns-OLE-operation, thread-initiates-OLE-operation, OLE-operation-has-activity, object-exposes-IID, OLE-operation-uses-data-object, RPC-call-correlates-with-COM-call, process-observes-OLE-operation, thread-completes-OLE-operation, process-owns-DDE-callback, thread-receives-DDE-callback, and DDE-callback-has-correlation, binary-module-has-import, binary-import-matches-runtime-module-candidate, binary-module-contains-section, binary-module-has-export, binary-module-has-resource, binary-module-has-TLS-directory, binary-module-has-TLS-callback, binary-module-has-load-configuration, binary-module-has-debug-entry, and process-observes-runtime-module. The `other` value is reserved for relationships not yet represented by a current core edge type.

A relationship is not automatically causal. Temporal proximity alone is not sufficient evidence for a confirmed relationship. Missing identifiers remain unlinked. Multiple plausible matches must be represented as candidates/ambiguity rather than collapsed to one edge.

## Evidence and provenance

An evidence record contains:

- `evidence_id`
- `kind`: raw observation, decoded field, instrumentation observation, static metadata, or correlation result
- one or more source references
- optional `observed_value`
- optional `decoder` name/version
- optional `notes`

Evidence is immutable once published in an analysis document. Derived relationships point to evidence records; they do not replace the original source references. A derived result should record the rule/algorithm identifier and version when available.

Confidence describes support for a conclusion; it is not a substitute for evidence. `unknown` is valid and preferable to fabricated precision.

## Referential integrity

A conforming document must also satisfy these cross-record rules, which JSON Schema cannot express by itself:

- `source_id`, `entity_id`, `relationship_id`, and `evidence_id` values are unique within their respective collections.
- Every evidence source reference resolves to exactly one source.
- Every entity evidence reference resolves to an evidence record.
- Every relationship endpoint resolves to an entity, and every relationship evidence reference resolves to an evidence record.
- A consumer must preserve unknown optional attributes and extension values when round-tripping a document.
- Duplicate observations may refer to the same source location; they must not be silently collapsed if doing so would discard distinct decoder or correlation provenance.

## Versioning and compatibility

- The initial schema version is major version 1.
- Adding optional fields or new namespaced extension values is backward-compatible when existing meanings do not change.
- Changing the meaning, type, identity scope, or requiredness of a field requires a new major version.
- Unknown extension namespaces may be ignored by consumers, but unknown core entity or relationship types must be preserved as opaque values when round-tripping is supported.
- JSON is the initial interchange representation. The schema is independent of storage; SQLite may later index the same entities and evidence without changing their semantics.
- CTRA remains an event-evidence archive. Analysis documents are separate outputs until a future CTRA version is explicitly designed and reviewed.

## Mapping from current ComTrace structures

| Current structure | Model representation | Migration rule |
|---|---|---|
| `EVENT_RECORD` / `COMTRACE_OWNED_EVENT_RECORD` | Source reference and raw event evidence | Preserve provider, descriptor, process/thread, timestamp, activity, extended data, and user payload coordinates. |
| `COMTRACE_COM_OBJECT_IDENTITY` | COM object and identifier entities plus decoded-field evidence | Keep each `has_*` flag; do not infer missing CLSID/IID/IPID/OID. |
| COM registry catalog | CLSID/IID entities with static-metadata evidence | The registry adapter preserves hive, registry view, ProgID, server paths, threading model, AppID metadata, source path, and truncation indicators. Keep HKCU/HKLM and 32/64-bit views distinct; registration is not proof of activation. |
| `COMTRACE_PROCESS_LIFECYCLE_CATALOG` | Process entities with trace-local generations | Retain unresolved generation as unknown. |
| Kernel Image provider events | `runtime_module_event` entities and optional process-observes-runtime-module relationships | Preserve Image_Load/Image_Unload/DCStart/DCEnd event type, process ID, image base/size, image path, timestamp, and raw ETL evidence. Add a process-generation link only when the lifecycle catalog resolves one uniquely. |
| Static PE imports plus runtime image loads | `binary_import_matches_runtime_module_candidate` | The user-facing `--inspect ... --analysis-json --pe-image ... --pid ... --generation ...` mode supplies an explicit process context. Link only when the PE source's absolute locator matches an Image_Load/DCStart path in that process generation, and both PE and ETL evidence sources resolve. Compare imported module names with runtime image-path basenames only within that generation. One distinct path is `candidate`/medium confidence; multiple paths are `ambiguous`/low confidence. Never label basename matching as confirmed file identity. |
| COM/RPC/OLE/DDE timeline records | Operation/call/conversation entities and candidate/observed relationships | Preserve match type, unmatched state, invalid duration order, and ambiguity flags. |
| `COMTRACE_LIFETIME_RECORD` | COM object entity, CLSID/IID/IPID/activity entities, native-object mapping, and lifecycle evidence | Preserve instrumentation namespace, object instance ID, process generation, interface/native identity arrays, timestamps, and counters. The lifetime-analysis adapter exports these records and relationships. |
| `COMTRACE_RELATIONSHIP_GRAPH` | Entity and relationship records | Preserve node identity keys, edge types, and evidence-backed links; do not infer causality from graph adjacency. |
| `COMTRACE_TRACE_COMPARISON` | Comparison result referencing two source documents | Keep comparison summaries separate from source observations. |
| `EVENT_RECORD` | Raw-observation evidence with provider, event descriptor, record ordinal, QPC timestamp, and a bounded payload preview | The raw ETW adapter stores at most 64 payload bytes as hexadecimal and marks truncation; use CTRA when the complete event payload must be retained. |
| `COMTRACE_RPC_ENDPOINT_CATALOG` | `rpc_interface` entities with endpoint and registration metadata | Preserve process, interface UUID, protocol, endpoint, location, active state, observation count, and both registration timestamps. |
| CTRA reader output | Source artifact plus event evidence | Preserve CTRA version and record index; do not rewrite existing archives to embed analysis. |

## Adapter implementation status

The shared model now has tested adapters for raw ETW event evidence, process lifecycle, COM lifetime instrumentation, COM/RPC/OLE/DDE timelines, RPC endpoint registrations, relationship graphs, COM registry inventory, PE images, and trace comparisons. Adapter tests verify model validation and serialization; the raw-event adapter also verifies JSON round-trip behavior.

The raw-event adapter intentionally stores a bounded 64-byte hexadecimal payload preview rather than duplicating arbitrary ETW payloads. The original ETL or CTRA remains the authoritative complete evidence source. RPC endpoint timestamps retain the ETW QPC domain and optional trace frequency.

The ETL inspection CLI supports --inspect capture.etl --analysis-json. It creates an ETL source record, adds raw event evidence with record ordinals and QPC metadata, and exports process lifecycle, kernel runtime image events, COM lifetime, COM/OLE/RPC/DDE timelines, RPC endpoints, and the relationship graph in one validated document. Runtime image observations are separate from static PE import declarations; a process relationship is emitted only when the ETW timestamp resolves to one process generation. The ETL CLI supports a combined export with `--inspect capture.etl --analysis-json --pe-image application.exe --pid 1234 --generation 1`. The PE source path is normalized to an absolute path and must be observed as Image_Load/DCStart in that exact process generation. Each import/runtime-module relationship retains the static import evidence, executable image-load evidence, and matched runtime image evidence. One distinct path is `candidate`; multiple paths are `ambiguous`. Path matching performs ASCII case folding and slash normalization; device-path, short-name, symlink, and reparse-point aliases are not resolved. The standalone `--inspect-pe --json` command remains static-only. The raw-event adapter stores a bounded 64-byte hexadecimal payload preview; the original ETL or CTRA remains authoritative for full payloads. The JSON path processes the complete trace rather than applying the text sample limit. Registry inventory, PE inspection, and trace comparison also support dedicated exports using the same schema. Domain adapters remain internal C implementation interfaces; include/comtrace_analysis.h exposes the analysis document API.

## Incremental migration plan

1. Keep the versioned JSON schema and native parser/serializer aligned, with strict input validation and round-trip preservation of extension data.
2. [x] Keep domain-specific structures authoritative and add focused, independently tested adapters before changing existing analyzers.
3. [x] Integrate the tested adapters into a unified ETL analysis export without discarding the original ETL/CTRA evidence or changing CTRA v1/v2.
4. [x] Validate real ETL analysis JSON output, including unique identifiers and source/entity/evidence relationship integrity; retain per-domain tests for process, COM, RPC, OLE, DDE, endpoint, lifetime, and graph adapters and their unmatched or ambiguous cases.
5. Consider SQLite as an indexed persistence layer only after the schema and JSON exchange contract stabilize.

`COMTRACE_TRACE_COMPARISON` remains a comparison result referencing two source artifacts; it is not a replacement for either source's observations.

No existing subsystem should be migrated by deleting its evidence or by changing CTRA v1/v2.

ETL analysis exports are data-dependent. A valid document may contain no OLE, DDE, rundown, or lifetime entities when the corresponding provider did not emit usable observations. The real-trace validation records provider emission separately; a headless CI run that reports OLE Performance or COM rundown as `NOT_EMITTED` does not establish those runtime event families as validated on an interactive desktop.


## Trace comparison export

Trace comparison summaries can be exported through the shared analysis model. The adapter records the two input sources, aggregate event/object/lifetime differences, and individual event descriptor, COM object, and COM lifetime object differences. Each comparison record carries evidence references to both inputs. A difference is a comparison result, not proof that a specific event caused an object change.
