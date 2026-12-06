# Synthetic fixture and regression corpus

This document maps the synthetic evidence used by the automated tests. The C tests are the source of truth for expected results; most fixtures are generated in memory or written to temporary test directories, rather than stored as opaque binary files in the repository.

## PE image corpus

The public CLI fixture test is driven by the versioned contract in `tests/fixtures/pe/v1/manifest.json`. Each CTest run writes PE32 and PE32+ files to its build-tree fixture directory through the test generator, runs `--inspect-pe --json`, validates the analysis schema and required JSON content, and retains the actual JSON outputs beside the generated images for inspection. The generator and manifest are versioned source artifacts; the generated binary images are recreated deterministically for each test run rather than checked in as opaque binaries.

| Fixture / test | Location | Coverage and expected behavior |
|---|---|---|
| PE32 image | `tests/test_pe_inspect.c` | Valid DOS/NT headers, PE32 optional header, one section, imports, exports, delay imports, forwarded exports, resources, manifest, TLS callbacks, load configuration, and CodeView RSDS/PDB identity. Expected: successful parse with declared architecture and metadata; JSON export preserves source/evidence references. |
| PE32+ image | `test_pe64` in `tests/test_pe_inspect.c` | 64-bit optional header and architecture. Expected: successful parse with `is_64_bit` and section metadata consistent with the fixture. |
| Versioned PE file-CLI contract | `tests/fixtures/pe/v1/manifest.json` and `tests/pe_file_cli_case.cmake` | Manifest-driven PE32 and PE32+ generation, public CLI file inspection, `comtrace.analysis` schema checks, and required JSON fragments. Actual JSON outputs are retained under the build tree. |
| PE truncated-prefix corpus | `test_pe_truncation_corpus` in `tests/test_pe_inspect.c` | Tests every prefix length from zero bytes through the complete valid PE fixture. Expected: only a complete valid image is accepted; incomplete prefixes return an invalid-argument or invalid-image status and are safely destroyed. |
| PE header/directory mutation corpus | `test_pe_header_mutation_corpus` in `tests/test_pe_inspect.c` | Mutates NT offset/signature, section count, optional-header size/magic, image/header sizes, raw-data offsets, import and delay-import directories, export counts/tables, resource/TLS/load-config RVAs, and debug-directory alignment. Expected: malformed offsets, counts, mappings, and directory sizes are rejected; unsupported optional-header magic is reported as unsupported. |
| PE runtime import correlation | `test_pe_runtime_import_linking` in `tests/test_pe_inspect.c` | Synthetic process-generation and image-load evidence exercises unique candidate links, ambiguous module paths, missing exact executable-path observations, invalid PID/generation, and provenance requirements. Expected: only evidence-backed candidate/ambiguous relationships; unresolved input must not create links. |
| PE CLI argument corpus | `tests/pe_runtime_cli_case.cmake` | Missing ETL, missing PE, invalid or overflowing PID/generation, and incomplete argument combinations. Expected: stable diagnostics and non-zero exits for invalid requests; valid arguments advance to ETL input processing. |

## Shared analysis model

| Fixture / test | Location | Coverage and expected behavior |
|---|---|---|
| Valid document and JSON round trip | `tests/test_analysis_document.c` | Adds sources, entities, evidence, and relationships, serializes and parses JSON. Expected: valid documents round-trip with matching model contents. |
| Referential integrity | `test_unresolved_source_reference`, `test_duplicate_ids` | Unknown source/evidence/entity references and duplicate identifiers. Expected: validation rejects unresolved references and duplicate IDs. |
| Schema and provenance constraints | `test_schema_enum_validation`, `test_validate_metadata_and_provenance` | Invalid source/entity/evidence/relationship values and malformed provenance metadata. Expected: invalid enum values, clock domains, and contradictory metadata fail validation. |
| Detail preservation | `test_timestamp_frequency`, `test_source_details`, `test_source_reference_details`, `test_evidence_details`, `test_entity_identity_and_attributes`, `test_source_and_relationship_metadata` | Source hashes/architecture/metadata, raw values, byte ranges, event coordinates, timestamps, decoder details, identity fields, and attributes. Expected: metadata survives serialization and round trip. |
| Parser robustness | `test_json_rejects_malformed_input` | Malformed JSON and incomplete model structures. Expected: invalid input is rejected without exposing a partially initialized document. |
| Domain adapters | `tests/test_analysis_adapters.c` | Registry, lifetime, DDE/RPC/OLE/COM timelines, relationship graph, trace comparison, RPC endpoints, raw event records, and image lifecycle. Expected: adapters preserve source provenance and map supported records into the shared model. |

## ETW decoding and ownership

| Fixture / test | Location | Coverage and expected behavior |
|---|---|---|
| ETW value sizing and normalization | `tests/test_etl_value.c` | Scalar type-size bounds, ANSI/Unicode termination, counted-string length prefixes, and related fixed payload cases. Expected: lengths and terminators are validated before a property is accepted. |
| Property payload formatting | `tests/test_etl_property_format.c` | Payload normalization, mapped numeric values, and fixed-length validation. Expected: input/output type and payload-length combinations are checked before formatting. |
| Owned event record | `tests/test_event_record.c` | Deep-copy ownership, empty records, invalid source buffers, and injected allocation failures. Expected: copied buffers remain independent, malformed inputs fail, and allocation failure leaves no partially owned record. |
| Event catalog | `tests/test_event_catalog.c` | Descriptor counting, dynamic growth, and invalid arguments. Expected: repeated provider/descriptor pairs increment counts and growth preserves existing entries. |
| Process lifecycle | `tests/test_process_lifecycle.c` | PID reuse, rundown versus start/end, unmatched ends, duplicate starts, PID 0, lifecycle-bounded generation resolution, overlapping lifetimes, and allocation failures. Expected: generations are resolved only when bounds are unique; overlapping or unmatched observations are not guessed. |
| Image lifecycle | `tests/test_image_lifecycle.c` | Event classification, 32/64-bit pointer width, and invalid metadata. Expected: pointer-sized image fields use the trace width and malformed metadata is rejected. |

## COM, OLE, RPC, and DDE timelines

| Subsystem | Test location | Important cases |
|---|---|---|
| COM timeline | `tests/test_com_timeline.c` | Call/operation correlation, identifier matching, incomplete observations, and ambiguous pairing. |
| OLE timeline | `tests/test_ole_timeline.c` | Activity/related-activity matching, process/thread fallback, nested LIFO pairing, mismatched identifiers, cross-process ambiguity, and reversed durations. |
| RPC timeline | `tests/test_rpc_timeline.c` | Activity and related-activity pairing, client/server correlation, failure status, invalid durations, ambiguous cross-thread stops, index growth/order, and large pending-call sets. |
| DDE timeline | `tests/test_dde_timeline.c` | Conversation/transaction lifecycle, explicit cross-process exchange, unmatched/ambiguous completions and closes, partial correlation, invalid durations, and metadata mismatch. |

## CTRA archive corpus

| Fixture / test | Location | Coverage and expected behavior |
|---|---|---|
| Writer regression corpus | `tests/test_archive_writer.c` | Round trip, refusing to overwrite an existing output, retaining incomplete output as partial, invalid events, operations on unopened writers, injected write/flush/move failures, and allocation failures. |
| Reader regression corpus | `tests/test_archive_reader.c` | v1 compatibility, v2 checksum, empty/short archives, invalid signature/header fields, truncated record/footer, count mismatch, invalid types, trailing data, strict validation, recovery stop reasons, preservation of earlier complete records, and allocation-failure cleanup. |
| Large archive stress | `tests/test_archive_stress.c` | Default 100,000-event run and optional multi-gigabyte workload. Expected: record sequence, payload, count, footer, and checksum remain valid without loading the complete archive into memory. |
| ETL-to-CTRA integration | `tests/test_archive_etl.c` plus `tests/archive_etl_case.cmake` | Real ETW session, ETL-to-CTRA conversion, and reader verification. This is a privileged Windows integration test, not a deterministic synthetic fixture. |

## Known corpus limitations

- PE32 and PE32+ files are now generated on disk from a versioned fixture manifest and inspected through the CLI. The generated images are not checked in as binary files; the manifest records stable architecture and JSON-content expectations.
- There is not yet a versioned ETL fixture corpus or full golden JSON output set for every subsystem. The PE manifest checks stable contract fragments rather than byte-for-byte JSON, because timestamps and absolute source locators are intentionally dynamic.
- The checked-in test assertions are expected outcomes, but not every subsystem has a stable text/JSON golden file suitable for diff-based regression comparison.
- A synthetic ETL provider fixture should remain separate from real-provider validation. Synthetic ETW emission can validate parser/round-trip behavior but cannot prove that a particular Windows provider emits the same event family on a target OS.
- Real OLE/COM rundown provider emission, the Windows 10/Windows Server matrix, and clean-machine package verification remain manual validation gates.

The catalog is intentionally descriptive: it does not mark the reusable on-disk fixture-corpus exit criterion complete until those gaps are closed.
