# ComTrace to Ghidra mapping contract

The extension consumes the public `comtrace.analysis` schema v1. The source
schema in `schemas/comtrace.analysis.v1.schema.json` is authoritative.

## Identity and provenance

- Source IDs, entity IDs, evidence IDs, relationship IDs, and source references
  are retained from the imported document.
- Relationships keep their original state and confidence. Candidate and
  ambiguous relationships are never upgraded to observed relationships.
- Missing identifiers and coordinates remain missing.
- Unknown entity attributes and document extensions remain in the imported
  document; the UI may display fields it does not yet interpret.

## Address mapping

Static PE addresses are mapped only when the PE source locator identifies the
same file as the active Ghidra program. An RVA is applied to Ghidra's current
program image base, not the preferred PE image base. The resulting address must
belong to the active program's memory.

The first adapter maps only coordinates explicitly present in the model:
entry-point RVA, export function RVA, section virtual address, and TLS callback
RVA. Forwarded exports and out-of-image addresses are not mapped. Import rows
are displayed, but no import-site navigation is promised because the current
ComTrace import entity does not expose an IAT RVA.

COM, OLE, and RPC timeline events are displayed with their existing process,
thread, activity, interface, timing, result, and evidence fields. They are not
mapped to machine instructions because the current data model does not provide
a verified call-site program counter or COM vtable slot.

Runtime module observations and import-to-runtime-module correlations remain
timeline/relationship evidence. A candidate or ambiguous module match does not
prove that a specific import resolved to a specific loaded module.
