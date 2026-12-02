# PE static inspection

ComTrace's PE reader validates the DOS and NT headers, supports PE32 and PE32+, records machine/architecture, image base, entry point, image size, checksum, characteristics, and section metadata, and walks the export, static import, and delay-load import tables. It records named and ordinal imports and exports, including forwarded exports.

Static imports and delay-load imports are declarations in the image's import tables. They are not proof that a module was loaded in a particular process. Runtime module loads must remain separate observations backed by ETW or another runtime source.

PE data can be exported into the central analysis model as a `binary_module` with `binary_section`, `binary_export`, and `binary_import` entities, linked by evidence-backed `binary_module_contains_section`, `binary_module_has_export`, and `binary_module_has_import` relationships. Each import is explicitly marked `static_import_table`; it is not treated as a runtime module-load observation.

The current reader does not execute images and does not resolve forwarded exports, bound imports, API-set redirection, relocation results, or runtime loader state. A malformed or unsupported image is rejected rather than partially interpreted as a valid image. The parser API accepts an in-memory buffer for deterministic tests and a file path for normal use.
