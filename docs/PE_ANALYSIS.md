# PE static inspection

ComTrace's PE reader validates the DOS and NT headers, supports PE32 and PE32+, records machine/architecture, image base, entry point, image size, checksum, characteristics, and section metadata, and walks the static import table to record imported DLLs and named or ordinal imports.

Static imports are declarations in the image's import table. They are not proof that a module was loaded in a particular process. Runtime module loads must remain separate observations backed by ETW or another runtime source.

The current reader does not execute images and does not resolve forwarded exports, delay-load imports, bound imports, API-set redirection, relocation results, or runtime loader state. A malformed or unsupported image is rejected rather than partially interpreted as a valid image. The parser API accepts an in-memory buffer for deterministic tests and a file path for normal use.
