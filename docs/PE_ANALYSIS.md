# PE static inspection

ComTrace's bounded PE reader validates DOS and NT headers, PE32/PE32+ optional headers, sections, and file-backed RVA mappings. It records architecture, image metadata, named and ordinal imports/exports, delay imports, and forwarded exports.

The reader also walks the resource directory with depth and entry limits. Resource type, name, language, data RVA, byte length, and code page are retained. RT_MANIFEST resources are decoded as UTF-8 or UTF-16LE when the payload is valid and no larger than 1 MiB; malformed or unsupported encodings remain represented as resource metadata without fabricated text.

TLS inspection records the template VA fields, zero-fill and characteristics, and each validated callback RVA. The shared analysis JSON includes a `binary_tls_directory` entity with those directory fields plus one `binary_tls_callback` entity per listed callback. Load-configuration inspection is version-size-aware: it reads only fields covered by the structure's declared size and reports the security-cookie, SafeSEH, and Control Flow Guard pointer/count metadata that is present. Debug-directory entries are retained, and CodeView RSDS records expose the PDB GUID, age, and bounded path. A PDB path is a reference embedded in the binary, not proof that the PDB is available or matches a downloaded file.

Static imports and delay-load imports are declarations in the image's import tables. They are not proof that a module was loaded in a particular process. ETL inspection separately records kernel Image_Load, Image_Unload, DCStart, and DCEnd observations as `runtime_module_event` entities with ETL record evidence, process ID, image base/size, timestamp, and path. A process relationship is added only when its lifecycle generation resolves uniquely. These runtime observations are not inferred from a static import table. Likewise, TLS callback RVAs and load-configuration metadata describe image contents, not runtime execution.

The reader does not execute images or resolve forwarded exports, bound imports, API-set redirection, relocation results, or runtime loader state. Resource traversal is limited to three standard levels and 4,096 entries; TLS callback arrays are limited to 256 entries; CodeView paths and manifest extraction are bounded. A malformed or unsupported directory causes the PE inspection to fail rather than being silently reinterpreted.

## CLI usage

Inspect an image in text form or export it as a `comtrace.analysis` version 1 document:

```powershell
.\ComTrace.exe --inspect-pe .\application.dll
.\ComTrace.exe --inspect-pe .\application.dll --json
```

The standalone JSON export uses the shared analysis schema and preserves source references and static-metadata evidence. It does not merge static image declarations with runtime ETW observations. The command reads the file only; it does not load or execute it.

For a combined static/runtime investigation, the ETL CLI accepts an optional PE file and an explicit process identity:

```powershell
.\\ComTrace.exe --inspect .\\capture.etl --analysis-json --pe-image .\\application.exe --pid 1234 --generation 1
```

The PE source locator is normalized to an absolute path and must match an Image_Load or DCStart path in the selected process generation. Import names are then compared with runtime image basenames only inside that generation. One distinct path is recorded as `candidate`/medium confidence; multiple paths are `ambiguous`/low confidence. Evidence from the import declaration, the executable's image-load observation, and each matching runtime module observation is retained. The API does not assert loader resolution, API-set redirection, activation-context selection, or exact file identity. If the executable path is not observed in that generation, the combined command fails instead of guessing. The standalone `--inspect-pe` command remains static-only.

PE resources, TLS callbacks, load configuration, and debug-directory records are also exported as evidence-backed `binary_resource`, `binary_tls_callback`, `binary_load_configuration`, and `binary_debug_entry` entities. CodeView PDB GUID, age, and path remain static embedded references. PE data is exported into the central analysis model. The text CLI reports resource entries, manifest decode status, TLS directory/callback metadata, selected load-configuration values, and CodeView PDB identity. The JSON CLI preserves these observations in the shared model.

The combined ETL analysis command links static imports to runtime module observations only when the supplied executable path is observed as an Image_Load or DCStart event in the explicitly selected PID and process generation. A single distinct runtime path is represented as `candidate`/medium confidence; multiple distinct paths are `ambiguous`/low confidence. Each relationship retains three evidence references: the static import declaration, the executable's own image-load event, and the matching runtime module event. Paths are compared using ASCII case-insensitive matching and Windows slash normalization; path aliases, device-path-to-drive-letter translation, short-name expansion, and reparse-point resolution are not attempted. This does not prove the Windows loader's resolution choice, API-set redirection, activation-context selection, or exact file identity. If the executable path is not observed in the selected process generation, the combined command rejects the correlation rather than guessing.

The standalone `--inspect-pe` and `--inspect-pe --json` commands remain static-only. The combined ETL CLI is documented in [the user guide](USER_GUIDE.md). The parser accepts an in-memory buffer for deterministic fixture testing and a file path for normal CLI use. Directory offsets, RVAs, arithmetic, and raw-data bounds are validated before access. The PE regression test also runs every prefix length of a synthetic valid image and a fixed malformed-header/directory mutation corpus covering DOS/NT headers, section bounds, imports, delay imports, exports, resources, TLS, load configuration, and debug-directory alignment.

## Format references

- [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [Microsoft symbol files](https://learn.microsoft.com/en-us/windows/win32/debug/symbol-files)
- [CodeView RSDS PDB reference](https://github.com/dotnet/runtime/blob/main/docs/design/specs/PE-COFF.md)
