# Windows x64 public ABI baseline

The ABI probe is linked to the three libraries that implement the installed public APIs and takes a link-time reference to all 31 public functions; a missing implementation fails the executable link. It is compiled as part of the normal Windows x64 build. The exporter records:

- target architecture and ABI-relevant primitive sizes;
- every public structure size, alignment, field offset, and field size;
- the COMTRACE_ANALYSIS_STATUS enum size, alignment, and numeric values;
- the complete public C function-name inventory and normalized declarations parsed from the installed headers;
- installed public-header SHA-256 hashes and probe/toolchain provenance.

The comparer rejects removed public types, fields, enum values, or functions; changed structure and enum layouts; changed enum values; changed function declarations; and target ABI changes. New public types and functions are additive. Header hash changes are reported for review because a hash can also change for a comment or formatting edit.

## Candidate generation

Build with the supported Visual Studio x64 toolchain and generate a candidate snapshot:

~~~powershell
cmake --build .\build --config Release --target ComTracePublicApiAbiProbe
.\scripts\export-public-api-abi.ps1 -AbiProbeExe .\build\Release\ComTracePublicApiAbiProbe.exe -OutputPath .\validation\public-api-abi-candidate-x64.json
.\scripts\compare-public-api-abi.ps1 -SelfTest
~~~

The generated candidate includes machine and toolset metadata and must be inspected before approval. Do not copy a candidate into the approved baseline directory merely because the exporter completed.

## Approval and release gate

After explicit project review, the approved snapshot path is:

abi/baselines/1.0/windows-x64.json

Once that file exists, CI compares each generated candidate against it and fails on an incompatible change. The repository intentionally does not contain an approved baseline yet: the snapshot must come from the actual supported Windows x64 compiler/toolchain, and ABI 1.0 must not be frozen from guessed layout values or a different host.
