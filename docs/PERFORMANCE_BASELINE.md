# Reproducible ComTrace performance measurements

The benchmark runner measures the public CLI paths for ETL analysis export, CTRA inspection, and static PE analysis. It is intended for before/after comparisons on the same Windows machine and build, not for asserting universal performance thresholds.

## Run

Build both executables in the configuration being measured, then run from PowerShell:

```powershell
.\scripts\benchmark-analysis.ps1 -ComTraceExe .\build\Release\ComTrace.exe -ComTraceArchiveExe .\build\Release\ComTraceArchive.exe -EtlPath .\validation\capture.etl -CtraPath .\validation\capture.ctra -PePath .\validation\sample.dll -RepeatCount 3
```

Replace the example paths with actual ETL, CTRA, and PE inputs. The PE path must be a real executable or DLL.

To retain measurements elsewhere:

```powershell
.\scripts\benchmark-analysis.ps1 -ComTraceExe .\build\Debug\ComTrace.exe -ComTraceArchiveExe .\build\Debug\ComTraceArchive.exe -EtlPath .\validation\capture.etl -CtraPath .\validation\capture.ctra -PePath .\validation\sample.dll -RepeatCount 5 -OutputDirectory .\validation\benchmark-debug
```

The runner invokes:

- `ComTrace.exe --inspect <etl> --analysis-json`
- `ComTraceArchive.exe --inspect <ctra>`
- `ComTrace.exe --inspect-pe <pe> --json`

It saves per-run standard output and error, a machine-readable `benchmark-report.json`, and a `benchmark-runs.csv`. The report records SHA-256 hashes and sizes for every input and executable, executable file/product versions, build-configuration folder, wall time, process CPU time, sampled peak working set, sampled peak private bytes, peak handle count, and input MiB/s for every repetition, plus per-operation summary values.

## Measurement interpretation

- Wall time includes process startup, decoding, analysis, serialization, and CLI output writing.
- ETL analysis JSON can be substantially larger than the input ETL. Standard output is redirected to an output file to avoid retaining the complete JSON in the PowerShell process.
- Peak working set, private bytes, and handle count are sampled every 100 ms. Short-lived peaks can be missed; use Windows Performance Recorder or Process Monitor for higher-resolution memory investigation.
- Each repetition launches a fresh process. Peak private bytes and handle count help compare individual runs, but this is not a same-process leak test. Use Application Verifier or a dedicated repeated-operation harness when investigating retained handles or native heap growth.
- Input MiB/s is input-file size divided by end-to-end wall time. It is a useful comparative metric, not a parser-only throughput measurement.
- Run the same command with the same input files, build configuration, machine power profile, and repeat count when comparing commits. Avoid comparing a warm-cache run with a cold-cache run without recording that distinction.
- Keep the raw output files and report with the input-file hashes when preserving a benchmark baseline. Do not compare Debug and Release results as though they were the same build.

The existing `ComTraceArchiveStressTests` workload remains the dedicated CTRA capacity/stress test. This runner complements it by measuring representative ETL and PE paths as well as normal CTRA inspection. Large ETL/CTRA files can produce large JSON or report output; ensure the output drive has enough free space before running.
