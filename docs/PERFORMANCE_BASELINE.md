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


## Large ETL optimization investigation (2026-12-05)

A controlled local Release build was measured on the same Windows 11 Pro x64 machine with the same 118.69 MiB ETL input:

\`validation-repeat-6\comtrace-20261125-012051-real.etl\`

The command was \`ComTrace.exe --inspect <etl>\` (without \`--analysis-json\`). Standard output and standard error were redirected to files. Wall time and process CPU time were measured with \`Stopwatch\` and \`Process.TotalProcessorTime\`; working set and private bytes were sampled approximately every 100 ms. The input produced the same approximately 0.3 MiB textual summary in each run, with exit code 0.

### Measurements

| Source revision / change | Wall time (ms) | CPU time (ms) | Peak working set (MiB) | Peak private (MiB) | Runs |
|---|---:|---:|---:|---:|---:|
| \`a11d40b\` — before COM metadata reuse | 84,359 | 82,875 | 160.28 | 344.04 | 1 |
| \`e43602d\` — COM identity metadata reuse | 88,094.43 | 83,515.62 | 160.30 | 344.04 | 1 |
| \`866b36e\` — pending COM timeline hash index, before RPC metadata change | 83,667.62 | 79,531.25 | 162.25 | 347.01 | 1 |
| \`61e6412\` — RPC metadata reuse, run 1 | 98,822.51 | 91,515.62 | 162.24 | 347.02 | 1 |
| \`61e6412\` — RPC metadata reuse, run 2 | 96,465.27 | 93,609.38 | 162.23 | 347.02 | 1 |

The COM timeline hash-index revision measured about 5.0% faster wall time than the immediately preceding \`e43602d\` run (88,094.43 ms to 83,667.62 ms), with about 4.8% less process CPU time. This is a one-run-per-revision comparison; it is indicative, not a statistically established performance guarantee. Peak memory increased by about 2–3 MiB.

The RPC metadata-reuse revision was slower in both repeated measurements. Its two-run average was 97,643.89 ms wall time and 92,562.50 ms CPU time, about 16.7% and 16.4% higher, respectively, than the pre-RPC-change \`866b36e\` measurement. Peak memory was effectively unchanged. The RPC metadata-reuse change was therefore reverted.

### Retained implementation

- Keep the indexed pending-operation lookup in \`com_timeline.c\`. It removes the previous full pending-list scan and \`memmove\` on every matched stop. The existing LIFO matching tests remain, and a 4,096-operation interleaved pending-set test was added.
- Do not keep the RPC metadata-reuse change from \`61e6412\`; its measured end-to-end result regressed on this trace.
- Commit \`0ea27fb\` restores \`src/com_identity.c\`, \`src/com_identity.h\`, and \`src/etl_timeline.c\` to their exact contents from \`866b36e\`. The resulting source tree has no content diff against \`866b36e\`; the COM timeline hash-index optimization is retained.
- The RPC experiment passed the focused tests and all 97 Release tests before it was reverted. The rollback itself is source restoration to the already-built and measured \`866b36e\` implementation; run the Release build and all tests after pulling the rollback commit to verify the local workspace.

### Limitations

These are end-to-end CLI measurements, not isolated profiler timings for COM or RPC functions. Each revision has one run except the RPC experiment, which has two. Windows scheduling, cache state, and background activity can affect wall time. Use repeated runs (preferably at least five) and a profiler/WPR trace before making further micro-optimization decisions.
