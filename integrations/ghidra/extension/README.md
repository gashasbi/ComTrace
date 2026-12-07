# ComTrace Ghidra extension project

This directory is a standard Ghidra extension module. The root ComTrace
project is not a Gradle subproject and has no dependency on Ghidra.

Build from the repository root with:

```powershell
./integrations/ghidra/build.ps1 -GhidraInstallDir "C:/Tools/ghidra_12.2_PUBLIC"
```

The extension discovers the ComTrace engine from its saved Ghidra preference,
the `COMTRACE_HOME` environment variable, or `PATH`. If it cannot find the
engine automatically, use **Locate** once; the selected path is remembered.

When a program is activated in CodeBrowser, the extension automatically runs
ComTrace PE inspection in the background using the executable path already
associated with that program. No PE path selection or address entry is needed.
**Reinspect Active PE** is available only as a manual refresh. **Locate** selects
the ComTrace engine executable, not the active program's PE file.

The extension package is generated under `dist`. See the parent integration
README for usage, mapping constraints, install instructions, and tests.
