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

**Inspect Active PE** uses the file already associated with the active
CodeBrowser program. It does not ask the user to select that executable again.

The extension package is generated under `dist`. See the parent integration
README for usage, mapping constraints, install instructions, and tests.
