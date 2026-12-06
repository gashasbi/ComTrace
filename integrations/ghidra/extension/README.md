# ComTrace Ghidra extension project

This directory is a standard Ghidra extension module. The root ComTrace
project is not a Gradle subproject and has no dependency on Ghidra.

Build from the repository root with:

```powershell
.integrationsghidrauild.ps1 -GhidraInstallDir "C:Toolsghidra_12.2_PUBLIC"
```

The extension package is generated under `dist`. See the parent integration
README for usage, mapping constraints, install instructions, and tests.
