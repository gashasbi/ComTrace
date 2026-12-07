# ComTrace for Ghidra 12.2

**Installer:** `releases/ComTrace-Ghidra-0.1.0-Ghidra-12.2.zip`

## Requirements
- Ghidra 12.2
- Windows x64
- `ComTrace.exe` and `ComTraceArchive.exe` from the same ComTrace build

## Install
1. Download the ZIP above.
2. In Ghidra, open **File → Install Extensions**.
3. Click **+**, select the ZIP, enable **ComTrace**, then click **Apply**.
4. Restart Ghidra.
5. Open a PE in CodeBrowser. ComTrace inspects the active PE automatically in the background.
6. Open **Tools → ComTrace** to view the analysis. Use **Apply PE labels** only when you want to add the supported labels to the Ghidra program.

The PE path is taken from the active Ghidra program; no PE path entry is required. If ComTrace cannot find its engine, use **Locate** once to select `ComTrace.exe`. The selection is saved.

For mapping rules and current limitations, see [docs/MAPPING.md](docs/MAPPING.md).
