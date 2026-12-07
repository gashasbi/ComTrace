# ComTrace for Ghidra

## Install
1. [Download ComTrace-Ghidra.zip](https://github.com/gashasbi/ComTrace/releases/download/ghidra-dev/ComTrace-Ghidra.zip).
2. In Ghidra, open **File → Install Extensions**.
3. Click **+**, select the ZIP, enable **ComTrace**, and click **Apply**.
4. Restart Ghidra.

## Use
1. Open a PE file in CodeBrowser. ComTrace analyzes it automatically.
2. Open **Tools → ComTrace** to view the results.
3. Select **Apply PE labels** to add the available labels.

If ComTrace cannot find its engine, use **Locate** once to select `ComTrace.exe`.
