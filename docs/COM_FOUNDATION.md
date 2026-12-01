# COM Foundation

## Scope

The COM Foundation combines trace-backed runtime observations already provided by ComTrace with a read-only static inventory of COM class and interface registrations.

Existing runtime capabilities include COM activation and class-object event classification, ETW extraction of CLSID/IID/IPID/OID and process/thread identities, COM timelines, and optional object-lifetime instrumentation. The registry catalog complements these observations; it does not replace or reinterpret them.

## Registry inventory

The registry scanner reads these roots:

- HKCU\Software\Classes\CLSID
- HKLM\Software\Classes\CLSID
- HKCU\Software\Classes\Interface
- HKLM\Software\Classes\Interface

Each root is read separately through the 32-bit and/or 64-bit registry view. Entries retain their hive and view so registrations are not silently merged or treated as architecture-independent.

For CLSIDs, the inventory reads the default display name, ProgID, VersionIndependentProgID, AppID, InprocServer32, InprocServer, InprocHandler32, InprocHandler, LocalServer32, ServerExecutable, LocalService, ThreadingModel, TreatAs, AutoTreatAs, and TypeLib/Version. When an AppID registration exists, its display name, LocalService, DllSurrogate, DllSurrogateExecutable, RunAs, and RemoteServerName values are also collected. AppID lookup follows the merged classes precedence (HKCU before HKLM) within the selected registry view, and records the hive and path from which the AppID metadata was read.

For IIDs, the inventory reads the default display name, TypeLib, Version, ProxyStubClsid32, ProxyStubClsid, NumMethods, and BaseInterface.

Only string and expandable-string registry values are emitted. REG_EXPAND_SZ values are preserved as registered; environment-variable expansion is intentionally not performed. The expandable_fields bitmask identifies which present string values came from REG_EXPAND_SZ rather than REG_SZ. Presence is tracked independently of string content so that a registered empty value (notably an empty DllSurrogate value) is not confused with an absent value. Oversized values are bounded and explicitly marked as truncated. Registry access errors are counted and cause a partial result rather than being silently reported as a complete inventory.

Each entry includes a source path relative to its hive, a present_fields bitmask, an expandable_fields bitmask, and a truncated_fields bitmask. Fields are emitted only when present; an explicitly registered empty string is emitted as an empty JSON string. Bit positions are stable within schema version 1:

| Bit | Field |
|---:|---|
| 0 | CLSID/IID display name |
| 1 | ProgID |
| 2 | VersionIndependentProgID |
| 3 | AppID |
| 4 | InprocServer32 |
| 5 | InprocServer |
| 6 | LocalServer32 |
| 7 | LocalService |
| 8 | ThreadingModel |
| 9 | TypeLib |
| 10 | TypeLib Version |
| 11 | ProxyStubClsid32 |
| 12 | ProxyStubClsid |
| 13 | NumMethods |
| 14 | BaseInterface |
| 15 | InprocHandler32 |
| 16 | InprocHandler |
| 17 | TreatAs |
| 18 | AutoTreatAs |
| 19 | AppID display name |
| 20 | AppID LocalService |
| 21 | AppID DllSurrogate |
| 22 | AppID DllSurrogateExecutable |
| 23 | AppID RunAs |
| 24 | AppID RemoteServerName |
| 25 | LocalServer32 ServerExecutable |
| 26 | AppID registration source hive |
| 27 | AppID registration source path |

expandable_fields is a subset of present_fields and marks values whose registry type was REG_EXPAND_SZ. truncated_fields marks values that did not fit the bounded output field. A partial result is explicitly identified by the top-level partial flag and counters.

The inventory is read-only. It does not create, modify, register, unregister, load, or activate COM servers.

## CLI

The following commands are supported:

- ComTrace.exe --com-registry
- ComTrace.exe --com-registry --view 32
- ComTrace.exe --com-registry --view 64
- ComTrace.exe --com-registry --view both --json

The default view is both. JSON output uses the independent comtrace.com_registry schema version 1 at schemas/comtrace.com_registry.v1.schema.json.

A partial scan still emits the entries that could be read. The JSON partial, registry_errors, truncated_values, and per-entry present_fields fields must be checked by automation. A present_fields bit remains set for an empty but explicitly registered string value.

## Evidence and interpretation limits

Registry entries describe registrations visible in the selected hives and views at scan time. They do not prove that a server is installed correctly, loadable, trusted, running, or used by a particular process.

The registry inventory does not enumerate registration-free COM activation contexts, application manifests, running COM objects, live interface pointers, or dynamically registered class objects. Runtime ETW and instrumentation observations remain separate evidence sources.

A ThreadingModel value is registration metadata for an in-process server; it is not proof of the apartment used by a particular object instance. Likewise, LocalServer32 and LocalService describe configured activation routes, not proof that activation succeeded.

The inventory links ProgID and AppID strings from CLSID registrations and TypeLib/proxy-stub identifiers from IID registrations. It does not parse type-library binaries or reconstruct IDL method signatures. Those are separate static-analysis capabilities.

## Compatibility

This feature does not change CTRA v1/v2. CTRA remains an event-evidence archive. Registry inventory is emitted as a separate JSON document so old archives and readers remain compatible.
