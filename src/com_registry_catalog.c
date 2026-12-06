#include "com_registry_catalog.h"
#include <objbase.h>
#include <stdio.h>
#include <wchar.h>
#include <stdint.h>
#define ARRAY_COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define MAX_SUBKEY 512U

static int parse_guid(const wchar_t *text, GUID *guid)
{
    return text != NULL && guid != NULL && text[0] != L'\0' &&
        SUCCEEDED(CLSIDFromString((LPOLESTR)text, guid));
}

static void query_string(
    HKEY key, const wchar_t *name, wchar_t *dst, size_t cap,
    DWORD bit, COMTRACE_COM_REGISTRY_ENTRY *entry,
    COMTRACE_COM_REGISTRY_CATALOG *catalog)
{
    DWORD type = 0U, bytes = 0U, read_bytes, max_bytes;
    LONG result;
    int truncated = 0;
    if (dst == NULL || cap == 0U) return;
    dst[0] = L'\0';
    result = RegQueryValueExW(key, name, NULL, &type, NULL, &bytes);
    if (result == ERROR_FILE_NOT_FOUND) return;
    if (result != ERROR_SUCCESS) { ++catalog->registry_errors; return; }
    if (type != REG_SZ && type != REG_EXPAND_SZ) { ++catalog->registry_errors; return; }
    entry->present_fields |= bit;
    if (type == REG_EXPAND_SZ) entry->expandable_fields |= bit;
    if ((bytes % sizeof(wchar_t)) != 0U) { ++catalog->registry_errors; return; }
    max_bytes = (DWORD)(cap * sizeof(wchar_t));
    if (bytes > max_bytes) truncated = 1;
    read_bytes = bytes < max_bytes ? bytes : max_bytes;
    result = RegQueryValueExW(key, name, NULL, &type, (LPBYTE)dst, &read_bytes);
    if (result != ERROR_SUCCESS && result != ERROR_MORE_DATA) {
        dst[0] = L'\0';
        ++catalog->registry_errors;
        return;
    }
    if (result == ERROR_MORE_DATA) truncated = 1;
    if (read_bytes / sizeof(wchar_t) < cap) {
        dst[read_bytes / sizeof(wchar_t)] = L'\0';
    } else if (dst[cap - 1U] != L'\0') {
        truncated = 1;
    }
    dst[cap - 1U] = L'\0';
    if (truncated) {
        entry->truncated_fields |= bit;
        ++catalog->truncated_values;
    }
}

static int append_entry(COMTRACE_COM_REGISTRY_CATALOG *catalog, const COMTRACE_COM_REGISTRY_ENTRY *entry)
{
    COMTRACE_COM_REGISTRY_ENTRY *next;
    size_t cap;
    if (catalog->count == catalog->capacity) {
        cap = catalog->capacity == 0U ? 64U : catalog->capacity * 2U;
        if (cap < catalog->capacity || cap > SIZE_MAX / sizeof(*next)) {
            catalog->allocation_failed = TRUE;
            return 0;
        }
        next = catalog->entries == NULL
            ? (COMTRACE_COM_REGISTRY_ENTRY *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cap * sizeof(*next))
            : (COMTRACE_COM_REGISTRY_ENTRY *)HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, catalog->entries, cap * sizeof(*next));
        if (next == NULL) { catalog->allocation_failed = TRUE; return 0; }
        catalog->entries = next;
        catalog->capacity = cap;
    }
    catalog->entries[catalog->count++] = *entry;
    return 1;
}

static void query_subkey_default(
    HKEY parent, REGSAM access, const wchar_t *subkey, wchar_t *destination,
    size_t capacity, DWORD bit, COMTRACE_COM_REGISTRY_ENTRY *entry,
    COMTRACE_COM_REGISTRY_CATALOG *catalog, const wchar_t *secondary_value,
    wchar_t *secondary_destination, size_t secondary_capacity, DWORD secondary_bit)
{
    HKEY child = NULL;
    LONG result = RegOpenKeyExW(parent, subkey, 0U, access, &child);
    if (result == ERROR_FILE_NOT_FOUND || result == ERROR_PATH_NOT_FOUND) return;
    if (result != ERROR_SUCCESS) {
        ++catalog->registry_errors;
        return;
    }
    query_string(child, L"", destination, capacity, bit, entry, catalog);
    if (secondary_value != NULL && secondary_destination != NULL) {
        query_string(child, secondary_value, secondary_destination, secondary_capacity,
            secondary_bit, entry, catalog);
    }
    RegCloseKey(child);
}

static void read_values(
    HKEY key, REGSAM access, COMTRACE_COM_REGISTRY_ENTRY *e,
    COMTRACE_COM_REGISTRY_CATALOG *c)
{
#define READ_VALUE(reg, field, bit) query_string(key, reg, e->field, ARRAY_COUNT(e->field), bit, e, c)
#define READ_SUBKEY(reg, field, bit, extra, extra_field, extra_bit) \
    query_subkey_default(key, access, reg, e->field, ARRAY_COUNT(e->field), bit, e, c, \
        extra, e->extra_field, ARRAY_COUNT(e->extra_field), extra_bit)
    READ_VALUE(L"", display_name, 1UL << 0);
    if (e->kind == COMTRACE_COM_REGISTRY_CLSID) {
        READ_SUBKEY(L"ProgID", prog_id, 1UL << 1, NULL, prog_id, 0U);
        READ_SUBKEY(L"VersionIndependentProgID", version_independent_prog_id, 1UL << 2, NULL, version_independent_prog_id, 0U);
        READ_VALUE(L"AppID", app_id, 1UL << 3);
        READ_SUBKEY(L"InprocServer32", inproc_server32, 1UL << 4, L"ThreadingModel", threading_model, 1UL << 8);
        READ_SUBKEY(L"InprocServer", inproc_server, 1UL << 5, NULL, inproc_server, 0U);
        READ_SUBKEY(L"InprocHandler32", inproc_handler32, 1UL << 15, NULL, inproc_handler32, 0U);
        READ_SUBKEY(L"InprocHandler", inproc_handler, 1UL << 16, NULL, inproc_handler, 0U);
        READ_SUBKEY(L"TreatAs", treat_as, 1UL << 17, NULL, treat_as, 0U);
        READ_SUBKEY(L"AutoTreatAs", auto_treat_as, 1UL << 18, NULL, auto_treat_as, 0U);
        READ_SUBKEY(L"TypeLib", type_lib, 1UL << 9, L"Version", type_lib_version, 1UL << 10);
        READ_SUBKEY(L"LocalServer32", local_server32, 1UL << 6, L"ServerExecutable", server_executable, 1UL << 25);
        READ_VALUE(L"LocalService", local_service, 1UL << 7);
    } else {
        READ_SUBKEY(L"TypeLib", type_lib, 1UL << 9, L"Version", type_lib_version, 1UL << 10);
        READ_SUBKEY(L"ProxyStubClsid32", proxy_stub_clsid32, 1UL << 11, NULL, proxy_stub_clsid32, 0U);
        READ_SUBKEY(L"ProxyStubClsid", proxy_stub_clsid, 1UL << 12, NULL, proxy_stub_clsid, 0U);
        READ_SUBKEY(L"NumMethods", num_methods, 1UL << 13, NULL, num_methods, 0U);
        READ_SUBKEY(L"BaseInterface", base_interface, 1UL << 14, NULL, base_interface, 0U);
    }
#undef READ_SUBKEY
#undef READ_VALUE
}

static void read_app_id_metadata(
    REGSAM access, COMTRACE_COM_REGISTRY_ENTRY *entry,
    COMTRACE_COM_REGISTRY_CATALOG *catalog)
{
    wchar_t path[192];
    wchar_t appid_name[64];
    GUID appid_guid;
    HKEY key = NULL;
    HKEY hives[] = {HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    const wchar_t *hive_names[] = {L"HKCU", L"HKLM"};
    size_t i;
    int length;
    LONG result = ERROR_FILE_NOT_FOUND;

    if (entry->app_id[0] == L'\0' || !parse_guid(entry->app_id, &appid_guid)) return;
    if (StringFromGUID2(&appid_guid, appid_name, (int)ARRAY_COUNT(appid_name)) == 0) {
        ++catalog->registry_errors;
        return;
    }
    length = swprintf(path, ARRAY_COUNT(path), L"Software\\Classes\\AppID\\%ls", appid_name);
    if (length < 0 || (size_t)length >= ARRAY_COUNT(path)) {
        ++catalog->truncated_values;
        return;
    }

    for (i = 0U; i < ARRAY_COUNT(hives); ++i) {
        result = RegOpenKeyExW(hives[i], path, 0U, access, &key);
        if (result == ERROR_SUCCESS) {
            swprintf(entry->app_id_source_hive, ARRAY_COUNT(entry->app_id_source_hive), L"%ls", hive_names[i]);
            swprintf(entry->app_id_source_path, ARRAY_COUNT(entry->app_id_source_path), L"%ls", path);
            entry->present_fields |= (1UL << 26) | (1UL << 27);
            break;
        }
        if (result != ERROR_FILE_NOT_FOUND && result != ERROR_PATH_NOT_FOUND) {
            ++catalog->registry_errors;
        }
    }
    if (key == NULL) return;

    query_string(key, L"", entry->app_id_display_name, ARRAY_COUNT(entry->app_id_display_name),
        1UL << 19, entry, catalog);
    query_string(key, L"LocalService", entry->app_id_local_service, ARRAY_COUNT(entry->app_id_local_service),
        1UL << 20, entry, catalog);
    query_string(key, L"DllSurrogate", entry->app_id_dll_surrogate, ARRAY_COUNT(entry->app_id_dll_surrogate),
        1UL << 21, entry, catalog);
    query_string(key, L"DllSurrogateExecutable", entry->app_id_dll_surrogate_executable,
        ARRAY_COUNT(entry->app_id_dll_surrogate_executable), 1UL << 22, entry, catalog);
    query_string(key, L"RunAs", entry->app_id_run_as, ARRAY_COUNT(entry->app_id_run_as),
        1UL << 23, entry, catalog);
    query_string(key, L"RemoteServerName", entry->app_id_remote_server_name,
        ARRAY_COUNT(entry->app_id_remote_server_name), 1UL << 24, entry, catalog);
    RegCloseKey(key);
}

static void scan_root(
    COMTRACE_COM_REGISTRY_CATALOG *c, HKEY hive, COMTRACE_COM_REGISTRY_HIVE hive_id,
    ULONG view, COMTRACE_COM_REGISTRY_KIND kind, const wchar_t *path)
{
    HKEY root = NULL;
    REGSAM access = KEY_READ | (view == COMTRACE_COM_REGISTRY_VIEW_32 ? KEY_WOW64_32KEY : KEY_WOW64_64KEY);
    LONG result;
    DWORD index = 0U;
    result = RegOpenKeyExW(hive, path, 0U, access, &root);
    if (result == ERROR_FILE_NOT_FOUND || result == ERROR_PATH_NOT_FOUND) { ++c->roots_missing; return; }
    if (result != ERROR_SUCCESS) { ++c->registry_errors; return; }
    ++c->roots_scanned;
    for (;;) {
        wchar_t name[MAX_SUBKEY];
        DWORD length = (DWORD)ARRAY_COUNT(name);
        FILETIME last_write;
        HKEY key = NULL;
        GUID id;
        COMTRACE_COM_REGISTRY_ENTRY entry;
        result = RegEnumKeyExW(root, index, name, &length, NULL, NULL, NULL, &last_write);
        if (result == ERROR_NO_MORE_ITEMS) break;
        if (result != ERROR_SUCCESS) {
            ++c->registry_errors;
            if (result == ERROR_MORE_DATA) { ++index; continue; }
            break;
        }
        ++index;
        if (!parse_guid(name, &id)) continue;
        result = RegOpenKeyExW(root, name, 0U, access, &key);
        if (result != ERROR_SUCCESS) { ++c->registry_errors; continue; }
        ZeroMemory(&entry, sizeof(entry));
        entry.kind = kind;
        entry.hive = hive_id;
        entry.registry_view = view;
        entry.identifier = id;
        if (StringFromGUID2(&id, entry.key_name, (int)ARRAY_COUNT(entry.key_name)) == 0) {
            RegCloseKey(key);
            ++c->registry_errors;
            continue;
        }
        if (swprintf(entry.source_path, ARRAY_COUNT(entry.source_path), L"%ls\\%ls", path, name) < 0)
            entry.source_path[0] = L'\0';
        read_values(key, access, &entry, c);
        if (kind == COMTRACE_COM_REGISTRY_CLSID) {
            read_app_id_metadata(access, &entry, c);
        }
        RegCloseKey(key);
        if (!append_entry(c, &entry)) { RegCloseKey(root); return; }
    }
    RegCloseKey(root);
}

void comtrace_com_registry_catalog_init(COMTRACE_COM_REGISTRY_CATALOG *catalog)
{
    if (catalog != NULL) ZeroMemory(catalog, sizeof(*catalog));
}

void comtrace_com_registry_catalog_destroy(COMTRACE_COM_REGISTRY_CATALOG *catalog)
{
    if (catalog == NULL) return;
    if (catalog->entries != NULL) HeapFree(GetProcessHeap(), 0U, catalog->entries);
    ZeroMemory(catalog, sizeof(*catalog));
}

COMTRACE_COM_REGISTRY_STATUS comtrace_com_registry_catalog_scan(COMTRACE_COM_REGISTRY_CATALOG *catalog, ULONG views)
{
    static const struct { HKEY root; COMTRACE_COM_REGISTRY_HIVE id; } hives[] = {
        {HKEY_CURRENT_USER, COMTRACE_COM_REGISTRY_HKCU},
        {HKEY_LOCAL_MACHINE, COMTRACE_COM_REGISTRY_HKLM}
    };
    static const wchar_t *const paths[] = {
        L"Software\\Classes\\CLSID", L"Software\\Classes\\Interface"
    };
    static const COMTRACE_COM_REGISTRY_KIND kinds[] = {
        COMTRACE_COM_REGISTRY_CLSID, COMTRACE_COM_REGISTRY_IID
    };
    static const ULONG registry_views[] = {COMTRACE_COM_REGISTRY_VIEW_32, COMTRACE_COM_REGISTRY_VIEW_64};
    size_t h, p, v;
    if (catalog == NULL || (views & COMTRACE_COM_REGISTRY_VIEW_BOTH) == 0U ||
        (views & ~COMTRACE_COM_REGISTRY_VIEW_BOTH) != 0U ||
        catalog->entries != NULL || catalog->count != 0U || catalog->capacity != 0U)
        return COMTRACE_COM_REGISTRY_INVALID_ARGUMENT;
    for (h = 0U; h < ARRAY_COUNT(hives); ++h)
        for (v = 0U; v < ARRAY_COUNT(registry_views); ++v) {
            if ((views & registry_views[v]) == 0U) continue;
            for (p = 0U; p < ARRAY_COUNT(paths); ++p) {
                scan_root(catalog, hives[h].root, hives[h].id, registry_views[v], kinds[p], paths[p]);
                if (catalog->allocation_failed) return COMTRACE_COM_REGISTRY_ALLOCATION_FAILED;
            }
        }
    return catalog->registry_errors == 0U && catalog->truncated_values == 0U
        ? COMTRACE_COM_REGISTRY_SUCCESS : COMTRACE_COM_REGISTRY_PARTIAL;
}

const COMTRACE_COM_REGISTRY_ENTRY *comtrace_com_registry_catalog_get(const COMTRACE_COM_REGISTRY_CATALOG *catalog, size_t index)
{
    return catalog == NULL || index >= catalog->count ? NULL : &catalog->entries[index];
}

static const wchar_t *kind_name(COMTRACE_COM_REGISTRY_KIND kind) { return kind == COMTRACE_COM_REGISTRY_CLSID ? L"clsid" : L"iid"; }
static const wchar_t *hive_name(COMTRACE_COM_REGISTRY_HIVE hive) { return hive == COMTRACE_COM_REGISTRY_HKCU ? L"HKCU" : L"HKLM"; }

static void json_string(const wchar_t *value)
{
    static const wchar_t hex[] = L"0123456789ABCDEF";
    wchar_t escaped[6148];
    const wchar_t *cursor = value == NULL ? L"" : value;
    size_t used = 0U;

    escaped[used++] = L'"';
    while (*cursor != L'\0') {
        unsigned int code = (unsigned int)*cursor++;
        if (code == (unsigned int)L'"' || code == (unsigned int)L'\\') {
            escaped[used++] = L'\\';
            escaped[used++] = (wchar_t)code;
        } else if (code < 0x20U || code > 0x7eU) {
            escaped[used++] = L'\\';
            escaped[used++] = L'u';
            escaped[used++] = hex[(code >> 12U) & 0x0fU];
            escaped[used++] = hex[(code >> 8U) & 0x0fU];
            escaped[used++] = hex[(code >> 4U) & 0x0fU];
            escaped[used++] = hex[code & 0x0fU];
        } else {
            escaped[used++] = (wchar_t)code;
        }
    }
    escaped[used++] = L'"';
    escaped[used] = L'\0';
    fputws(escaped, stdout);
}

static void json_field(
    const wchar_t *name, const wchar_t *value,
    DWORD present_fields, DWORD bit, int *first)
{
    if ((present_fields & bit) == 0U) return;
    if (!*first) wprintf(L",");
    *first = 0;
    json_string(name);
    wprintf(L":");
    json_string(value);
}

void comtrace_com_registry_catalog_write_json(const COMTRACE_COM_REGISTRY_CATALOG *c)
{
    size_t i;
    if (c == NULL) return;
    wprintf(L"{\"schema_id\":\"comtrace.com_registry\",\"schema_version\":1,\"partial\":%ls,\"registry_errors\":%lu,\"truncated_values\":%lu,\"roots_scanned\":%lu,\"roots_missing\":%lu,\"entries\":[",
        c->registry_errors == 0U && c->truncated_values == 0U ? L"false" : L"true",
        (unsigned long)c->registry_errors, (unsigned long)c->truncated_values,
        (unsigned long)c->roots_scanned, (unsigned long)c->roots_missing);
    for (i = 0U; i < c->count; ++i) {
        const COMTRACE_COM_REGISTRY_ENTRY *e = &c->entries[i];
        int first = 1;
        if (i != 0U) wprintf(L",");
        wprintf(L"{\"kind\":"); json_string(kind_name(e->kind));
        wprintf(L",\"hive\":"); json_string(hive_name(e->hive));
        wprintf(L",\"view\":%lu,\"identifier\":", (unsigned long)(e->registry_view == COMTRACE_COM_REGISTRY_VIEW_32 ? 32UL : 64UL));
        json_string(e->key_name);
        wprintf(L",\"fields\":{");
        json_field(L"display_name", e->display_name, e->present_fields, 1UL << 0, &first);
        json_field(L"prog_id", e->prog_id, e->present_fields, 1UL << 1, &first);
        json_field(L"version_independent_prog_id", e->version_independent_prog_id, e->present_fields, 1UL << 2, &first);
        json_field(L"app_id", e->app_id, e->present_fields, 1UL << 3, &first);
        json_field(L"inproc_server32", e->inproc_server32, e->present_fields, 1UL << 4, &first);
        json_field(L"inproc_server", e->inproc_server, e->present_fields, 1UL << 5, &first);
        json_field(L"inproc_handler32", e->inproc_handler32, e->present_fields, 1UL << 15, &first);
        json_field(L"inproc_handler", e->inproc_handler, e->present_fields, 1UL << 16, &first);
        json_field(L"local_server32", e->local_server32, e->present_fields, 1UL << 6, &first);
        json_field(L"server_executable", e->server_executable, e->present_fields, 1UL << 25, &first);
        json_field(L"local_service", e->local_service, e->present_fields, 1UL << 7, &first);
        json_field(L"treat_as", e->treat_as, e->present_fields, 1UL << 17, &first);
        json_field(L"auto_treat_as", e->auto_treat_as, e->present_fields, 1UL << 18, &first);
        json_field(L"threading_model", e->threading_model, e->present_fields, 1UL << 8, &first);
        json_field(L"type_lib", e->type_lib, e->present_fields, 1UL << 9, &first);
        json_field(L"type_lib_version", e->type_lib_version, e->present_fields, 1UL << 10, &first);
        json_field(L"proxy_stub_clsid32", e->proxy_stub_clsid32, e->present_fields, 1UL << 11, &first);
        json_field(L"proxy_stub_clsid", e->proxy_stub_clsid, e->present_fields, 1UL << 12, &first);
        json_field(L"num_methods", e->num_methods, e->present_fields, 1UL << 13, &first);
        json_field(L"base_interface", e->base_interface, e->present_fields, 1UL << 14, &first);
        json_field(L"app_id_display_name", e->app_id_display_name, e->present_fields, 1UL << 19, &first);
        json_field(L"app_id_local_service", e->app_id_local_service, e->present_fields, 1UL << 20, &first);
        json_field(L"app_id_dll_surrogate", e->app_id_dll_surrogate, e->present_fields, 1UL << 21, &first);
        json_field(L"app_id_dll_surrogate_executable", e->app_id_dll_surrogate_executable, e->present_fields, 1UL << 22, &first);
        json_field(L"app_id_run_as", e->app_id_run_as, e->present_fields, 1UL << 23, &first);
        json_field(L"app_id_remote_server_name", e->app_id_remote_server_name, e->present_fields, 1UL << 24, &first);
        json_field(L"app_id_source_hive", e->app_id_source_hive, e->present_fields, 1UL << 26, &first);
        json_field(L"app_id_source_path", e->app_id_source_path, e->present_fields, 1UL << 27, &first);
        json_field(L"source_path", e->source_path, 1UL, 1UL, &first);
        wprintf(L"},\"present_fields\":%lu,\"expandable_fields\":%lu,\"truncated_fields\":%lu}", (unsigned long)e->present_fields, (unsigned long)e->expandable_fields, (unsigned long)e->truncated_fields);
    }
    wprintf(L"]}\n");
}

void comtrace_com_registry_catalog_write_text(const COMTRACE_COM_REGISTRY_CATALOG *c)
{
    size_t i;
    if (c == NULL) return;
    wprintf(L"COM registry catalog\nEntries: %zu\nRoots scanned: %lu\nMissing roots: %lu\nRegistry errors: %lu\nTruncated values: %lu\n",
        c->count, (unsigned long)c->roots_scanned, (unsigned long)c->roots_missing,
        (unsigned long)c->registry_errors, (unsigned long)c->truncated_values);
    for (i = 0U; i < c->count; ++i) {
        const COMTRACE_COM_REGISTRY_ENTRY *e = &c->entries[i];
        wprintf(L"\n[%ls] %ls %ls view=%lu\n", kind_name(e->kind), e->key_name,
            hive_name(e->hive), (unsigned long)(e->registry_view == COMTRACE_COM_REGISTRY_VIEW_32 ? 32UL : 64UL));
#define PRINT_FIELD(label, field) if (e->field[0] != L'\0') wprintf(L"  " label L"=%ls\n", e->field)
        PRINT_FIELD(L"name", display_name);
        PRINT_FIELD(L"prog_id", prog_id);
        PRINT_FIELD(L"version_independent_prog_id", version_independent_prog_id);
        PRINT_FIELD(L"app_id", app_id);
        PRINT_FIELD(L"inproc_server32", inproc_server32);
        PRINT_FIELD(L"inproc_server", inproc_server);
        PRINT_FIELD(L"inproc_handler32", inproc_handler32);
        PRINT_FIELD(L"inproc_handler", inproc_handler);
        PRINT_FIELD(L"local_server32", local_server32);
        PRINT_FIELD(L"server_executable", server_executable);
        PRINT_FIELD(L"local_service", local_service);
        PRINT_FIELD(L"treat_as", treat_as);
        PRINT_FIELD(L"auto_treat_as", auto_treat_as);
        PRINT_FIELD(L"threading_model", threading_model);
        PRINT_FIELD(L"type_lib", type_lib);
        PRINT_FIELD(L"type_lib_version", type_lib_version);
        PRINT_FIELD(L"proxy_stub_clsid32", proxy_stub_clsid32);
        PRINT_FIELD(L"proxy_stub_clsid", proxy_stub_clsid);
        PRINT_FIELD(L"num_methods", num_methods);
        PRINT_FIELD(L"base_interface", base_interface);
        PRINT_FIELD(L"app_id_display_name", app_id_display_name);
        PRINT_FIELD(L"app_id_local_service", app_id_local_service);
        PRINT_FIELD(L"app_id_dll_surrogate", app_id_dll_surrogate);
        PRINT_FIELD(L"app_id_dll_surrogate_executable", app_id_dll_surrogate_executable);
        PRINT_FIELD(L"app_id_run_as", app_id_run_as);
        PRINT_FIELD(L"app_id_remote_server_name", app_id_remote_server_name);
        PRINT_FIELD(L"app_id_source_hive", app_id_source_hive);
        PRINT_FIELD(L"app_id_source_path", app_id_source_path);
#undef PRINT_FIELD
        wprintf(L"  present_fields=0x%08lX\n", (unsigned long)e->present_fields);
        if (e->expandable_fields != 0U) wprintf(L"  expandable_fields=0x%08lX\n", (unsigned long)e->expandable_fields);
        if (e->truncated_fields != 0U) wprintf(L"  truncated_fields=0x%08lX\n", (unsigned long)e->truncated_fields);
    }
}
