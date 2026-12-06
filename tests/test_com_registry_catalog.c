#include "com_registry_catalog.h"
#include <objbase.h>

#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#define ARRAY_COUNT(a) (sizeof(a) / sizeof((a)[0]))

static REGSAM view_access(ULONG view)
{
    return view == COMTRACE_COM_REGISTRY_VIEW_32 ? KEY_WOW64_32KEY : KEY_WOW64_64KEY;
}

static int create_key(HKEY parent, const wchar_t *path, ULONG view, HKEY *key)
{
    return RegCreateKeyExW(parent, path, 0U, NULL, REG_OPTION_NON_VOLATILE,
        KEY_READ | KEY_WRITE | view_access(view), NULL, key, NULL) == ERROR_SUCCESS;
}

static int set_string_type(HKEY key, const wchar_t *name, const wchar_t *value, DWORD type)
{
    size_t length = wcslen(value) + 1U;
    if (length > MAXDWORD / sizeof(wchar_t)) return 0;
    return RegSetValueExW(key, name, 0U, type, (const BYTE *)value,
        (DWORD)(length * sizeof(wchar_t))) == ERROR_SUCCESS;
}

static int set_string(HKEY key, const wchar_t *name, const wchar_t *value)
{
    return set_string_type(key, name, value, REG_SZ);
}

static int set_expandable_string(HKEY key, const wchar_t *name, const wchar_t *value)
{
    return set_string_type(key, name, value, REG_EXPAND_SZ);
}

static int set_expandable_subkey(
    HKEY parent, const wchar_t *name, ULONG view,
    const wchar_t *default_value, const wchar_t *value_name,
    const wchar_t *value)
{
    HKEY key = NULL;
    int success;
    if (!create_key(parent, name, view, &key)) return 0;
    success = set_expandable_string(key, L"", default_value);
    if (success && value_name != NULL) success = set_string(key, value_name, value);
    RegCloseKey(key);
    return success;
}

static int set_subkey(
    HKEY parent, const wchar_t *name, ULONG view,
    const wchar_t *default_value, const wchar_t *value_name,
    const wchar_t *value)
{
    HKEY key = NULL;
    int success;
    if (!create_key(parent, name, view, &key)) return 0;
    success = set_string(key, L"", default_value);
    if (success && value_name != NULL) success = set_string(key, value_name, value);
    RegCloseKey(key);
    return success;
}

static int create_guid_text(GUID *guid, wchar_t *text, size_t capacity)
{
    return SUCCEEDED(CoCreateGuid(guid)) &&
        StringFromGUID2(guid, text, (int)capacity) != 0;
}

static int create_fixture(
    ULONG view, const wchar_t *clsid, const wchar_t *iid,
    const wchar_t *appid, const wchar_t *typelib, const wchar_t *proxy)
{
    HKEY class_key = NULL;
    HKEY interface_key = NULL;
    HKEY appid_key = NULL;
    wchar_t path[256];
    wchar_t long_display_name[263];
    size_t display_index;
    int success = 0;

    for (display_index = 0U; display_index < ARRAY_COUNT(long_display_name) - 1U; ++display_index)
        long_display_name[display_index] = L'X';
    long_display_name[ARRAY_COUNT(long_display_name) - 1U] = L'\0';

    if (swprintf(path, ARRAY_COUNT(path), L"Software\\Classes\\CLSID\\%ls", clsid) < 0 ||
        !create_key(HKEY_CURRENT_USER, path, view, &class_key)) goto cleanup;
    if (!set_string(class_key, L"", L"ComTrace COM Registry Fixture") ||
        !set_string(class_key, L"AppID", appid)) goto cleanup;
    if (!set_subkey(class_key, L"ProgID", view, L"ComTrace.RegistryFixture.1", NULL, NULL) ||
        !set_subkey(class_key, L"VersionIndependentProgID", view, L"ComTrace.RegistryFixture", NULL, NULL) ||
        !set_expandable_subkey(class_key, L"InprocServer32", view, L"%SystemRoot%\\ComTraceFixture.dll", L"ThreadingModel", L"Both") ||
        !set_subkey(class_key, L"LocalServer32", view, L"\"C:\\ComTraceFixture.exe\" -Embedding",
            L"ServerExecutable", L"C:\\ComTraceFixture.exe")) goto cleanup;

    if (!create_key(HKEY_CURRENT_USER, L"Software\\Classes\\AppID", view, &appid_key) ||
        !set_subkey(appid_key, appid, view, L"ComTrace Fixture App", L"DllSurrogate", L"")) goto cleanup;
    {
        HKEY appid_entry = NULL;
        if (RegOpenKeyExW(appid_key, appid, 0U, KEY_READ | KEY_WRITE | view_access(view), &appid_entry) != ERROR_SUCCESS) {
            goto cleanup;
        }
        if (!set_string(appid_entry, L"RunAs", L"Interactive User")) {
            RegCloseKey(appid_entry);
            goto cleanup;
        }
        RegCloseKey(appid_entry);
    }

    if (swprintf(path, ARRAY_COUNT(path), L"Software\\Classes\\Interface\\%ls", iid) < 0 ||
        !create_key(HKEY_CURRENT_USER, path, view, &interface_key)) goto cleanup;
    if (!set_string(interface_key, L"", long_display_name) ||
        !set_subkey(interface_key, L"TypeLib", view, typelib, L"Version", L"1.0") ||
        !set_subkey(interface_key, L"ProxyStubClsid32", view, proxy, NULL, NULL) ||
        !set_subkey(interface_key, L"NumMethods", view, L"7", NULL, NULL) ||
        !set_subkey(interface_key, L"BaseInterface", view,
            L"{00000000-0000-0000-C000-000000000046}", NULL, NULL)) goto cleanup;

    success = 1;

cleanup:
    if (class_key != NULL) RegCloseKey(class_key);
    if (interface_key != NULL) RegCloseKey(interface_key);
    if (appid_key != NULL) RegCloseKey(appid_key);
    return success;
}

static int remove_tree(HKEY root, const wchar_t *path)
{
    LONG result = RegDeleteTreeW(root, path);
    return result == ERROR_SUCCESS || result == ERROR_FILE_NOT_FOUND || result == ERROR_PATH_NOT_FOUND;
}

static int remove_fixture(
    ULONG view, const wchar_t *clsid, const wchar_t *iid, const wchar_t *appid)
{
    HKEY classes = NULL;
    wchar_t path[256];
    LONG result;
    int success = 1;
    result = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Classes", 0U,
        KEY_READ | KEY_WRITE | DELETE | view_access(view), &classes);
    if (result == ERROR_FILE_NOT_FOUND || result == ERROR_PATH_NOT_FOUND) return 1;
    if (result != ERROR_SUCCESS) return 0;
    if (swprintf(path, ARRAY_COUNT(path), L"CLSID\\%ls", clsid) < 0 ||
        !remove_tree(classes, path)) success = 0;
    if (swprintf(path, ARRAY_COUNT(path), L"Interface\\%ls", iid) < 0 ||
        !remove_tree(classes, path)) success = 0;
    if (swprintf(path, ARRAY_COUNT(path), L"AppID\\%ls", appid) < 0 ||
        !remove_tree(classes, path)) success = 0;
    RegCloseKey(classes);
    return success;
}

static const COMTRACE_COM_REGISTRY_ENTRY *find_entry(
    const COMTRACE_COM_REGISTRY_CATALOG *catalog,
    COMTRACE_COM_REGISTRY_KIND kind, const wchar_t *identifier)
{
    size_t i;
    for (i = 0U; i < catalog->count; ++i) {
        const COMTRACE_COM_REGISTRY_ENTRY *entry = &catalog->entries[i];
        if (entry->kind == kind && wcscmp(entry->key_name, identifier) == 0 &&
            entry->hive == COMTRACE_COM_REGISTRY_HKCU) return entry;
    }
    return NULL;
}

static int verify_view(
    ULONG view, const wchar_t *clsid, const wchar_t *iid,
    const wchar_t *appid, const wchar_t *typelib, const wchar_t *proxy)
{
    COMTRACE_COM_REGISTRY_CATALOG catalog;
    COMTRACE_COM_REGISTRY_STATUS status;
    const COMTRACE_COM_REGISTRY_ENTRY *class_entry;
    const COMTRACE_COM_REGISTRY_ENTRY *interface_entry;
    const DWORD class_required = (1UL << 0) | (1UL << 1) | (1UL << 2) |
        (1UL << 3) | (1UL << 4) | (1UL << 6) | (1UL << 8) |
        (1UL << 19) | (1UL << 21) | (1UL << 23) | (1UL << 25) |
        (1UL << 26) | (1UL << 27);
    const DWORD interface_required = (1UL << 0) | (1UL << 9) |
        (1UL << 10) | (1UL << 11) | (1UL << 13) | (1UL << 14);
    int valid;

    comtrace_com_registry_catalog_init(&catalog);
    status = comtrace_com_registry_catalog_scan(&catalog, view);
    if (status != COMTRACE_COM_REGISTRY_SUCCESS && status != COMTRACE_COM_REGISTRY_PARTIAL) {
        comtrace_com_registry_catalog_destroy(&catalog);
        return 0;
    }

    class_entry = find_entry(&catalog, COMTRACE_COM_REGISTRY_CLSID, clsid);
    interface_entry = find_entry(&catalog, COMTRACE_COM_REGISTRY_IID, iid);
    valid = class_entry != NULL && interface_entry != NULL;
    if (valid) {
        valid = class_entry->registry_view == view &&
            (class_entry->present_fields & class_required) == class_required &&
            (class_entry->expandable_fields & (1UL << 4)) != 0U &&
            wcscmp(class_entry->prog_id, L"ComTrace.RegistryFixture.1") == 0 &&
            wcscmp(class_entry->version_independent_prog_id, L"ComTrace.RegistryFixture") == 0 &&
            wcscmp(class_entry->app_id, appid) == 0 &&
            wcscmp(class_entry->inproc_server32, L"%SystemRoot%\\ComTraceFixture.dll") == 0 &&
            wcscmp(class_entry->threading_model, L"Both") == 0 &&
            wcscmp(class_entry->local_server32, L"\"C:\\ComTraceFixture.exe\" -Embedding") == 0 &&
            wcscmp(class_entry->server_executable, L"C:\\ComTraceFixture.exe") == 0 &&
            wcscmp(class_entry->app_id_display_name, L"ComTrace Fixture App") == 0 &&
            class_entry->app_id_dll_surrogate[0] == L'\0' &&
            wcscmp(class_entry->app_id_run_as, L"Interactive User") == 0 &&
            wcscmp(class_entry->app_id_source_hive, L"HKCU") == 0 &&
            wcsstr(class_entry->app_id_source_path, appid) != NULL &&
            interface_entry->registry_view == view &&
            (interface_entry->present_fields & interface_required) == interface_required &&
            wcslen(interface_entry->display_name) == 262U &&
            interface_entry->display_name[261] == L'X' &&
            wcscmp(interface_entry->type_lib, typelib) == 0 &&
            wcscmp(interface_entry->type_lib_version, L"1.0") == 0 &&
            wcscmp(interface_entry->proxy_stub_clsid32, proxy) == 0 &&
            wcscmp(interface_entry->num_methods, L"7") == 0 &&
            wcscmp(interface_entry->base_interface, L"{00000000-0000-0000-C000-000000000046}") == 0;
    }

    comtrace_com_registry_catalog_destroy(&catalog);
    return valid;
}

int wmain(void)
{
    GUID clsid_guid, iid_guid, appid_guid, typelib_guid, proxy_guid;
    wchar_t clsid[64], iid[64], appid[64], typelib[64], proxy[64];
    const ULONG views[] = {COMTRACE_COM_REGISTRY_VIEW_32, COMTRACE_COM_REGISTRY_VIEW_64};
    size_t i;
    int success = 0;

    if (!create_guid_text(&clsid_guid, clsid, ARRAY_COUNT(clsid)) ||
        !create_guid_text(&iid_guid, iid, ARRAY_COUNT(iid)) ||
        !create_guid_text(&appid_guid, appid, ARRAY_COUNT(appid)) ||
        !create_guid_text(&typelib_guid, typelib, ARRAY_COUNT(typelib)) ||
        !create_guid_text(&proxy_guid, proxy, ARRAY_COUNT(proxy))) {
        fwprintf(stderr, L"Could not create registry fixture identifiers.\n");
        return EXIT_FAILURE;
    }

    if (comtrace_com_registry_catalog_scan(NULL, COMTRACE_COM_REGISTRY_VIEW_BOTH) !=
        COMTRACE_COM_REGISTRY_INVALID_ARGUMENT) return EXIT_FAILURE;

    for (i = 0U; i < ARRAY_COUNT(views); ++i) {
        if (!create_fixture(views[i], clsid, iid, appid, typelib, proxy)) goto cleanup;
    }
    for (i = 0U; i < ARRAY_COUNT(views); ++i) {
        if (!verify_view(views[i], clsid, iid, appid, typelib, proxy)) goto cleanup;
    }

    success = 1;

cleanup:
    for (i = 0U; i < ARRAY_COUNT(views); ++i) {
        if (!remove_fixture(views[i], clsid, iid, appid)) success = 0;
    }
    if (!success) {
        fwprintf(stderr, L"COM registry catalog fixture validation failed.\n");
        return EXIT_FAILURE;
    }
    wprintf(L"COM registry catalog tests: PASS\n");
    return EXIT_SUCCESS;
}
