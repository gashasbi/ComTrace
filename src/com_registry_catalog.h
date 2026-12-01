#ifndef COMTRACE_COM_REGISTRY_CATALOG_H
#define COMTRACE_COM_REGISTRY_CATALOG_H
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stddef.h>
#define COMTRACE_COM_REGISTRY_VIEW_32 0x01U
#define COMTRACE_COM_REGISTRY_VIEW_64 0x02U
#define COMTRACE_COM_REGISTRY_VIEW_BOTH 0x03U
typedef enum { COMTRACE_COM_REGISTRY_CLSID = 1, COMTRACE_COM_REGISTRY_IID = 2 } COMTRACE_COM_REGISTRY_KIND;
typedef enum { COMTRACE_COM_REGISTRY_HKCU = 1, COMTRACE_COM_REGISTRY_HKLM = 2 } COMTRACE_COM_REGISTRY_HIVE;
typedef enum { COMTRACE_COM_REGISTRY_SUCCESS = 0, COMTRACE_COM_REGISTRY_PARTIAL, COMTRACE_COM_REGISTRY_INVALID_ARGUMENT, COMTRACE_COM_REGISTRY_ALLOCATION_FAILED } COMTRACE_COM_REGISTRY_STATUS;
typedef struct {
    COMTRACE_COM_REGISTRY_KIND kind;
    COMTRACE_COM_REGISTRY_HIVE hive;
    ULONG registry_view;
    GUID identifier;
    wchar_t key_name[64];
    wchar_t display_name[256];
    wchar_t prog_id[256];
    wchar_t version_independent_prog_id[256];
    wchar_t app_id[64];
    wchar_t inproc_server32[1024];
    wchar_t inproc_server[1024];
    wchar_t inproc_handler32[1024];
    wchar_t inproc_handler[1024];
    wchar_t local_server32[1024];
    wchar_t server_executable[1024];
    wchar_t local_service[256];
    wchar_t treat_as[64];
    wchar_t auto_treat_as[64];
    wchar_t threading_model[64];
    wchar_t type_lib[64];
    wchar_t type_lib_version[64];
    wchar_t proxy_stub_clsid32[64];
    wchar_t proxy_stub_clsid[64];
    wchar_t num_methods[32];
    wchar_t base_interface[64];
    wchar_t app_id_display_name[256];
    wchar_t app_id_local_service[256];
    wchar_t app_id_dll_surrogate[512];
    wchar_t app_id_dll_surrogate_executable[512];
    wchar_t app_id_run_as[256];
    wchar_t app_id_remote_server_name[256];
    wchar_t app_id_source_hive[8];
    wchar_t app_id_source_path[192];
    wchar_t source_path[512];
    DWORD present_fields;
    DWORD expandable_fields;
    DWORD truncated_fields;
} COMTRACE_COM_REGISTRY_ENTRY;
typedef struct {
    COMTRACE_COM_REGISTRY_ENTRY *entries;
    size_t count;
    size_t capacity;
    DWORD registry_errors;
    DWORD truncated_values;
    DWORD roots_scanned;
    DWORD roots_missing;
    BOOL allocation_failed;
} COMTRACE_COM_REGISTRY_CATALOG;
void comtrace_com_registry_catalog_init(COMTRACE_COM_REGISTRY_CATALOG *catalog);
void comtrace_com_registry_catalog_destroy(COMTRACE_COM_REGISTRY_CATALOG *catalog);
COMTRACE_COM_REGISTRY_STATUS comtrace_com_registry_catalog_scan(COMTRACE_COM_REGISTRY_CATALOG *catalog, ULONG registry_views);
const COMTRACE_COM_REGISTRY_ENTRY *comtrace_com_registry_catalog_get(const COMTRACE_COM_REGISTRY_CATALOG *catalog, size_t index);
void comtrace_com_registry_catalog_write_text(const COMTRACE_COM_REGISTRY_CATALOG *catalog);
void comtrace_com_registry_catalog_write_json(const COMTRACE_COM_REGISTRY_CATALOG *catalog);
#endif
