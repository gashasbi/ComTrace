#include "pe_inspect.h"
#include "analysis_adapters.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    uint32_t attributes;
    uint32_t name;
    uint32_t module_handle;
    uint32_t import_address_table;
    uint32_t import_name_table;
    uint32_t bound_import_address_table;
    uint32_t unload_import_address_table;
    uint32_t timestamp;
} TEST_DELAY_IMPORT_DESCRIPTOR;

static int test_pe64(void)
{
    unsigned char bytes[1024] = { 0 };
    IMAGE_DOS_HEADER dos;
    IMAGE_FILE_HEADER file_header;
    IMAGE_OPTIONAL_HEADER64 optional;
    IMAGE_SECTION_HEADER section;
    DWORD signature = IMAGE_NT_SIGNATURE;
    COMTRACE_PE_IMAGE image;
    size_t nt = 0x80U;
    size_t file_header_offset = nt + sizeof(signature);
    size_t optional_offset = file_header_offset + sizeof(file_header);
    size_t section_offset = optional_offset + sizeof(optional);
    COMTRACE_PE_STATUS status;

    memset(&dos, 0, sizeof(dos));
    dos.e_magic = IMAGE_DOS_SIGNATURE;
    dos.e_lfanew = (LONG)nt;
    memcpy(bytes, &dos, sizeof(dos));
    memset(&file_header, 0, sizeof(file_header));
    file_header.Machine = IMAGE_FILE_MACHINE_AMD64;
    file_header.NumberOfSections = 1U;
    file_header.SizeOfOptionalHeader = sizeof(optional);
    file_header.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE;
    memcpy(bytes + nt, &signature, sizeof(signature));
    memcpy(bytes + file_header_offset, &file_header, sizeof(file_header));

    memset(&optional, 0, sizeof(optional));
    optional.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    optional.ImageBase = 0x140000000ULL;
    optional.AddressOfEntryPoint = 0x1010U;
    optional.SizeOfImage = 0x2000U;
    optional.SizeOfHeaders = 0x200U;
    optional.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    memcpy(bytes + optional_offset, &optional, sizeof(optional));

    memset(&section, 0, sizeof(section));
    memcpy(section.Name, ".text", 5U);
    section.Misc.VirtualSize = 0x200U;
    section.VirtualAddress = 0x1000U;
    section.SizeOfRawData = 0x200U;
    section.PointerToRawData = 0x200U;
    section.Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE;
    memcpy(bytes + section_offset, &section, sizeof(section));


    status = comtrace_pe_inspect_buffer(bytes, sizeof(bytes), &image);
    if (status != COMTRACE_PE_SUCCESS || !image.is_64_bit ||
        image.machine != IMAGE_FILE_MACHINE_AMD64 ||
        strcmp(image.architecture, "x64") != 0 ||
        image.image_base != 0x140000000ULL ||
        image.section_count_owned != 1U || image.import_count != 0U) {
        comtrace_pe_image_destroy(&image);
        return 0;
    }
    comtrace_pe_image_destroy(&image);
    return 1;
}

static int test_invalid_images(void)
{
    unsigned char bytes[sizeof(IMAGE_DOS_HEADER)] = { 0 };
    IMAGE_DOS_HEADER dos;
    COMTRACE_PE_IMAGE image;
    COMTRACE_PE_STATUS status;

    status = comtrace_pe_inspect_buffer(bytes, sizeof(bytes), &image);
    if (status != COMTRACE_PE_INVALID_IMAGE) return 0;

    memset(&dos, 0, sizeof(dos));
    dos.e_magic = IMAGE_DOS_SIGNATURE;
    dos.e_lfanew = 0x7fffffffL;
    memcpy(bytes, &dos, sizeof(dos));
    status = comtrace_pe_inspect_buffer(bytes, sizeof(bytes), &image);
    if (status != COMTRACE_PE_INVALID_IMAGE) return 0;

    status = comtrace_pe_inspect_buffer(bytes, sizeof(dos) - 1U, &image);
    return status == COMTRACE_PE_INVALID_ARGUMENT;
}

int main(void)
{
    unsigned char bytes[1024] = { 0 };
    IMAGE_DOS_HEADER dos;
    IMAGE_FILE_HEADER file_header;
    IMAGE_OPTIONAL_HEADER32 optional;
    IMAGE_SECTION_HEADER section;
    IMAGE_IMPORT_DESCRIPTOR descriptor;
    uint32_t thunk[2] = { 0x1080U, 0U };
    uint16_t hint = 0U;
    DWORD signature = IMAGE_NT_SIGNATURE;
    COMTRACE_PE_IMAGE image;
    COMTRACE_PE_STATUS status;
    size_t nt = 0x80U;
    size_t file_header_offset = nt + sizeof(signature);
    size_t optional_offset = file_header_offset + sizeof(file_header);
    size_t section_offset = optional_offset + sizeof(optional);

    memset(&dos, 0, sizeof(dos));
    dos.e_magic = IMAGE_DOS_SIGNATURE;
    dos.e_lfanew = (LONG)nt;
    memcpy(bytes, &dos, sizeof(dos));
    memset(&file_header, 0, sizeof(file_header));
    file_header.Machine = IMAGE_FILE_MACHINE_I386;
    file_header.NumberOfSections = 1U;
    file_header.SizeOfOptionalHeader = sizeof(optional);
    file_header.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE;
    memcpy(bytes + nt, &signature, sizeof(signature));
    memcpy(bytes + file_header_offset, &file_header, sizeof(file_header));

    memset(&optional, 0, sizeof(optional));
    optional.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    optional.ImageBase = 0x400000U;
    optional.AddressOfEntryPoint = 0x1010U;
    optional.SizeOfImage = 0x2000U;
    optional.SizeOfHeaders = 0x200U;
    optional.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = 0x1000U;
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = sizeof(IMAGE_IMPORT_DESCRIPTOR) * 2U;
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress = 0x10A0U;
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].Size = sizeof(TEST_DELAY_IMPORT_DESCRIPTOR) * 2U;
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x1120U;
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = 0x80U;
    memcpy(bytes + optional_offset, &optional, sizeof(optional));

    memset(&section, 0, sizeof(section));
    memcpy(section.Name, ".rdata", 6U);
    section.Misc.VirtualSize = 0x200U;
    section.VirtualAddress = 0x1000U;
    section.SizeOfRawData = 0x200U;
    section.PointerToRawData = 0x200U;
    section.Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    memcpy(bytes + section_offset, &section, sizeof(section));

    memset(&descriptor, 0, sizeof(descriptor));
    descriptor.OriginalFirstThunk = 0x1040U;
    descriptor.Name = 0x1030U;
    descriptor.FirstThunk = 0x1060U;
    memcpy(bytes + 0x200U, &descriptor, sizeof(descriptor));
    memcpy(bytes + 0x230U, "KERNEL32.dll", sizeof("KERNEL32.dll"));
    memcpy(bytes + 0x240U, thunk, sizeof(thunk));
    memcpy(bytes + 0x280U, &hint, sizeof(hint));
    memcpy(bytes + 0x282U, "CreateFileW", sizeof("CreateFileW"));
    {
        TEST_DELAY_IMPORT_DESCRIPTOR delay;
        uint32_t delay_thunk[2] = { 0x1100U, 0U };
        memset(&delay, 0, sizeof(delay));
        delay.attributes = 1U;
        delay.name = 0x10E8U;
        delay.import_address_table = 0x10F0U;
        delay.import_name_table = 0x10E0U;
        memcpy(bytes + 0x2A0U, &delay, sizeof(delay));
        memcpy(bytes + 0x2E8U, "USER32.dll", sizeof("USER32.dll"));
        memcpy(bytes + 0x2E0U, delay_thunk, sizeof(delay_thunk));
        memcpy(bytes + 0x300U, &hint, sizeof(hint));
        memcpy(bytes + 0x302U, "MessageBoxW", sizeof("MessageBoxW"));
    }

    {
        IMAGE_EXPORT_DIRECTORY export_directory;
        uint32_t functions[2] = { 0x11B0U, 0x1190U };
        uint32_t names[1] = { 0x1178U };
        uint16_t ordinals[1] = { 0U };
        memset(&export_directory, 0, sizeof(export_directory));
        export_directory.Base = 1U;
        export_directory.NumberOfFunctions = 2U;
        export_directory.NumberOfNames = 1U;
        export_directory.AddressOfFunctions = 0x1160U;
        export_directory.AddressOfNames = 0x1168U;
        export_directory.AddressOfNameOrdinals = 0x116CU;
        memcpy(bytes + 0x320U, &export_directory, sizeof(export_directory));
        memcpy(bytes + 0x360U, functions, sizeof(functions));
        memcpy(bytes + 0x368U, names, sizeof(names));
        memcpy(bytes + 0x36CU, ordinals, sizeof(ordinals));
        memcpy(bytes + 0x378U, "CoCreateInstance", sizeof("CoCreateInstance"));
        memcpy(bytes + 0x390U, "OLE32.CoCreateInstance", sizeof("OLE32.CoCreateInstance"));
    }


    status = comtrace_pe_inspect_buffer(bytes, sizeof(bytes), &image);
    if (status != COMTRACE_PE_SUCCESS || image.machine != IMAGE_FILE_MACHINE_I386 ||
        strcmp(image.architecture, "x86") != 0 || image.section_count_owned != 1U ||
        image.import_count != 2U || strcmp(image.imports[0].module_name, "KERNEL32.dll") != 0 ||
        strcmp(image.imports[0].symbol_name, "CreateFileW") != 0 ||
        strcmp(image.imports[1].module_name, "USER32.dll") != 0 ||
        !image.imports[1].is_delay_import || strcmp(image.imports[1].symbol_name, "MessageBoxW") != 0 ||
        image.export_count != 2U || image.exports[0].name == NULL ||
        strcmp(image.exports[0].name, "CoCreateInstance") != 0 ||
        image.exports[0].forwarder != NULL || image.exports[1].forwarder == NULL ||
        strcmp(image.exports[1].forwarder, "OLE32.CoCreateInstance") != 0) {
        fprintf(stderr, "status=%d machine=%u arch=%s sections=%zu imports=%zu module=%s symbol=%s exports=%zu export0=%s forwarder0=%s export1forwarder=%s\n",
            (int)status, (unsigned int)image.machine, image.architecture,
            image.section_count_owned, image.import_count,
            image.import_count != 0U ? image.imports[0].module_name : "(none)",
            image.import_count != 0U && image.imports[0].symbol_name != NULL ?
                image.imports[0].symbol_name : "(none)",
            image.export_count,
            image.export_count != 0U && image.exports[0].name != NULL ? image.exports[0].name : "(none)",
            image.export_count != 0U && image.exports[0].forwarder != NULL ? image.exports[0].forwarder : "(none)",
            image.export_count > 1U && image.exports[1].forwarder != NULL ? image.exports[1].forwarder : "(none)");
        comtrace_pe_image_destroy(&image);
        fputs("PE inspection test failed\n", stderr);
        return 1;
    }
    {
        COMTRACE_ANALYSIS_DOCUMENT document;
        COMTRACE_ANALYSIS_SOURCE_INPUT source = { "pe-source", "pe", "fixture.exe" };
        COMTRACE_ANALYSIS_STATUS analysis_status;
        char *json = NULL;
        size_t json_length = 0U;
        comtrace_analysis_document_init(&document);
        analysis_status = comtrace_analysis_document_set_metadata(
            &document, "pe-adapter-test", 1LL, "system_time");
        if (analysis_status == COMTRACE_ANALYSIS_SUCCESS)
            analysis_status = comtrace_analysis_document_add_source(&document, &source);
        if (analysis_status == COMTRACE_ANALYSIS_SUCCESS)
            analysis_status = comtrace_analysis_add_pe_image(&document, &image, "fixture.exe", "pe-source");
        if (analysis_status == COMTRACE_ANALYSIS_SUCCESS)
            analysis_status = comtrace_analysis_document_validate(&document);
        if (analysis_status == COMTRACE_ANALYSIS_SUCCESS)
            analysis_status = comtrace_analysis_document_to_json(&document, &json, &json_length);
        if (analysis_status != COMTRACE_ANALYSIS_SUCCESS || json == NULL || json_length == 0U ||
            strstr(json, "binary_module_has_import") == NULL ||
            strstr(json, "binary_module_contains_section") == NULL ||
            strstr(json, ".rdata") == NULL ||
            strstr(json, "static_import_table") == NULL ||
            strstr(json, "delay_import_table") == NULL ||
            strstr(json, "binary_module_has_export") == NULL ||
            strstr(json, "CoCreateInstance") == NULL ||
            strstr(json, "OLE32.CoCreateInstance") == NULL ||
            strstr(json, "CreateFileW") == NULL ||
            strstr(json, "MessageBoxW") == NULL) {
            comtrace_analysis_json_free(json);
            comtrace_analysis_document_destroy(&document);
            comtrace_pe_image_destroy(&image);
            fputs("PE analysis adapter test failed\n", stderr);
            return 1;
        }
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
    }
    comtrace_pe_image_destroy(&image);
    {
        uint32_t ordinal_thunk[2] = { IMAGE_ORDINAL_FLAG32 | 42U, 0U };
        memcpy(bytes + 0x240U, ordinal_thunk, sizeof(ordinal_thunk));
        status = comtrace_pe_inspect_buffer(bytes, sizeof(bytes), &image);
        if (status != COMTRACE_PE_SUCCESS || image.import_count != 2U ||
            image.export_count != 2U ||
            !image.imports[0].by_ordinal || image.imports[0].ordinal != 42U ||
            !image.imports[1].is_delay_import) {
            comtrace_pe_image_destroy(&image);
            fputs("PE ordinal import test failed\\n", stderr);
            return 1;
        }
        comtrace_pe_image_destroy(&image);
    }
    if (!test_pe64() || !test_invalid_images()) {
        fputs("PE64 or malformed image test failed\\n", stderr);
        return 1;
    }
    puts("PE inspection test passed");
    return 0;
}
