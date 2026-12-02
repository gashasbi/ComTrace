#include "pe_inspect.h"
#include "analysis_adapters.h"

#include <stdio.h>
#include <string.h>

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

    fprintf(stderr, "fixture dos=%04X e_lfanew=%ld sig=%08lX machine=%04X sections=%u optional=%u opt_size=%zu nt=%zu fh=%zu opt=%zu section=%zu\\n",
        (unsigned int)dos.e_magic, (long)dos.e_lfanew, (unsigned long)signature,
        (unsigned int)file_header.Machine, (unsigned int)file_header.NumberOfSections,
        (unsigned int)file_header.SizeOfOptionalHeader, sizeof(optional),
        nt, file_header_offset, optional_offset, section_offset);
    status = comtrace_pe_inspect_buffer(bytes, sizeof(bytes), &image);
    if (status != COMTRACE_PE_SUCCESS || image.machine != IMAGE_FILE_MACHINE_I386 ||
        strcmp(image.architecture, "x86") != 0 || image.section_count_owned != 1U ||
        image.import_count != 1U || strcmp(image.imports[0].module_name, "KERNEL32.dll") != 0 ||
        strcmp(image.imports[0].symbol_name, "CreateFileW") != 0) {
        fprintf(stderr, "status=%d machine=%u arch=%s sections=%zu imports=%zu module=%s symbol=%s\\n",
            (int)status, (unsigned int)image.machine, image.architecture,
            image.section_count_owned, image.import_count,
            image.import_count != 0U ? image.imports[0].module_name : "(none)",
            image.import_count != 0U && image.imports[0].symbol_name != NULL ?
                image.imports[0].symbol_name : "(none)");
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
            strstr(json, "static_import_table") == NULL ||
            strstr(json, "CreateFileW") == NULL) {
            comtrace_analysis_json_free(json);
            comtrace_analysis_document_destroy(&document);
            comtrace_pe_image_destroy(&image);
            fputs("PE analysis adapter test failed\\n", stderr);
            return 1;
        }
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
    }
    comtrace_pe_image_destroy(&image);
    puts("PE inspection test passed");
    return 0;
}
