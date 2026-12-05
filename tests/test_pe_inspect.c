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

static int write_pe_fixture(const char *path, const unsigned char *bytes, size_t size)
{
    HANDLE file;
    DWORD bytes_written = 0U;
    int success;

    if (path == NULL || bytes == NULL || size > MAXDWORD) return 0;
    file = CreateFileA(
        path,
        GENERIC_WRITE,
        0U,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (file == INVALID_HANDLE_VALUE) return 0;
    success = WriteFile(file, bytes, (DWORD)size, &bytes_written, NULL) &&
        bytes_written == (DWORD)size;
    if (!CloseHandle(file)) success = 0;
    return success;
}

static int test_pe64(const char *output_path)
{
    unsigned char bytes[2048] = { 0 };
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
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress = 0x1100U;
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size = sizeof(IMAGE_TLS_DIRECTORY64);
    memcpy(bytes + optional_offset, &optional, sizeof(optional));

    memset(&section, 0, sizeof(section));
    memcpy(section.Name, ".text", 5U);
    section.Misc.VirtualSize = 0x400U;
    section.VirtualAddress = 0x1000U;
    section.SizeOfRawData = 0x400U;
    section.PointerToRawData = 0x200U;
    section.Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE;
    memcpy(bytes + section_offset, &section, sizeof(section));



    {
        IMAGE_TLS_DIRECTORY64 tls;
        uint64_t callback_values[2] = { 0x140001010ULL, 0ULL };
        memset(&tls, 0, sizeof(tls));
        tls.AddressOfCallBacks = 0x140001140ULL;
        memcpy(bytes + 0x300U, &tls, sizeof(tls));
        memcpy(bytes + 0x340U, callback_values, sizeof(callback_values));
    }
    if (output_path != NULL &&
        !write_pe_fixture(output_path, bytes, sizeof(bytes))) {
        return 0;
    }
    status = comtrace_pe_inspect_buffer(bytes, sizeof(bytes), &image);
    if (status != COMTRACE_PE_SUCCESS || !image.is_64_bit ||
        image.machine != IMAGE_FILE_MACHINE_AMD64 ||
        strcmp(image.architecture, "x64") != 0 ||
        image.image_base != 0x140000000ULL ||
        image.section_count_owned != 1U || image.import_count != 0U ||
        image.tls_callback_count != 1U || image.tls_callbacks[0].rva != 0x1010U) {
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


static int expect_pe_mutation_status(
    const unsigned char *source,
    size_t source_size,
    size_t offset,
    const void *replacement,
    size_t replacement_size,
    COMTRACE_PE_STATUS expected_status
)
{
    unsigned char mutated[4096];
    COMTRACE_PE_IMAGE image;
    COMTRACE_PE_STATUS status;

    if (source == NULL || source_size > sizeof(mutated) ||
        replacement == NULL || offset > source_size ||
        replacement_size > source_size - offset) {
        return 0;
    }

    memcpy(mutated, source, source_size);
    memcpy(mutated + offset, replacement, replacement_size);
    status = comtrace_pe_inspect_buffer(mutated, source_size, &image);
    comtrace_pe_image_destroy(&image);
    return status == expected_status;
}

static int test_pe_truncation_corpus(
    const unsigned char *source,
    size_t source_size
)
{
    size_t prefix_size;

    for (prefix_size = 0U; prefix_size <= source_size; ++prefix_size) {
        COMTRACE_PE_IMAGE image;
        COMTRACE_PE_STATUS status = comtrace_pe_inspect_buffer(
            source,
            prefix_size,
            &image
        );

        if (status == COMTRACE_PE_SUCCESS) {
            if (image.section_count != 1U || image.section_count_owned != 1U) {
                comtrace_pe_image_destroy(&image);
                return 0;
            }
        } else if (status != COMTRACE_PE_INVALID_ARGUMENT &&
            status != COMTRACE_PE_INVALID_IMAGE) {
            comtrace_pe_image_destroy(&image);
            return 0;
        }

        comtrace_pe_image_destroy(&image);
    }

    return 1;
}

static int test_pe_header_mutation_corpus(
    const unsigned char *source,
    size_t source_size
)
{
    const size_t nt_offset = 0x80U;
    const size_t file_header_offset = nt_offset + sizeof(DWORD);
    const size_t optional_offset = file_header_offset + sizeof(IMAGE_FILE_HEADER);
    const size_t data_directory_offset =
        optional_offset + offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory);
    const size_t import_offset = 0x200U;
    const size_t delay_import_offset = 0x2A0U;
    const size_t export_offset = 0x320U;
    const uint32_t invalid32 = UINT32_MAX;
    const uint32_t zero32 = 0U;
    const uint32_t undersized_image = 0x1000U;
    const uint16_t invalid_sections = 97U;
    const uint16_t invalid_optional_size = 0U;
    const uint16_t unsupported_magic = 0xFFFFU;
    const DWORD invalid_signature = 0U;
    const LONG invalid_nt_offset = 0x7FFFFFFFL;
    const uint32_t invalid_export_count = 65537U;
    const uint32_t misaligned_debug_size = 1U;
    const size_t import_directory =
        data_directory_offset + IMAGE_DIRECTORY_ENTRY_IMPORT * sizeof(IMAGE_DATA_DIRECTORY);
    const size_t delay_import_directory =
        data_directory_offset + IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT * sizeof(IMAGE_DATA_DIRECTORY);
    const size_t resource_directory =
        data_directory_offset + IMAGE_DIRECTORY_ENTRY_RESOURCE * sizeof(IMAGE_DATA_DIRECTORY);
    const size_t tls_directory =
        data_directory_offset + IMAGE_DIRECTORY_ENTRY_TLS * sizeof(IMAGE_DATA_DIRECTORY);
    const size_t load_config_directory =
        data_directory_offset + IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG * sizeof(IMAGE_DATA_DIRECTORY);
    const size_t debug_directory =
        data_directory_offset + IMAGE_DIRECTORY_ENTRY_DEBUG * sizeof(IMAGE_DATA_DIRECTORY);
    const uint32_t misaligned_import_size =
        (uint32_t)(sizeof(IMAGE_IMPORT_DESCRIPTOR) * 2U + 1U);
    const uint32_t misaligned_delay_import_size =
        (uint32_t)(sizeof(TEST_DELAY_IMPORT_DESCRIPTOR) * 2U + 1U);

    if (!expect_pe_mutation_status(source, source_size,
            offsetof(IMAGE_DOS_HEADER, e_lfanew),
            &invalid_nt_offset, sizeof(invalid_nt_offset), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            nt_offset, &invalid_signature, sizeof(invalid_signature), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            file_header_offset + offsetof(IMAGE_FILE_HEADER, NumberOfSections),
            &invalid_sections, sizeof(invalid_sections), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            file_header_offset + offsetof(IMAGE_FILE_HEADER, SizeOfOptionalHeader),
            &invalid_optional_size, sizeof(invalid_optional_size), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            optional_offset + offsetof(IMAGE_OPTIONAL_HEADER32, Magic),
            &unsupported_magic, sizeof(unsupported_magic), COMTRACE_PE_UNSUPPORTED_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            optional_offset + offsetof(IMAGE_OPTIONAL_HEADER32, SizeOfImage),
            &undersized_image, sizeof(undersized_image), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            optional_offset + offsetof(IMAGE_OPTIONAL_HEADER32, SizeOfHeaders),
            &invalid32, sizeof(invalid32), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            file_header_offset + sizeof(IMAGE_FILE_HEADER) + sizeof(IMAGE_OPTIONAL_HEADER32) +
                offsetof(IMAGE_SECTION_HEADER, PointerToRawData),
            &invalid32, sizeof(invalid32), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            import_directory + offsetof(IMAGE_DATA_DIRECTORY, VirtualAddress),
            &zero32, sizeof(zero32), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            import_offset + offsetof(IMAGE_IMPORT_DESCRIPTOR, Name),
            &invalid32, sizeof(invalid32), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            import_directory + offsetof(IMAGE_DATA_DIRECTORY, Size),
            &misaligned_import_size, sizeof(misaligned_import_size), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            delay_import_directory + offsetof(IMAGE_DATA_DIRECTORY, Size),
            &misaligned_delay_import_size, sizeof(misaligned_delay_import_size), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            delay_import_offset + offsetof(TEST_DELAY_IMPORT_DESCRIPTOR, name),
            &invalid32, sizeof(invalid32), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            export_offset + offsetof(IMAGE_EXPORT_DIRECTORY, NumberOfFunctions),
            &invalid_export_count, sizeof(invalid_export_count), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            export_offset + offsetof(IMAGE_EXPORT_DIRECTORY, AddressOfFunctions),
            &invalid32, sizeof(invalid32), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            resource_directory + offsetof(IMAGE_DATA_DIRECTORY, VirtualAddress),
            &invalid32, sizeof(invalid32), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            tls_directory + offsetof(IMAGE_DATA_DIRECTORY, VirtualAddress),
            &invalid32, sizeof(invalid32), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            load_config_directory + offsetof(IMAGE_DATA_DIRECTORY, VirtualAddress),
            &invalid32, sizeof(invalid32), COMTRACE_PE_INVALID_IMAGE) ||
        !expect_pe_mutation_status(source, source_size,
            debug_directory + offsetof(IMAGE_DATA_DIRECTORY, Size),
            &misaligned_debug_size, sizeof(misaligned_debug_size), COMTRACE_PE_INVALID_IMAGE)) {
        return 0;
    }

    return 1;
}


static int test_pe_runtime_import_linking(const COMTRACE_PE_IMAGE *image)
{
    COMTRACE_ANALYSIS_DOCUMENT document;
    COMTRACE_ANALYSIS_SOURCE_INPUT pe_source = {
        "pe-link-source", "pe", "C:\\Test\\fixture.exe"
    };
    COMTRACE_ANALYSIS_SOURCE_INPUT runtime_source = { "runtime-link-source", "etl", "runtime.etl" };
    COMTRACE_PROCESS_LIFETIME process_lifetime;
    COMTRACE_PROCESS_LIFECYCLE_CATALOG process_catalog;
    COMTRACE_IMAGE_LIFECYCLE_CATALOG image_catalog;
    COMTRACE_IMAGE_EVENT image_events[5];
    EVENT_RECORD raw_records[5];
    wchar_t paths[5][MAX_PATH] = {
        L"C:\\Test\\fixture.exe",
        L"C:\\Windows\\System32\\KERNEL32.dll",
        L"C:\\Windows\\System32\\USER32.dll",
        L"D:\\Test\\USER32.dll",
        L"C:/Windows/System32/kernel32.DLL"
    };
    const ULONGLONG record_indices[5] = { 500ULL, 501ULL, 502ULL, 503ULL, 504ULL };
    const LONGLONG timestamps[5] = { 105LL, 110LL, 120LL, 130LL, 140LL };
    size_t relationship_count;
    size_t candidate_count = 0U;
    size_t ambiguous_count = 0U;
    int candidate_path_counts_valid = 1;
    size_t index;
    char *json = NULL;
    size_t json_length = 0U;
    COMTRACE_ANALYSIS_STATUS status;
    int result = 0;
    const char *failure_stage = "initialization";

    if (image == NULL) return 0;
    memset(&process_lifetime, 0, sizeof(process_lifetime));
    memset(&process_catalog, 0, sizeof(process_catalog));
    memset(raw_records, 0, sizeof(raw_records));
    memset(image_events, 0, sizeof(image_events));
    comtrace_analysis_document_init(&document);
    comtrace_image_lifecycle_catalog_init(&image_catalog);

    failure_stage = "set_metadata";
    status = comtrace_analysis_document_set_metadata(
        &document, "pe-runtime-link-test", 1LL, "system_time");
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        failure_stage = "add_pe_source";
        status = comtrace_analysis_document_add_source(&document, &pe_source);
    }
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        failure_stage = "add_runtime_source";
        status = comtrace_analysis_document_add_source(&document, &runtime_source);
    }
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        failure_stage = "add_pe_image";
        status = comtrace_analysis_add_pe_image(
            &document, image, "fixture.exe", "pe-link-source");
    }

    process_lifetime.process_id = 777U;
    process_lifetime.generation = 1ULL;
    process_lifetime.first_seen_timestamp = 100LL;
    process_lifetime.has_first_seen_timestamp = TRUE;
    process_lifetime.started_during_trace = TRUE;
    process_catalog.items = &process_lifetime;
    process_catalog.count = 1U;
    process_catalog.capacity = 1U;

    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        failure_stage = "add_process_lifecycle";
        status = comtrace_analysis_add_process_lifecycle(
            &document, &process_catalog, "runtime-link-source");
    }

    for (index = 0U; status == COMTRACE_ANALYSIS_SUCCESS && index < 5U; ++index) {
        raw_records[index].EventHeader.ProcessId = 777U;
        raw_records[index].EventHeader.ThreadId = 888U;
        raw_records[index].EventHeader.TimeStamp.QuadPart = timestamps[index];
        failure_stage = "add_raw_event_record";
        status = comtrace_analysis_add_raw_event_record(
            &document,
            &raw_records[index],
            "runtime-link-source",
            record_indices[index],
            0ULL,
            "etw_qpc");
        if (status != COMTRACE_ANALYSIS_SUCCESS) break;

        image_events[index].type = COMTRACE_IMAGE_EVENT_LOAD;
        image_events[index].process_id = 777U;
        image_events[index].image_base = 0x70000000ULL + (ULONGLONG)(index * 0x100000ULL);
        image_events[index].image_size = 0x20000ULL;
        image_events[index].timestamp = timestamps[index];
        image_events[index].record_index = record_indices[index];
        image_events[index].image_path = paths[index];
        failure_stage = "image_lifecycle_catalog_add";
        if (comtrace_image_lifecycle_catalog_add(&image_catalog, &image_events[index]) !=
            COMTRACE_IMAGE_LIFECYCLE_SUCCESS) {
            status = COMTRACE_ANALYSIS_INVALID_ARGUMENT;
        }
    }

    if (status == COMTRACE_ANALYSIS_SUCCESS) {
        failure_stage = "add_image_lifecycle";
        status = comtrace_analysis_add_image_lifecycle(
            &document, &image_catalog, &process_catalog);
    }
    if (status == COMTRACE_ANALYSIS_SUCCESS) {
    
        {
            size_t source_index;
            char original_drive;
            int pe_source_found = 0;
    
            for (source_index = 0U; source_index < document.source_count; ++source_index) {
                COMTRACE_ANALYSIS_SOURCE *source = &document.sources[source_index];
                if (source->source_id != NULL &&
                    strcmp(source->source_id, "pe-link-source") == 0 &&
                    source->locator != NULL && source->locator[0] != '\0') {
                    original_drive = source->locator[0];
                    source->locator[0] = original_drive == 'C' ? 'D' : 'C';
                    pe_source_found = 1;
                    status = comtrace_analysis_link_pe_imports_to_runtime_modules(
                        &document, "pe-link-source", "runtime-link-source", 777U, 1ULL);
                    source->locator[0] = original_drive;
                    break;
                }
            }
            if (!pe_source_found || status != COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE) {
                failure_stage = "reject_unobserved_pe_image_path";
                goto cleanup;
            }
        }
    
        failure_stage = "link_pe_imports";
        status = comtrace_analysis_link_pe_imports_to_runtime_modules(
            &document, "pe-link-source", "runtime-link-source", 777U, 1ULL);
    }
    if (status != COMTRACE_ANALYSIS_SUCCESS) goto cleanup;

    failure_stage = "check_relationship_counts";
    for (index = 0U; index < document.relationship_count; ++index) {
        const COMTRACE_ANALYSIS_RELATIONSHIP *relationship = &document.relationships[index];
        if (relationship->type != NULL &&
            strcmp(relationship->type, "binary_import_matches_runtime_module_candidate") == 0) {
            if (relationship->state != NULL && strcmp(relationship->state, "candidate") == 0)
                ++candidate_count;
            if (relationship->state != NULL && strcmp(relationship->state, "ambiguous") == 0)
                ++ambiguous_count;
            if (relationship->evidence_count != 3U ||
                relationship->evidence_ids == NULL) goto cleanup;
            {
                size_t evidence_index;
                size_t attribute_index;
                int has_pe_image_load_evidence = 0;
                const char *path_count = NULL;
                for (evidence_index = 0U;
                     evidence_index < relationship->evidence_count;
                     ++evidence_index) {
                    if (relationship->evidence_ids[evidence_index] != NULL &&
                        strcmp(relationship->evidence_ids[evidence_index], "etl-event-500") == 0) {
                        has_pe_image_load_evidence = 1;
                    }
                }
                for (attribute_index = 0U;
                     attribute_index < relationship->attribute_count;
                     ++attribute_index) {
                    if (relationship->attributes[attribute_index].key != NULL &&
                        strcmp(relationship->attributes[attribute_index].key, "candidate_path_count") == 0) {
                        path_count = relationship->attributes[attribute_index].value;
                        break;
                    }
                }
                if (!has_pe_image_load_evidence || path_count == NULL) goto cleanup;
                if (relationship->state != NULL &&
                    strcmp(relationship->state, "candidate") == 0 &&
                    strcmp(path_count, "1") != 0) {
                    candidate_path_counts_valid = 0;
                }
                if (relationship->state != NULL &&
                    strcmp(relationship->state, "ambiguous") == 0 &&
                    strcmp(path_count, "2") != 0) {
                    candidate_path_counts_valid = 0;
                }
            }
        }
    }
    if (candidate_count != 2U || ambiguous_count != 2U ||
        !candidate_path_counts_valid) goto cleanup;

    failure_stage = "reject_zero_process_id";
    if (comtrace_analysis_link_pe_imports_to_runtime_modules(
            &document, "pe-link-source", "runtime-link-source", 0U, 1ULL) !=
        COMTRACE_ANALYSIS_INVALID_ARGUMENT) goto cleanup;
    failure_stage = "idempotency";
    relationship_count = document.relationship_count;
    status = comtrace_analysis_link_pe_imports_to_runtime_modules(
        &document, "pe-link-source", "runtime-link-source", 777U, 1ULL);
    if (status != COMTRACE_ANALYSIS_SUCCESS ||
        document.relationship_count != relationship_count) goto cleanup;
    failure_stage = "wrong_process_id";
    if (comtrace_analysis_link_pe_imports_to_runtime_modules(
            &document, "pe-link-source", "runtime-link-source", 778U, 1ULL) !=
        COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE) goto cleanup;
    failure_stage = "missing_process_generation";
    if (comtrace_analysis_link_pe_imports_to_runtime_modules(
            &document, "pe-link-source", "runtime-link-source", 777U, 2ULL) !=
        COMTRACE_ANALYSIS_UNRESOLVED_REFERENCE) goto cleanup;

    failure_stage = "document_validate";
    status = comtrace_analysis_document_validate(&document);
    if (status == COMTRACE_ANALYSIS_SUCCESS)
        status = comtrace_analysis_document_to_json(&document, &json, &json_length);
    if (status != COMTRACE_ANALYSIS_SUCCESS || json == NULL || json_length == 0U ||
        strstr(json, "binary_import_matches_runtime_module_candidate") == NULL ||
        strstr(json, "process_generation_and_case_insensitive_basename") == NULL ||
        strstr(json, "candidate_path_count") == NULL) {
        goto cleanup;
    }

    result = 1;
    failure_stage = "complete";

cleanup:
    if (!result) {
        fprintf(stderr,
            "PE runtime import correlation stage=%s status=%d entities=%zu evidence=%zu relationships=%zu candidates=%zu ambiguous=%zu\\n",
            failure_stage, (int)status, document.entity_count, document.evidence_count,
            document.relationship_count, candidate_count, ambiguous_count);
    }
    comtrace_analysis_json_free(json);
    comtrace_image_lifecycle_catalog_destroy(&image_catalog);
    comtrace_analysis_document_destroy(&document);
    return result;
}

int main(int argc, char **argv)
{
    unsigned char bytes[2048] = { 0 };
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

    if (argc != 1 && (argc != 3 || argv[1] == NULL || argv[2] == NULL ||
        (strcmp(argv[1], "--write-pe32") != 0 &&
         strcmp(argv[1], "--write-pe64") != 0))) {
        fputs("Usage: ComTracePeTests [--write-pe32|--write-pe64] <output-path>\\n", stderr);
        return 2;
    }
    if (argc == 3 && strcmp(argv[1], "--write-pe64") == 0) {
        if (!test_pe64(argv[2])) {
            fputs("Unable to create the PE32+ fixture.\\n", stderr);
            return 1;
        }
        return 0;
    }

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
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress = 0x11C0U;
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size = 0x58U;
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress = 0x1270U;
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size = 24U;
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress = 0x12B0U;
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size = 92U;
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress = 0x1370U;
    optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size = sizeof(IMAGE_DEBUG_DIRECTORY);
    memcpy(bytes + optional_offset, &optional, sizeof(optional));

    memset(&section, 0, sizeof(section));
    memcpy(section.Name, ".rdata", 6U);
    section.Misc.VirtualSize = 0x400U;
    section.VirtualAddress = 0x1000U;
    section.SizeOfRawData = 0x400U;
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



    {
        const uint16_t counts[2] = { 0U, 1U };
        const uint32_t type_entry[2] = { 24U, 0x80000018U };
        const uint32_t name_entry[2] = { 1U, 0x80000030U };
        const uint32_t language_entry[2] = { 1033U, 0x48U };
        const uint32_t resource_data[4] = { 0x1260U, 11U, 65001U, 0U };
        const char manifest[] = "<assembly/>";
        const uint32_t tls_fields[6] = {
            0x00401300U, 0x00401310U, 0x00401320U, 0x004012A0U, 0U, 0U
        };
        const uint32_t tls_callbacks[2] = { 0x00401300U, 0U };
        unsigned char load_config[92] = { 0 };
        IMAGE_DEBUG_DIRECTORY debug_directory;
        GUID pdb_guid = { 0x12345678U, 0x1234U, 0x5678U,
            { 0x90U, 0xabU, 0xcdU, 0xefU, 0x01U, 0x23U, 0x45U, 0x67U } };
        uint32_t load_size = (uint32_t)sizeof(load_config);
        uint32_t security_cookie = 0x00401350U;
        uint32_t guard_flags = 0x500U;
        uint32_t pdb_age = 2U;
        const char pdb_path[] = "C:\\symbols\\fixture.pdb";
        const uint32_t rsds_size = 24U + (uint32_t)sizeof(pdb_path);

        memcpy(bytes + 0x3CCU, counts, sizeof(counts));
        memcpy(bytes + 0x3D0U, type_entry, sizeof(type_entry));
        memcpy(bytes + 0x3E4U, counts, sizeof(counts));
        memcpy(bytes + 0x3E8U, name_entry, sizeof(name_entry));
        memcpy(bytes + 0x3FCU, counts, sizeof(counts));
        memcpy(bytes + 0x400U, language_entry, sizeof(language_entry));
        memcpy(bytes + 0x408U, resource_data, sizeof(resource_data));
        memcpy(bytes + 0x460U, manifest, sizeof(manifest) - 1U);
        memcpy(bytes + 0x470U, tls_fields, sizeof(tls_fields));
        memcpy(bytes + 0x4A0U, tls_callbacks, sizeof(tls_callbacks));
        memcpy(load_config, &load_size, sizeof(load_size));
        memcpy(load_config + 60U, &security_cookie, sizeof(security_cookie));
        memcpy(load_config + 88U, &guard_flags, sizeof(guard_flags));
        memcpy(bytes + 0x4B0U, load_config, sizeof(load_config));

        memset(&debug_directory, 0, sizeof(debug_directory));
        debug_directory.TimeDateStamp = 1700000000U;
        debug_directory.Type = IMAGE_DEBUG_TYPE_CODEVIEW;
        debug_directory.SizeOfData = rsds_size;
        debug_directory.AddressOfRawData = 0x13B0U;
        debug_directory.PointerToRawData = 0x5B0U;
        memcpy(bytes + 0x570U, &debug_directory, sizeof(debug_directory));
        memcpy(bytes + 0x5B0U, "RSDS", 4U);
        memcpy(bytes + 0x5B4U, &pdb_guid, sizeof(pdb_guid));
        memcpy(bytes + 0x5C4U, &pdb_age, sizeof(pdb_age));
        memcpy(bytes + 0x5C8U, pdb_path, sizeof(pdb_path));
    }

    if (argc == 3 && strcmp(argv[1], "--write-pe32") == 0) {
        if (!write_pe_fixture(argv[2], bytes, sizeof(bytes))) {
            fputs("Unable to create the PE32 fixture.\\n", stderr);
            return 1;
        }
        return 0;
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
        strcmp(image.exports[1].forwarder, "OLE32.CoCreateInstance") != 0 ||
        image.resource_count != 1U || strcmp(image.resources[0].type_name, "#24") != 0 ||
        strcmp(image.resources[0].name, "#1") != 0 ||
        !image.resources[0].has_language_id || image.resources[0].language_id != 1033U ||
        !image.resources[0].is_manifest || image.resources[0].manifest_text == NULL ||
        strcmp(image.resources[0].manifest_text, "<assembly/>") != 0 ||
        image.tls_callback_count != 1U || image.tls_callbacks[0].rva != 0x1300U ||
        !image.has_tls_directory ||
        !image.has_load_config || image.load_config.declared_size != 92U ||
        image.load_config.security_cookie_va != 0x00401350U ||
        image.load_config.guard_flags != 0x500U ||
        image.debug_entry_count != 1U || !image.debug_entries[0].has_pdb_info ||
        strcmp(image.debug_entries[0].pdb_path, "C:\\symbols\\fixture.pdb") != 0 ||
        strcmp(image.debug_entries[0].pdb_guid, "12345678-1234-5678-90AB-CDEF01234567") != 0 ||
        image.debug_entries[0].pdb_age != 2U) {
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
            strstr(json, "MessageBoxW") == NULL ||
            strstr(json, "binary_resource") == NULL ||
            strstr(json, "binary_tls_directory") == NULL ||
            strstr(json, "binary_module_has_tls_directory") == NULL ||
            strstr(json, "binary_tls_callback") == NULL ||
            strstr(json, "binary_load_configuration") == NULL ||
            strstr(json, "binary_debug_entry") == NULL ||
            strstr(json, "fixture.pdb") == NULL ||
            strstr(json, "<assembly/>") == NULL) {
            comtrace_analysis_json_free(json);
            comtrace_analysis_document_destroy(&document);
            comtrace_pe_image_destroy(&image);
            fputs("PE analysis adapter test failed\n", stderr);
            return 1;
        }
        comtrace_analysis_json_free(json);
        comtrace_analysis_document_destroy(&document);
    }
    if (!test_pe_runtime_import_linking(&image)) {
        comtrace_pe_image_destroy(&image);
        fputs("PE runtime import correlation test failed\n", stderr);
        return 1;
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

    {
        uint32_t self_referencing_directory = 0x80000000U;
        memcpy(bytes + 0x3D4U, &self_referencing_directory, sizeof(self_referencing_directory));
        status = comtrace_pe_inspect_buffer(bytes, sizeof(bytes), &image);
        if (status != COMTRACE_PE_INVALID_IMAGE) {
            comtrace_pe_image_destroy(&image);
            fputs("PE resource cycle validation failed\n", stderr);
            return 1;
        }
        {
            const uint32_t restored_target = 0x80000018U;
            memcpy(bytes + 0x3D4U, &restored_target, sizeof(restored_target));
        }
    }
    if (!test_pe_truncation_corpus(bytes, sizeof(bytes)) ||
        !test_pe_header_mutation_corpus(bytes, sizeof(bytes)) ||
        !test_pe64(NULL) || !test_invalid_images()) {
        fputs("PE64 or malformed image test failed\\n", stderr);
        return 1;
    }
    puts("PE inspection test passed");
    return 0;
}
