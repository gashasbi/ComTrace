if(NOT DEFINED COMTRACE_ARCHIVE_EXE OR NOT DEFINED CASE)
    message(FATAL_ERROR "Missing required test parameters.")
endif()

if(NOT EXISTS "${COMTRACE_ARCHIVE_EXE}")
    message(FATAL_ERROR "ComTraceArchive executable not found.")
endif()

if(NOT DEFINED TEST_DIR)
    message(FATAL_ERROR "Missing test directory.")
endif()

file(MAKE_DIRECTORY "${TEST_DIR}")

if(CASE STREQUAL "help")
    execute_process(
        COMMAND "${COMTRACE_ARCHIVE_EXE}" --help
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 30
    )

    string(CONCAT combined "${output}" "${error}")
    string(REGEX REPLACE "[ \t\r\n]+" " " normalized "${combined}")

    if(NOT "${result}" STREQUAL "0")
        message(FATAL_ERROR "Help command failed: ${combined}")
    endif()

    foreach(required_text
        "create and validate portable trace archives"
        "Convert a Windows ETL trace into a portable CTRA archive"
        "--inspect"
        "strict validation"
        "--recover"
        "Recovery is read-only"
        "does not"
        "docs/CTRA_FORMAT.md"
    )
        if(NOT normalized MATCHES "${required_text}")
            message(FATAL_ERROR "Help output is missing '${required_text}': ${combined}")
        endif()
    endforeach()

elseif(CASE STREQUAL "version")
    if(NOT DEFINED EXPECTED_VERSION OR EXPECTED_VERSION STREQUAL "")
        message(FATAL_ERROR "Expected archive version was not provided.")
    endif()

    execute_process(
        COMMAND "${COMTRACE_ARCHIVE_EXE}" --version
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 30
    )

    string(CONCAT combined "${output}" "${error}")
    string(REGEX REPLACE "[ \t\r\n]+" " " normalized "${combined}")
    string(STRIP "${normalized}" normalized)

    if(NOT "${result}" STREQUAL "0")
        message(FATAL_ERROR "Version command failed: ${combined}")
    endif()

    if(NOT normalized STREQUAL "ComTraceArchive ${EXPECTED_VERSION}")
        message(FATAL_ERROR "Version output is incorrect. Expected ComTraceArchive ${EXPECTED_VERSION}, received: ${combined}")
    endif()

elseif(CASE STREQUAL "no_arguments")
    execute_process(
        COMMAND "${COMTRACE_ARCHIVE_EXE}"
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 30
    )

    string(CONCAT combined "${output}" "${error}")
    string(REGEX REPLACE "[ \t\r\n]+" " " normalized "${combined}")

    if("${result}" STREQUAL "0")
        message(FATAL_ERROR "No-argument invocation unexpectedly succeeded.")
    endif()

    if(NOT normalized MATCHES "ComTraceArchive - create and validate portable trace archives")
        message(FATAL_ERROR "Usage output is missing: ${combined}")
    endif()

elseif(CASE STREQUAL "invalid_arguments")
    execute_process(
        COMMAND "${COMTRACE_ARCHIVE_EXE}" --invalid
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 30
    )

    string(CONCAT combined "${output}" "${error}")
    string(REGEX REPLACE "[ \t\r\n]+" " " normalized "${combined}")

    if("${result}" STREQUAL "0")
        message(FATAL_ERROR "Invalid argument unexpectedly succeeded.")
    endif()

    if(NOT normalized MATCHES "ComTraceArchive - create and validate portable trace archives")
        message(FATAL_ERROR "Usage output is missing: ${combined}")
    endif()

elseif(CASE STREQUAL "missing_input")
    set(input "${TEST_DIR}/missing-input.etl")
    set(output_path "${TEST_DIR}/missing-output.ctra")

    file(REMOVE "${input}")
    file(REMOVE "${output_path}")
    file(REMOVE "${output_path}.partial")

    execute_process(
        COMMAND "${COMTRACE_ARCHIVE_EXE}" "${input}" "${output_path}"
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 30
    )

    string(CONCAT combined "${output}" "${error}")
    string(REGEX REPLACE "[ \t\r\n]+" " " normalized "${combined}")

    if("${result}" STREQUAL "0")
        message(FATAL_ERROR "Missing input unexpectedly succeeded.")
    endif()

    if(EXISTS "${output_path}" OR EXISTS "${output_path}.partial")
        message(FATAL_ERROR "Missing input created an archive.")
    endif()

    if(NOT normalized MATCHES "Unable to access ETL input path")
        message(FATAL_ERROR "Missing-input diagnostic is incorrect: ${combined}")
    endif()

elseif(CASE STREQUAL "inspect_missing_file")
    set(input "${TEST_DIR}/missing-archive.ctra")
    file(REMOVE "${input}")

    execute_process(
        COMMAND "${COMTRACE_ARCHIVE_EXE}" --inspect "${input}"
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 30
    )

    string(CONCAT combined "${output}" "${error}")
    string(REGEX REPLACE "[ \t\r\n]+" " " normalized "${combined}")

    if("${result}" STREQUAL "0")
        message(FATAL_ERROR "Missing archive unexpectedly passed inspection.")
    endif()

    if(NOT normalized MATCHES "Archive open failed")
        message(FATAL_ERROR "Missing-archive diagnostic is incorrect: ${combined}")
    endif()

elseif(CASE STREQUAL "inspect_invalid_file")
    set(input "${TEST_DIR}/invalid-archive.ctra")
    file(WRITE "${input}" "invalid")

    execute_process(
        COMMAND "${COMTRACE_ARCHIVE_EXE}" --inspect "${input}"
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 30
    )

    string(CONCAT combined "${output}" "${error}")
    string(REGEX REPLACE "[ \t\r\n]+" " " normalized "${combined}")

    if("${result}" STREQUAL "0")
        message(FATAL_ERROR "Invalid archive unexpectedly passed inspection.")
    endif()

    if(NOT normalized MATCHES "Archive open failed")
        message(FATAL_ERROR "Invalid-archive diagnostic is incorrect: ${combined}")
    endif()

elseif(CASE STREQUAL "inspect_valid")
    if(NOT DEFINED COMTRACE_ARCHIVE_FIXTURE_EXE OR NOT EXISTS "${COMTRACE_ARCHIVE_FIXTURE_EXE}")
        message(FATAL_ERROR "Archive fixture executable is unavailable.")
    endif()

    set(input "${TEST_DIR}/inspect-valid.ctra")
    file(REMOVE "${input}")

    execute_process(
        COMMAND "${COMTRACE_ARCHIVE_FIXTURE_EXE}" "${input}"
        RESULT_VARIABLE fixture_result
        OUTPUT_VARIABLE fixture_output
        ERROR_VARIABLE fixture_error
        TIMEOUT 30
    )

    if(NOT "${fixture_result}" STREQUAL "0")
        message(FATAL_ERROR "Archive fixture creation failed: ${fixture_output}${fixture_error}")
    endif()

    execute_process(
        COMMAND "${COMTRACE_ARCHIVE_EXE}" --inspect "${input}"
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 30
    )

    string(CONCAT combined "${output}" "${error}")
    string(REGEX REPLACE "[ \t\r\n]+" " " normalized "${combined}")

    if(NOT "${result}" STREQUAL "0")
        message(FATAL_ERROR "Archive inspection failed: ${combined}")
    endif()

    if(NOT normalized MATCHES "Archive validation: PASS")
        message(FATAL_ERROR "Archive validation result is missing: ${combined}")
    endif()

    if(NOT normalized MATCHES "Checksum: CRC32 valid")
        message(FATAL_ERROR "Valid archive checksum is not reported: ${combined}")
    endif()

    execute_process(
        COMMAND "${COMTRACE_ARCHIVE_EXE}" --inspect "${input}" --analysis-json
        RESULT_VARIABLE analysis_result
        OUTPUT_VARIABLE analysis_output
        ERROR_VARIABLE analysis_error
        TIMEOUT 30
    )
    if(NOT analysis_result EQUAL 0)
        message(FATAL_ERROR "CTRA analysis JSON export failed: ${analysis_error}${analysis_output}")
    endif()
    string(JSON analysis_schema_id ERROR_VARIABLE analysis_json_error GET "${analysis_output}" schema_id)
    if(analysis_json_error OR NOT analysis_schema_id STREQUAL "comtrace.analysis")
        message(FATAL_ERROR "CTRA analysis JSON schema is invalid: ${analysis_json_error}${analysis_output}")
    endif()
    string(JSON analysis_source_kind GET "${analysis_output}" sources 0 kind)
    string(JSON analysis_evidence_count LENGTH "${analysis_output}" evidence)
    if(NOT analysis_source_kind STREQUAL "ctra" OR NOT analysis_evidence_count EQUAL 1)
        message(FATAL_ERROR "CTRA analysis JSON omitted its source or archived event evidence.")
    endif()

    string(JSON analysis_record_index GET "${analysis_output}" evidence 0 source_references 0 record_index)
    string(JSON analysis_provider_id GET "${analysis_output}" evidence 0 source_references 0 provider_id)
    string(JSON analysis_event_id GET "${analysis_output}" evidence 0 source_references 0 event_id)
    string(JSON analysis_timestamp GET "${analysis_output}" evidence 0 source_references 0 timestamp value)
    string(JSON analysis_clock_domain GET "${analysis_output}" evidence 0 source_references 0 timestamp clock_domain)
    string(JSON analysis_raw_value GET "${analysis_output}" evidence 0 source_references 0 raw_value)
    string(JSON analysis_decoder GET "${analysis_output}" evidence 0 decoder name)
    if(NOT analysis_record_index EQUAL 1 OR
       NOT analysis_provider_id MATCHES "12345678-9ABC-DEF0-1234-56789ABCDEF0" OR
       NOT analysis_event_id EQUAL 91 OR
       NOT analysis_timestamp EQUAL 123456789 OR
       NOT analysis_clock_domain STREQUAL "etw_qpc" OR
       NOT analysis_raw_value STREQUAL "hex:" OR
       NOT analysis_decoder STREQUAL "comtrace.etw.raw-event")
        message(FATAL_ERROR "CTRA analysis JSON lost ETW event identity or source metadata: ${analysis_output}")
    endif()

elseif(CASE STREQUAL "recover_valid")
    if(NOT DEFINED COMTRACE_ARCHIVE_FIXTURE_EXE OR NOT EXISTS "${COMTRACE_ARCHIVE_FIXTURE_EXE}")
        message(FATAL_ERROR "Archive fixture executable is unavailable.")
    endif()

    set(input "${TEST_DIR}/recover-valid.ctra")
    file(REMOVE "${input}")

    execute_process(
        COMMAND "${COMTRACE_ARCHIVE_FIXTURE_EXE}" "${input}"
        RESULT_VARIABLE fixture_result
        OUTPUT_VARIABLE fixture_output
        ERROR_VARIABLE fixture_error
        TIMEOUT 30
    )

    if(NOT "${fixture_result}" STREQUAL "0")
        message(FATAL_ERROR "Archive fixture creation failed: ${fixture_output}${fixture_error}")
    endif()

    execute_process(
        COMMAND "${COMTRACE_ARCHIVE_EXE}" --recover "${input}"
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 30
    )

    string(CONCAT combined "${output}" "${error}")
    string(REGEX REPLACE "[ \t\r\n]+" " " normalized "${combined}")

    if(NOT "${result}" STREQUAL "0")
        message(FATAL_ERROR "Archive recovery failed: ${combined}")
    endif()

    if(NOT normalized MATCHES "Records recovered: 1")
        message(FATAL_ERROR "Recovered record count is incorrect: ${combined}")
    endif()

    if(NOT normalized MATCHES "Stop offset: [0-9]+")
        message(FATAL_ERROR "Recovery stop offset is missing: ${combined}")
    endif()

    if(NOT normalized MATCHES "Stop reason: none")
        message(FATAL_ERROR "Recovery stop reason is incorrect: ${combined}")
    endif()
else()
    message(FATAL_ERROR "Unknown archive CLI test case: ${CASE}")
endif()
