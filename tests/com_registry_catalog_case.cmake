if(NOT DEFINED COMTRACE_EXE)
    message(FATAL_ERROR "COMTRACE_EXE is required.")
endif()

execute_process(COMMAND "${COMTRACE_EXE}" --com-registry --view both --json
    RESULT_VARIABLE cli_result OUTPUT_VARIABLE cli_output ERROR_VARIABLE cli_error TIMEOUT 60)
if(NOT cli_result EQUAL 0)
    message(FATAL_ERROR "COM registry catalog CLI failed: ${cli_error}${cli_output}")
endif()

string(JSON json_schema ERROR_VARIABLE json_error GET "${cli_output}" schema_id)
if(json_error OR NOT json_schema STREQUAL "comtrace.com_registry")
    message(FATAL_ERROR "COM registry output is not valid schema JSON: ${json_error}")
endif()

string(JSON json_version GET "${cli_output}" schema_version)
string(JSON entry_count LENGTH "${cli_output}" entries)
if(NOT json_version EQUAL 1 OR entry_count EQUAL 0)
    message(FATAL_ERROR "COM registry JSON schema version or entry count is invalid.")
endif()

foreach(expected "\"kind\":\"clsid\"" "\"kind\":\"iid\"" "\"source_path\"" "\"present_fields\"" "\"expandable_fields\"")
    string(FIND "${cli_output}" "${expected}" found)
    if(found EQUAL -1)
        message(FATAL_ERROR "COM registry JSON output is missing ${expected}.")
    endif()
endforeach()



execute_process(COMMAND "${COMTRACE_EXE}" --com-registry --view both --analysis-json
    RESULT_VARIABLE analysis_result OUTPUT_VARIABLE analysis_output ERROR_VARIABLE analysis_error TIMEOUT 60)
if(NOT analysis_result EQUAL 0)
    message(FATAL_ERROR "COM registry analysis JSON CLI failed: ${analysis_error}${analysis_output}")
endif()
string(JSON analysis_schema ERROR_VARIABLE analysis_error GET "${analysis_output}" schema_id)
if(analysis_error OR NOT analysis_schema STREQUAL "comtrace.analysis")
    message(FATAL_ERROR "COM registry output is not central analysis JSON: ${analysis_error}")
endif()
string(JSON analysis_source_kind GET "${analysis_output}" sources 0 kind)
string(JSON analysis_view GET "${analysis_output}" sources 0 metadata registry_view)
string(JSON analysis_scan_status GET "${analysis_output}" sources 0 metadata scan_status)
string(JSON analysis_errors GET "${analysis_output}" sources 0 metadata registry_errors)
string(JSON analysis_entity_count LENGTH "${analysis_output}" entities)
string(JSON analysis_evidence_count LENGTH "${analysis_output}" evidence)
if(NOT analysis_source_kind STREQUAL "registry" OR
   NOT analysis_view STREQUAL "both" OR
   NOT analysis_scan_status MATCHES "^(complete|partial)$" OR
   NOT analysis_errors MATCHES "^[0-9]+$" OR
   analysis_entity_count EQUAL 0 OR analysis_evidence_count EQUAL 0)
    message(FATAL_ERROR "COM registry analysis document omitted scan metadata, entities, or evidence.")
endif()

execute_process(COMMAND "${COMTRACE_EXE}" --com-registry --json --analysis-json
    RESULT_VARIABLE invalid_result OUTPUT_VARIABLE invalid_output ERROR_VARIABLE invalid_error TIMEOUT 30)
if(invalid_result EQUAL 0)
    message(FATAL_ERROR "Mutually exclusive COM registry output modes were accepted.")
endif()

message(STATUS "COM registry JSON CLI passed.")
