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


execute_process(COMMAND "${COMTRACE_EXE}" --com-registry --json --analysis-json
    RESULT_VARIABLE invalid_result OUTPUT_VARIABLE invalid_output ERROR_VARIABLE invalid_error TIMEOUT 30)
if(invalid_result EQUAL 0)
    message(FATAL_ERROR "Mutually exclusive COM registry output modes were accepted.")
endif()

message(STATUS "COM registry JSON CLI passed.")
