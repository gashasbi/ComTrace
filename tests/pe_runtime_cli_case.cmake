if(NOT DEFINED COMTRACE_EXE OR NOT DEFINED TEST_DIR)
    message(FATAL_ERROR "COMTRACE_EXE and TEST_DIR are required.")
endif()

if(NOT EXISTS "${COMTRACE_EXE}")
    message(FATAL_ERROR "ComTrace executable not found: ${COMTRACE_EXE}")
endif()

file(MAKE_DIRECTORY "${TEST_DIR}")
set(missing_etl "${TEST_DIR}/missing-pe-runtime-input.etl")
file(REMOVE "${missing_etl}")

function(assert_cli_error label expected)
    execute_process(
        COMMAND "${COMTRACE_EXE}" --inspect "${missing_etl}" ${ARGN}
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 20
    )
    string(CONCAT combined "${output}" "${error}")
    if(NOT "${result}" STREQUAL "1")
        message(FATAL_ERROR "${label}: expected exit code 1, received '${result}'. Output: ${combined}")
    endif()
    string(FIND "${combined}" "${expected}" found)
    if(found EQUAL -1)
        message(FATAL_ERROR "${label}: expected diagnostic was not found. Output: ${combined}")
    endif()
endfunction()

function(assert_cli_reaches_etl label)
    execute_process(
        COMMAND "${COMTRACE_EXE}" --inspect "${missing_etl}" ${ARGN}
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 20
    )
    string(CONCAT combined "${output}" "${error}")
    if(NOT "${result}" STREQUAL "1")
        message(FATAL_ERROR "${label}: expected missing ETL failure with exit code 1, received '${result}'. Output: ${combined}")
    endif()
    string(FIND "${combined}" "Unable to access ETL input path." found)
    if(found EQUAL -1)
        message(FATAL_ERROR "${label}: options were not accepted before ETL access. Output: ${combined}")
    endif()
endfunction()

assert_cli_error(
    "PE image without analysis JSON"
    "--pe-image requires --analysis-json, --pid, and --generation."
    --pe-image application.exe --pid 1234 --generation 1
)
assert_cli_error(
    "missing PE image path"
    "--pe-image requires exactly one non-empty path."
    --analysis-json --pe-image
)
assert_cli_error(
    "missing PID"
    "--pe-image requires --analysis-json, --pid, and --generation."
    --analysis-json --pe-image application.exe --generation 1
)
assert_cli_error(
    "missing generation"
    "--pe-image requires --analysis-json, --pid, and --generation."
    --analysis-json --pe-image application.exe --pid 1234
)
assert_cli_error(
    "zero PID"
    "--pid requires one non-zero decimal process ID."
    --analysis-json --pe-image application.exe --pid 0 --generation 1
)
assert_cli_error(
    "overflow PID"
    "--pid requires one non-zero decimal process ID."
    --analysis-json --pe-image application.exe --pid 4294967296 --generation 1
)
assert_cli_error(
    "invalid PID"
    "--pid requires one non-zero decimal process ID."
    --analysis-json --pe-image application.exe --pid abc --generation 1
)
assert_cli_error(
    "zero generation"
    "--generation requires one non-zero decimal process generation."
    --analysis-json --pe-image application.exe --pid 1234 --generation 0
)
assert_cli_error(
    "invalid generation"
    "--generation requires one non-zero decimal process generation."
    --analysis-json --pe-image application.exe --pid 1234 --generation 0x1
)
assert_cli_error(
    "overflow generation"
    "--generation requires one non-zero decimal process generation."
    --analysis-json --pe-image application.exe --pid 1234 --generation 18446744073709551616
)
assert_cli_error(
    "duplicate PID"
    "--pid requires one non-zero decimal process ID."
    --analysis-json --pe-image application.exe --pid 1234 --pid 1235 --generation 1
)
assert_cli_error(
    "duplicate generation"
    "--generation requires one non-zero decimal process generation."
    --analysis-json --pe-image application.exe --pid 1234 --generation 1 --generation 2
)
assert_cli_error(
    "duplicate PE image"
    "--pe-image requires exactly one non-empty path."
    --analysis-json --pe-image first.exe --pe-image second.exe --pid 1234 --generation 1
)
assert_cli_error(
    "PID without PE image"
    "--pid and --generation can only be used with --pe-image."
    --analysis-json --pid 1234 --generation 1
)

assert_cli_reaches_etl(
    "canonical combined option order"
    --analysis-json --pe-image application.exe --pid 1234 --generation 1
)
assert_cli_reaches_etl(
    "alternate combined option order"
    --generation 1 --pid 1234 --pe-image application.exe --analysis-json
)
assert_cli_reaches_etl(
    "legacy analysis JSON option"
    --analysis-json
)

message(STATUS "PE runtime correlation CLI argument validation passed.")
