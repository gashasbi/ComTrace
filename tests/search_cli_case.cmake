if(NOT DEFINED COMTRACE_EXE OR NOT DEFINED TEST_DIR)
    message(FATAL_ERROR "COMTRACE_EXE and TEST_DIR are required.")
endif()

if(NOT EXISTS "${COMTRACE_EXE}")
    message(FATAL_ERROR "ComTrace executable not found: ${COMTRACE_EXE}")
endif()

file(MAKE_DIRECTORY "${TEST_DIR}")
set(missing_etl "${TEST_DIR}/missing-search-input.etl")
file(REMOVE "${missing_etl}")

function(assert_search_failure label expected)
    execute_process(
        COMMAND "${COMTRACE_EXE}" --search "${missing_etl}" ${ARGN}
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 30
    )

    string(CONCAT combined "${output}" "${error}")
    if(NOT "${result}" STREQUAL "1")
        message(FATAL_ERROR "${label}: expected exit code 1, received '${result}'. Output: ${combined}")
    endif()

    string(FIND "${combined}" "${expected}" found)
    if(found EQUAL -1)
        message(FATAL_ERROR "${label}: expected diagnostic was not found: '${expected}'. Output: ${combined}")
    endif()
endfunction()

function(assert_search_reaches_input label)
    execute_process(
        COMMAND "${COMTRACE_EXE}" --search "${missing_etl}" ${ARGN}
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE error
        TIMEOUT 30
    )

    string(CONCAT combined "${output}" "${error}")
    if(NOT "${result}" STREQUAL "1")
        message(FATAL_ERROR "${label}: expected the missing ETL to fail with exit code 1, received '${result}'. Output: ${combined}")
    endif()

    string(FIND "${combined}" "Unable to access ETL input path." found)
    if(found EQUAL -1)
        message(FATAL_ERROR "${label}: arguments were not accepted before ETL access. Output: ${combined}")
    endif()
endfunction()

foreach(option
    --provider
    --event-id
    --pid
    --tid
    --clsid
    --iid
    --activity-id
    --oid
    --lifetime-id
    --property
    --equals
    --contains
    --greater-than
    --greater-or-equal
    --less-than
    --less-or-equal
    --max-events
)
    assert_search_failure("missing value for ${option}" "Missing value for ${option}." "${option}")
endforeach()

assert_search_failure("invalid provider GUID" "Invalid provider GUID." --provider invalid)
assert_search_failure("invalid event ID" "Invalid event ID." --event-id 65536)
assert_search_failure("nonnumeric event ID" "Invalid event ID." --event-id abc)
assert_search_failure("negative process ID" "Invalid process ID." --pid -1)
assert_search_failure("overflow process ID" "Invalid process ID." --pid 4294967296)
assert_search_failure("nonnumeric thread ID" "Invalid thread ID." --tid abc)
assert_search_failure("invalid CLSID" "Invalid CLSID." --clsid invalid)
assert_search_failure("invalid IID" "Invalid IID." --iid invalid)
assert_search_failure("invalid Activity ID" "Invalid Activity ID." --activity-id invalid)
assert_search_failure("zero OID" "Invalid OID." --oid 0)
assert_search_failure("overflow OID" "Invalid OID." --oid 18446744073709551616)
assert_search_failure("zero lifetime ID" "Invalid lifetime object ID." --lifetime-id 0)
assert_search_failure("invalid lifetime ID" "Invalid lifetime object ID." --lifetime-id invalid)
assert_search_failure("invalid property selector" "Invalid property array selector." --property "Values[1][2]" --equals 1)
assert_search_failure("property index above maximum" "Invalid property array index." --property "Values[4096]" --equals 1)
assert_search_failure("empty property array index" "Invalid property array index." --property "Values[]" --equals 1)
assert_search_failure("property without comparison" "Use --property with exactly one comparison operator." --property DisplayName)
assert_search_failure("comparison without property" "Use --property with exactly one comparison operator." --equals Trace)
assert_search_failure("repeated property" "Invalid or repeated property name." --property DisplayName --equals Trace --property Other --equals Value)
assert_search_failure("repeated comparison" "Invalid or repeated property comparison value." --property DisplayName --equals Trace --contains ace)
assert_search_failure("conflicting COM and OLE filters" "Use either --com or --ole, not both." --com --ole)
assert_search_failure("unknown option" "Unknown search option: --unknown" --unknown)

assert_search_reaches_input("default search")
assert_search_reaches_input("provider GUID filter" --provider "{BF406804-6AFA-46E7-8A48-6C357E1D6D61}")
assert_search_reaches_input("event ID maximum" --event-id 65535)
assert_search_reaches_input("process ID maximum" --pid 4294967295)
assert_search_reaches_input("thread ID" --tid 1)
assert_search_reaches_input("CLSID filter" --clsid "{00112233-4455-6677-8899-AABBCCDDEEFF}")
assert_search_reaches_input("IID filter" --iid "{10213243-5465-7687-98A9-BACBDCEDFE0F}")
assert_search_reaches_input("Activity ID filter" --activity-id "{20314253-6475-8697-A8B9-CADBECFD0E1F}")
assert_search_reaches_input("hexadecimal OID filter" --oid 0x1122334455667788)
assert_search_reaches_input("lifetime ID filter" --lifetime-id 1)
assert_search_reaches_input("minimum result limit" --max-events 1)
assert_search_reaches_input("maximum result limit" --max-events 10000)
assert_search_reaches_input("COM-only filter" --com)
assert_search_reaches_input("OLE-only filter" --ole)
assert_search_reaches_input("maximum property array index" --property "Values[4095]" --equals 1)

foreach(operator equals contains greater-than greater-or-equal less-than less-or-equal)
    assert_search_reaches_input("property operator ${operator}" --property DisplayName "--${operator}" Trace)
endforeach()

assert_search_reaches_input(
    "combined search filters"
    --provider "{BF406804-6AFA-46E7-8A48-6C357E1D6D61}"
    --event-id 65535
    --pid 4294967295
    --tid 1
    --clsid "{00112233-4455-6677-8899-AABBCCDDEEFF}"
    --iid "{10213243-5465-7687-98A9-BACBDCEDFE0F}"
    --activity-id "{20314253-6475-8697-A8B9-CADBECFD0E1F}"
    --oid 0x1122334455667788
    --lifetime-id 1
    --property DisplayName
    --equals ComTrace
    --max-events 10000
)

message(STATUS "Search CLI argument validation passed.")
