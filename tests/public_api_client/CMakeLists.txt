cmake_minimum_required(VERSION 3.21)

project(ComTraceInstalledClient LANGUAGES C)

find_package(ComTrace 0.4 CONFIG REQUIRED)

add_executable(ComTraceInstalledClient main.c)
target_link_libraries(ComTraceInstalledClient PRIVATE
    ComTrace::DataModel
    ComTrace::LifetimeInstrumentation
    ComTrace::DdeInstrumentation
)

add_executable(ComTraceInstalledV040Client main.c)
target_include_directories(ComTraceInstalledV040Client BEFORE PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/api_baseline/v0.4.0/include"
)
target_link_libraries(ComTraceInstalledV040Client PRIVATE
    ComTrace::DataModel
    ComTrace::LifetimeInstrumentation
    ComTrace::DdeInstrumentation
)
