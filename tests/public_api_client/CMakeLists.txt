cmake_minimum_required(VERSION 3.21)

project(ComTraceInstalledClient LANGUAGES C)

find_package(ComTrace 0.4 CONFIG REQUIRED)

add_executable(ComTraceInstalledClient main.c)
target_link_libraries(ComTraceInstalledClient PRIVATE
    ComTrace::DataModel
    ComTrace::LifetimeInstrumentation
    ComTrace::DdeInstrumentation
)
