cmake_minimum_required(VERSION 3.25)
project(wani_wasm3_package LANGUAGES C)

if(NOT WIN32 OR NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
    message(FATAL_ERROR "The WANI wasm3 package requires Windows x64 and clang-cl")
endif()
set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreaded)
set(CMAKE_C_STANDARD 11)

include(FetchContent)
FetchContent_Declare(wasm3
    GIT_REPOSITORY https://github.com/wasm3/wasm3.git
    GIT_TAG 28ecb9af6d2040e474a70f7cb7f43666740141fb
    SOURCE_SUBDIR source)
FetchContent_MakeAvailable(wasm3)
target_sources(m3 PRIVATE bridge.c)
target_include_directories(m3 PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../src")
target_compile_definitions(m3 PRIVATE _CRT_SECURE_NO_WARNINGS d_m3HasStackSwitching=0)
set_target_properties(m3 PROPERTIES OUTPUT_NAME wani-wasm3)

install(TARGETS m3 ARCHIVE DESTINATION lib)
install(FILES wani_wasm3.h "${wasm3_SOURCE_DIR}/source/wasm3.h"
    "${wasm3_SOURCE_DIR}/source/wasm3_defs.h" DESTINATION include)
install(FILES "${wasm3_SOURCE_DIR}/LICENSE" DESTINATION .)
