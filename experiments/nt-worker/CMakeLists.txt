cmake_minimum_required(VERSION 3.25)
project(wani_feasibility LANGUAGES C CXX)
if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "This experiment requires MSVC x64")
endif()
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreaded)
set(WASM3_SOURCE_DIR "" CACHE PATH "Pinned wasm3 checkout")
set(GUEST_HEADER_DIR "" CACHE PATH "Directory containing guest_bytes.h")
set(WINE_SOURCE_FILE "" CACHE FILEPATH "Pinned WINE large_int.c")
if(NOT EXISTS "${WASM3_SOURCE_DIR}/source/wasm3.h")
    message(FATAL_ERROR "Set WASM3_SOURCE_DIR to the pinned checkout")
endif()
add_subdirectory("${WASM3_SOURCE_DIR}/source" wasm3)
target_compile_definitions(m3 PUBLIC
    NDEBUG d_m3HasWin32Host=0 d_m3HasPosixHost=0 d_m3GuardedMemory=0
    d_m3HasFloat=0 d_m3NoFloatDynamic=0 d_m3VerboseErrorMessages=0
    d_m3HasAtomics=0 d_m3HasStackSwitching=0 d_m3HasExceptionHandling=0
    d_m3HasSnapshots=0 d_m3HasMemory64=0 d_m3HasMultiMemory=0
    d_m3HasTypedRefs=0 d_m3HasWideArithmetic=0
    M3_THREAD_LOCAL= _CRT_SECURE_NO_WARNINGS)
target_compile_options(m3 PRIVATE /O2 /GS- /Zl /Gy /GL /utf-8 /Zc:preprocessor)
add_executable(nt_worker worker.cpp nt_support.cpp unavailable.c)
target_include_directories(nt_worker PRIVATE "${GUEST_HEADER_DIR}")
target_compile_options(nt_worker PRIVATE /O2 /GS- /Zl /Gy /GL /GR- /utf-8)
target_link_libraries(nt_worker PRIVATE m3 ntdll "${GUEST_HEADER_DIR}/ntdll_crt.lib")
target_link_options(nt_worker PRIVATE /NODEFAULTLIB /ENTRY:worker_entry
    /SUBSYSTEM:NATIVE /OPT:REF /LTCG /STACK:8388608,8388608 /MAP)
add_executable(launch_worker launcher.cpp)
target_link_libraries(launch_worker PRIVATE ntdll)
enable_testing()
add_test(NAME nt_worker COMMAND launch_worker $<TARGET_FILE:nt_worker>)
set_tests_properties(nt_worker PROPERTIES TIMEOUT 20)
if(WINE_SOURCE_FILE)
    target_compile_definitions(nt_worker PRIVATE WANI_TEST_WINE)
    add_executable(wine_reference "${WINE_SOURCE_FILE}"
        ../wine-integer/cases.c ../wine-integer/reference_main.c)
    target_include_directories(wine_reference PRIVATE ../wine-integer/include "${GUEST_HEADER_DIR}")
    target_compile_options(wine_reference PRIVATE /utf-8)
    add_test(NAME wine_native_reference COMMAND wine_reference)
endif()

