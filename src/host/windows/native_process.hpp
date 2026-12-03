// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <windows.h>
#include <winternl.h>

namespace wani {
// Native x64 process-creation ABI, validated on Windows build 26100.
// Field layout reference: winsiderss/phnt ntpsapi.h, PS_CREATE_INFO and PS_ATTRIBUTE.
struct CreateInfo {
    SIZE_T size;
    ULONG state;
    union {
        struct { ULONG flags; ACCESS_MASK additional_access; } initial;
        HANDLE failure_handle;
        struct {
            ULONG flags;
            HANDLE file, section;
            ULONGLONG parameters;
            ULONG parameters32, parameter_flags;
            ULONGLONG peb;
            ULONG peb32;
            ULONGLONG manifest;
            ULONG manifest_size;
        } success;
    };
};
struct ProcessAttribute {
    ULONG_PTR attribute;
    SIZE_T size;
    void* value;
    SIZE_T* returned;
};
struct ProcessAttributes {
    SIZE_T size;
    ProcessAttribute attributes[4];
};
static_assert(sizeof(CreateInfo) == 88);
static_assert(sizeof(ProcessAttribute) == 32 && sizeof(ProcessAttributes) == 136);
}

extern "C" __declspec(dllimport) NTSTATUS NTAPI NtCreateUserProcess(PHANDLE, PHANDLE,
    ACCESS_MASK, ACCESS_MASK, POBJECT_ATTRIBUTES, POBJECT_ATTRIBUTES, ULONG, ULONG,
    PRTL_USER_PROCESS_PARAMETERS, wani::CreateInfo*, wani::ProcessAttributes*);
