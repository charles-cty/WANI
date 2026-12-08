/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Process parameter layout adapted from Wine dlls/ntdll/env.c.
 */
#include "wine-host.h"

static void relocate_parameters(RTL_USER_PROCESS_PARAMETERS* p, BOOL normalize)
{
    WCHAR** fields[] = {&p->CurrentDirectory.DosPath.Buffer, &p->DllPath.Buffer,
        &p->ImagePathName.Buffer, &p->CommandLine.Buffer, &p->WindowTitle.Buffer,
        &p->Desktop.Buffer, &p->ShellInfo.Buffer, &p->RuntimeInfo.Buffer};
    for (unsigned i = 0; i < ARRAYSIZE(fields); ++i) {
        const uintptr_t value = (uintptr_t)*fields[i];
        if (value) *fields[i] = (WCHAR*)(normalize ? value + (uintptr_t)p : value - (uintptr_t)p);
    }
    if (normalize) p->Flags |= PROCESS_PARAMS_FLAG_NORMALIZED;
    else p->Flags &= ~PROCESS_PARAMS_FLAG_NORMALIZED;
}

RTL_USER_PROCESS_PARAMETERS* WINAPI RtlNormalizeProcessParams(RTL_USER_PROCESS_PARAMETERS* p)
{
    if (p && !(p->Flags & PROCESS_PARAMS_FLAG_NORMALIZED)) relocate_parameters(p, TRUE);
    return p;
}

RTL_USER_PROCESS_PARAMETERS* WINAPI RtlDeNormalizeProcessParams(RTL_USER_PROCESS_PARAMETERS* p)
{
    if (p && (p->Flags & PROCESS_PARAMS_FLAG_NORMALIZED)) relocate_parameters(p, FALSE);
    return p;
}

NTSTATUS WINAPI RtlCreateProcessParametersEx(RTL_USER_PROCESS_PARAMETERS** result,
    const UNICODE_STRING* image, const UNICODE_STRING* dll, const UNICODE_STRING* directory,
    const UNICODE_STRING* command, WCHAR* environment, const UNICODE_STRING* title,
    const UNICODE_STRING* desktop, const UNICODE_STRING* shell, const UNICODE_STRING* runtime, ULONG flags)
{
    if (!result || !image) return STATUS_INVALID_PARAMETER;
    if (flags & ~PROCESS_PARAMS_FLAG_NORMALIZED) return STATUS_INVALID_PARAMETER;
    RtlAcquirePebLock();
    __attribute__((cleanup(wani_peb_unlock))) int lock = 0;
    const RTL_USER_PROCESS_PARAMETERS* current = NtCurrentTeb()->Peb->ProcessParameters;
    const UNICODE_STRING empty = RTL_CONSTANT_STRING(L""), null = {0};
    WCHAR directory_buffer[MAX_PATH];
    UNICODE_STRING cwd;
    if (directory) cwd = *directory;
    else {
        const ULONG bytes = RtlGetCurrentDirectory_U(sizeof(directory_buffer), directory_buffer);
        if (bytes >= sizeof(directory_buffer)) return STATUS_NAME_TOO_LONG;
        cwd = (UNICODE_STRING){bytes, sizeof(directory_buffer), directory_buffer};
    }
    if (cwd.Length >= MAX_PATH * sizeof(WCHAR)) return STATUS_NAME_TOO_LONG;
    cwd.MaximumLength = MAX_PATH * sizeof(WCHAR);
    const UNICODE_STRING* sources[] = {&cwd, dll ? dll : &null, image, command ? command : image,
        title ? title : &empty, desktop ? desktop : &empty, shell ? shell : &empty, runtime ? runtime : &null};
    SIZE_T bytes = sizeof(RTL_USER_PROCESS_PARAMETERS);
    for (unsigned i = 0; i < ARRAYSIZE(sources); ++i) {
        const UNICODE_STRING* s = sources[i];
        if ((s->Length & 1) || s->Length > s->MaximumLength || (s->Length && !s->Buffer))
            return STATUS_INVALID_PARAMETER;
        bytes += (s->MaximumLength + sizeof(void*) - 1) & ~(sizeof(void*) - 1);
    }
    if (!environment) environment = current->Environment;
    SIZE_T environment_bytes = 0;
    if (environment) {
        const SIZE_T limit = WANI_MAX_ENVIRONMENT_BYTES / sizeof(WCHAR);
        SIZE_T units = 0;
        while (units + 1 < limit && (environment[units] || environment[units + 1])) ++units;
        if (units + 1 == limit) return STATUS_NAME_TOO_LONG;
        environment_bytes = (units + 2) * sizeof(WCHAR);
    }
    const SIZE_T aligned_environment = (environment_bytes + sizeof(void*) - 1) & ~(sizeof(void*) - 1);
    RTL_USER_PROCESS_PARAMETERS* p = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, bytes + aligned_environment);
    if (!p) return STATUS_NO_MEMORY;
    p->AllocationSize = p->Size = bytes;
    p->Flags = PROCESS_PARAMS_FLAG_NORMALIZED;
    p->ConsoleFlags = current->ConsoleFlags;
    p->EnvironmentSize = aligned_environment;
    UNICODE_STRING* destinations[] = {&p->CurrentDirectory.DosPath, &p->DllPath, &p->ImagePathName,
        &p->CommandLine, &p->WindowTitle, &p->Desktop, &p->ShellInfo, &p->RuntimeInfo};
    char* data = (char*)(p + 1);
    for (unsigned i = 0; i < ARRAYSIZE(sources); ++i) {
        *destinations[i] = *sources[i];
        destinations[i]->Buffer = sources[i]->MaximumLength ? (WCHAR*)data : NULL;
        if (sources[i]->Length) memcpy(data, sources[i]->Buffer, sources[i]->Length);
        data += (sources[i]->MaximumLength + sizeof(void*) - 1) & ~(sizeof(void*) - 1);
    }
    if (environment_bytes) p->Environment = memcpy(data, environment, environment_bytes);
    if (!(flags & PROCESS_PARAMS_FLAG_NORMALIZED)) RtlDeNormalizeProcessParams(p);
    *result = p;
    return STATUS_SUCCESS;
}

void WINAPI RtlDestroyProcessParameters(RTL_USER_PROCESS_PARAMETERS* p)
{
    RtlFreeHeap(GetProcessHeap(), 0, p);
}
