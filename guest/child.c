/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "winnls.h"
#include <wchar.h>

typedef struct ChildReference {
    struct ChildReference* next;
    uint32_t id;
    unsigned references;
} ChildReference;
static RTL_CRITICAL_SECTION child_lock = {.LockCount = -1};
static ChildReference* children;

DWORD WINAPI WaitForInputIdle(HANDLE process, DWORD timeout)
{
    (void)timeout;
    wani_process_state state;
    const NTSTATUS status = wani_is_child(process, FALSE) ?
        wani_child_query(process, FALSE, PROCESS_QUERY_LIMITED_INFORMATION, &state) :
        wani_check_process_access(process, PROCESS_QUERY_LIMITED_INFORMATION);
    SetLastError(status ? RtlNtStatusToDosError(status) : ERROR_NOT_GUI_PROCESS);
    return WAIT_FAILED;
}

BOOL WINAPI CreateProcessInternalW(HANDLE token, const WCHAR* application, WCHAR* command,
    SECURITY_ATTRIBUTES* process_attributes, SECURITY_ATTRIBUTES* thread_attributes, BOOL inherit,
    DWORD flags, void* environment, const WCHAR* directory, STARTUPINFOW* startup,
    PROCESS_INFORMATION* result, HANDLE* new_token)
{
    if (!startup || !result || startup->cb < sizeof(*startup) || (!application && (!command || !*command))) {
        SetLastError(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (token || new_token || flags & ~(CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS | CREATE_NO_WINDOW) ||
        (process_attributes && process_attributes->lpSecurityDescriptor) ||
        (thread_attributes && thread_attributes->lpSecurityDescriptor)) {
        SetLastError(ERROR_NOT_SUPPORTED); return FALSE;
    }
    WCHAR executable[4096], extracted[4096], default_command[4098];
    if (!application) {
        const WCHAR* source = command;
        while (*source == ' ' || *source == '\t') ++source;
        const BOOL quoted = *source == '"';
        if (quoted) ++source;
        unsigned used = 0;
        while (*source && (quoted ? *source != '"' : *source != ' ' && *source != '\t')) {
            if (used + 1 == ARRAYSIZE(extracted)) { SetLastError(ERROR_FILENAME_EXCED_RANGE); return FALSE; }
            extracted[used++] = *source++;
        }
        extracted[used] = 0;
        application = extracted;
    }
    DWORD length = SearchPathW(NULL, application, NULL, ARRAYSIZE(executable), executable, NULL);
    if (!length) length = SearchPathW(NULL, application, L".exe", ARRAYSIZE(executable), executable, NULL);
    if (!length || length >= ARRAYSIZE(executable)) { SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }
    if (!command || !*command) {
        if (swprintf(default_command, ARRAYSIZE(default_command), L"\"%ls\"", application) < 0) {
            SetLastError(ERROR_FILENAME_EXCED_RANGE); return FALSE;
        }
        command = default_command;
    }
    WCHAR* wide_environment = environment;
    if (environment && !(flags & CREATE_UNICODE_ENVIRONMENT)) {
        const char* source = environment;
        unsigned bytes = 0;
        while (bytes + 1 < WANI_MAX_ENVIRONMENT_BYTES && (source[bytes] || source[bytes + 1])) ++bytes;
        if (bytes + 1 == WANI_MAX_ENVIRONMENT_BYTES) { SetLastError(ERROR_ENVVAR_NOT_FOUND); return FALSE; }
        bytes += 2;
        const int units = MultiByteToWideChar(CP_ACP, 0, source, bytes, NULL, 0);
        wide_environment = RtlAllocateHeap(GetProcessHeap(), 0, units * sizeof(WCHAR));
        if (!wide_environment) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        MultiByteToWideChar(CP_ACP, 0, source, bytes, wide_environment, units);
    }
    UNICODE_STRING image, arguments, cwd;
    RtlInitUnicodeString(&image, executable);
    RtlInitUnicodeString(&arguments, command);
    RtlInitUnicodeString(&cwd, directory);
    RTL_USER_PROCESS_PARAMETERS* parameters = NULL;
    NTSTATUS status = RtlCreateProcessParametersEx(&parameters, &image, NULL, directory ? &cwd : NULL,
        &arguments, wide_environment, NULL, NULL, NULL, NULL, PROCESS_PARAMS_FLAG_NORMALIZED);
    if (wide_environment != environment) RtlFreeHeap(GetProcessHeap(), 0, wide_environment);
    if (status) return set_ntstatus(status);
    parameters->dwFlags = startup->dwFlags;
    parameters->ConsoleHandle = flags & (DETACHED_PROCESS | CREATE_NO_WINDOW) ? NULL :
        NtCurrentTeb()->Peb->ProcessParameters->ConsoleHandle;
    if (startup->dwFlags & STARTF_USESTDHANDLES) {
        parameters->hStdInput = startup->hStdInput;
        parameters->hStdOutput = startup->hStdOutput;
        parameters->hStdError = startup->hStdError;
    }
    OBJECT_ATTRIBUTES process_object, thread_object;
    InitializeObjectAttributes(&process_object, NULL, process_attributes && process_attributes->bInheritHandle ? OBJ_INHERIT : 0, NULL, NULL);
    InitializeObjectAttributes(&thread_object, NULL, thread_attributes && thread_attributes->bInheritHandle ? OBJ_INHERIT : 0, NULL, NULL);
    PS_CREATE_INFO creation = {0};
    creation.Size = sizeof(creation);
    CLIENT_ID identity;
    PS_ATTRIBUTE_LIST attributes = {.TotalLength = sizeof(attributes), .Attributes = {
        {.Attribute = PS_ATTRIBUTE_CLIENT_ID, .Size = sizeof(identity), .ValuePtr = &identity}}};
    HANDLE process, thread;
    status = NtCreateUserProcess(&process, &thread, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS,
        &process_object, &thread_object, inherit ? PROCESS_CREATE_FLAGS_INHERIT_HANDLES : 0,
        flags & CREATE_SUSPENDED ? THREAD_CREATE_FLAGS_CREATE_SUSPENDED : 0, parameters, &creation, &attributes);
    RtlDestroyProcessParameters(parameters);
    if (!status) *result = (PROCESS_INFORMATION){process, thread, HandleToULong(identity.UniqueProcess), HandleToULong(identity.UniqueThread)};
    return set_ntstatus(status);
}

static RTL_CRITICAL_SECTION* lock_children(void)
{
    RtlEnterCriticalSection(&child_lock);
    return &child_lock;
}
static ChildReference* find_child(uint32_t id)
{
    for (ChildReference* child = children; child; child = child->next) if (child->id == id) return child;
    return NULL;
}
static NTSTATUS reference_child(const void* context, uint32_t* id)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_children();
    ChildReference* child = find_child(*(const uint32_t*)context);
    if (!child) return STATUS_INVALID_HANDLE;
    ++child->references;
    *id = child->id;
    return STATUS_SUCCESS;
}
NTSTATUS wani_child_close(uint32_t id)
{
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_children();
    ChildReference** link = &children;
    while (*link && (*link)->id != id) link = &(*link)->next;
    if (!*link) return STATUS_INVALID_HANDLE;
    ChildReference* child = *link;
    if (!--child->references) {
        const NTSTATUS status = (NTSTATUS)wani_process_close(id);
        if (status) return status;
        *link = child->next;
        RtlFreeHeap(GetProcessHeap(), 0, child);
    }
    return STATUS_SUCCESS;
}
BOOL wani_is_child(HANDLE handle, BOOL thread)
{
    uint32_t id;
    return !wani_object_id(handle, thread ? WANI_OBJECT_CHILD_THREAD : WANI_OBJECT_CHILD_PROCESS, 0, &id);
}
NTSTATUS wani_child_query(HANDLE handle, BOOL thread, ACCESS_MASK access, wani_process_state* state)
{
    uint32_t id;
    NTSTATUS status = wani_object_id(handle, thread ? WANI_OBJECT_CHILD_THREAD : WANI_OBJECT_CHILD_PROCESS, access, &id);
    if (status) return status;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_children();
    return find_child(id) ? (NTSTATUS)wani_process_query(id, state) : STATUS_INVALID_HANDLE;
}
NTSTATUS wani_child_resume(HANDLE handle, ULONG* previous)
{
    uint32_t id, count;
    NTSTATUS status = wani_object_id(handle, WANI_OBJECT_CHILD_THREAD, THREAD_SUSPEND_RESUME, &id);
    if (status) return status;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_children();
    if (!find_child(id)) return STATUS_INVALID_HANDLE;
    status = (NTSTATUS)wani_process_resume(id, &count);
    if (!status && previous) *previous = count;
    return status;
}
NTSTATUS wani_child_terminate(HANDLE handle, ULONG code)
{
    uint32_t id;
    NTSTATUS status = wani_object_id(handle, WANI_OBJECT_CHILD_PROCESS, PROCESS_TERMINATE, &id);
    if (status) return status;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_children();
    return find_child(id) ? (NTSTATUS)wani_process_terminate(id, code) : STATUS_INVALID_HANDLE;
}
static const WCHAR* parameter_text(const RTL_USER_PROCESS_PARAMETERS* parameters, const UNICODE_STRING* text)
{
    if (!text->Buffer) return NULL;
    return parameters->Flags & PROCESS_PARAMS_FLAG_NORMALIZED ? text->Buffer :
        (const WCHAR*)((const unsigned char*)parameters + (uintptr_t)text->Buffer);
}
static BOOL valid_attributes(const OBJECT_ATTRIBUTES* attributes)
{
    return !attributes || (attributes->Length == sizeof(*attributes) && !attributes->ObjectName &&
        !attributes->RootDirectory && !attributes->SecurityDescriptor && !attributes->SecurityQualityOfService &&
        !(attributes->Attributes & ~OBJ_INHERIT));
}

static void free_inheritance(unsigned char** data)
{
    RtlFreeHeap(GetProcessHeap(), 0, *data);
}

#ifdef WANI_NATIVE_PE
static NTSTATUS child_image_info(const UNICODE_STRING* name, SECTION_IMAGE_INFORMATION* info)
{
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, (UNICODE_STRING*)name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    IO_STATUS_BLOCK io;
    HANDLE file;
    NTSTATUS status = NtOpenFile(&file, FILE_GENERIC_READ, &attributes, &io, FILE_SHARE_READ,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    if (status) return status;
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS64 nt;
    LARGE_INTEGER offset = {0};
    status = NtReadFile(file, NULL, NULL, NULL, &io, &dos, sizeof(dos), &offset, NULL);
    if (!status && (io.Information != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < sizeof(dos)))
        status = STATUS_INVALID_IMAGE_FORMAT;
    if (!status) {
        offset.QuadPart = dos.e_lfanew;
        status = NtReadFile(file, NULL, NULL, NULL, &io, &nt, sizeof(nt), &offset, NULL);
        if (!status && (io.Information != sizeof(nt) || nt.Signature != IMAGE_NT_SIGNATURE ||
            nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC))
            status = STATUS_INVALID_IMAGE_FORMAT;
    }
    NtClose(file);
    if (status) return status;
    memset(info, 0, sizeof(*info));
    info->TransferAddress = (void*)(uintptr_t)(nt.OptionalHeader.ImageBase + nt.OptionalHeader.AddressOfEntryPoint);
    info->MaximumStackSize = nt.OptionalHeader.SizeOfStackReserve;
    info->CommittedStackSize = nt.OptionalHeader.SizeOfStackCommit;
    info->SubSystemType = nt.OptionalHeader.Subsystem;
    info->MajorSubsystemVersion = nt.OptionalHeader.MajorSubsystemVersion;
    info->MinorSubsystemVersion = nt.OptionalHeader.MinorSubsystemVersion;
    info->MajorOperatingSystemVersion = nt.OptionalHeader.MajorOperatingSystemVersion;
    info->MinorOperatingSystemVersion = nt.OptionalHeader.MinorOperatingSystemVersion;
    info->ImageCharacteristics = nt.FileHeader.Characteristics;
    info->DllCharacteristics = nt.OptionalHeader.DllCharacteristics;
    info->Machine = nt.FileHeader.Machine;
    info->ImageContainsCode = !!nt.OptionalHeader.SizeOfCode;
    info->CheckSum = nt.OptionalHeader.CheckSum;
    return STATUS_SUCCESS;
}
#endif

NTSTATUS WINAPI NtCreateUserProcess(HANDLE* process, HANDLE* thread, ACCESS_MASK process_access,
    ACCESS_MASK thread_access, OBJECT_ATTRIBUTES* process_attributes, OBJECT_ATTRIBUTES* thread_attributes,
    ULONG process_flags, ULONG thread_flags, RTL_USER_PROCESS_PARAMETERS* parameters,
    PS_CREATE_INFO* information, PS_ATTRIBUTE_LIST* attributes)
{
    if (!process || !thread || !parameters || !information) return STATUS_ACCESS_VIOLATION;
    if (parameters->ConsoleHandle == (HANDLE)(LONG_PTR)-1 &&
        NtCurrentTeb()->Peb->ProcessParameters->ConsoleHandle) return STATUS_NOT_SUPPORTED;
    if (information->Size != sizeof(*information) || information->State != PsCreateInitialState)
        return STATUS_INVALID_PARAMETER;
    if (!valid_attributes(process_attributes) || !valid_attributes(thread_attributes)) return STATUS_INVALID_PARAMETER;
    const ULONG allowed_process_flags = PROCESS_CREATE_FLAGS_INHERIT_HANDLES
#ifdef WANI_NATIVE_PE
        | PROCESS_CREATE_FLAGS_SUSPENDED
#endif
        ;
    if ((process_flags & ~allowed_process_flags) ||
        (thread_flags & ~THREAD_CREATE_FLAGS_CREATE_SUSPENDED)) return STATUS_NOT_SUPPORTED;
    if ((process_access & ~PROCESS_ALL_ACCESS) || (thread_access & ~THREAD_ALL_ACCESS)) return STATUS_ACCESS_DENIED;
    if (process_access & PROCESS_QUERY_INFORMATION) process_access |= PROCESS_QUERY_LIMITED_INFORMATION;
    if (thread_access & THREAD_QUERY_INFORMATION) thread_access |= THREAD_QUERY_LIMITED_INFORMATION;
    UNICODE_STRING image = parameters->ImagePathName;
    const WCHAR* image_text = parameter_text(parameters, &image);
    CLIENT_ID* client = NULL;
    SIZE_T* client_size = NULL;
#ifdef WANI_NATIVE_PE
    SECTION_IMAGE_INFORMATION* image_info = NULL;
    SIZE_T* image_info_size = NULL;
#endif
    const HANDLE* handle_list = NULL;
    SIZE_T handle_count = 0;
    if (attributes) {
        const SIZE_T header = offsetof(PS_ATTRIBUTE_LIST, Attributes);
        if (attributes->TotalLength < header || (attributes->TotalLength - header) % sizeof(PS_ATTRIBUTE) ||
            attributes->TotalLength > header + 16 * sizeof(PS_ATTRIBUTE)) return STATUS_INVALID_PARAMETER;
        for (SIZE_T i = 0; i < (attributes->TotalLength - header) / sizeof(PS_ATTRIBUTE); ++i) {
            PS_ATTRIBUTE* item = &attributes->Attributes[i];
            if (item->Attribute == PS_ATTRIBUTE_CLIENT_ID) {
                if (client || item->Size != sizeof(*client) || !item->ValuePtr) return STATUS_INVALID_PARAMETER;
                client = item->ValuePtr;
                client_size = item->ReturnLength;
            } else if (item->Attribute == PS_ATTRIBUTE_IMAGE_NAME) {
                if (!item->ValuePtr || !item->Size || item->Size > UINT16_MAX || (item->Size & 1)) return STATUS_INVALID_PARAMETER;
                image_text = item->ValuePtr;
                image.Length = image.MaximumLength = item->Size;
            } else if (item->Attribute == PS_ATTRIBUTE_HANDLE_LIST) {
                if (handle_list || !item->Size || item->Size % sizeof(HANDLE) || !item->ValuePtr ||
                    item->Size / sizeof(HANDLE) > 4096 || !(process_flags & PROCESS_CREATE_FLAGS_INHERIT_HANDLES))
                    return STATUS_INVALID_PARAMETER;
                handle_list = item->ValuePtr;
                handle_count = item->Size / sizeof(HANDLE);
#ifdef WANI_NATIVE_PE
            } else if (item->Attribute == PS_ATTRIBUTE_IMAGE_INFO) {
                if (image_info || item->Size != sizeof(*image_info) || !item->ValuePtr) return STATUS_INVALID_PARAMETER;
                image_info = item->ValuePtr;
                image_info_size = item->ReturnLength;
#endif
            } else return STATUS_NOT_SUPPORTED;
        }
    }
#ifdef WANI_NATIVE_PE
    if (image_info) {
        const UNICODE_STRING nt_image = {image.Length, image.Length, (WCHAR*)image_text};
        const NTSTATUS status = child_image_info(&nt_image, image_info);
        if (status) return status;
        if (image_info_size) *image_info_size = sizeof(*image_info);
    }
    if (image.Length >= 4 * sizeof(WCHAR) && !memcmp(image_text, L"\\??\\", 4 * sizeof(WCHAR))) {
        image_text += 4;
        image.Length -= 4 * sizeof(WCHAR);
    }
#endif
    const UNICODE_STRING* strings[] = {&image, &parameters->CommandLine, &parameters->CurrentDirectory.DosPath};
    const WCHAR* values[] = {image_text, parameter_text(parameters, &parameters->CommandLine),
        parameter_text(parameters, &parameters->CurrentDirectory.DosPath)};
    uint64_t bytes = sizeof(wani_process_start);
    for (unsigned i = 0; i < ARRAYSIZE(strings); ++i) {
        if ((strings[i]->Length & 1) || strings[i]->Length > strings[i]->MaximumLength ||
            (strings[i]->Length && !values[i])) return STATUS_INVALID_PARAMETER;
        bytes += strings[i]->Length;
    }
    if (!image.Length) return STATUS_INVALID_PARAMETER;
    static const WCHAR empty[2];
    const WCHAR* environment = parameters->Environment ? parameters->Environment : empty;
    SIZE_T units = 0;
    while (units + 1 < WANI_MAX_ENVIRONMENT_BYTES / sizeof(WCHAR) && (environment[units] || environment[units + 1])) ++units;
    if (units + 1 == WANI_MAX_ENVIRONMENT_BYTES / sizeof(WCHAR)) return STATUS_NAME_TOO_LONG;
    const SIZE_T environment_bytes = (units + 2) * sizeof(WCHAR);
    bytes += environment_bytes;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* inheritance_lock = wani_inheritance_lock();
    __attribute__((cleanup(free_inheritance))) unsigned char* inherited = NULL;
    ULONG inherited_bytes;
    NTSTATUS status = wani_inheritance_pack((process_flags & PROCESS_CREATE_FLAGS_INHERIT_HANDLES) && !handle_list,
        handle_list, handle_count, parameters, &inherited, &inherited_bytes);
    if (status) return status;
    bytes += inherited_bytes;
    if (bytes > WANI_MAX_TRANSFER_BYTES) return STATUS_NAME_TOO_LONG;
    unsigned char* request = RtlAllocateHeap(GetProcessHeap(), 0, bytes);
    if (!request) return STATUS_NO_MEMORY;
    const BOOL detached = !parameters->ConsoleHandle || parameters->ConsoleHandle == (HANDLE)(LONG_PTR)-1 ||
        parameters->ConsoleHandle == (HANDLE)(LONG_PTR)-2 ||
        parameters->ConsoleHandle == (HANDLE)(LONG_PTR)-4;
    const wani_process_start header = {sizeof(header), !!(thread_flags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED) |
        (detached ? WANI_PROCESS_DETACHED : 0),
        image.Length, parameters->CommandLine.Length, parameters->CurrentDirectory.DosPath.Length,
        environment_bytes, inherited_bytes};
    memcpy(request, &header, sizeof(header));
    unsigned char* cursor = request + sizeof(header);
    for (unsigned i = 0; i < ARRAYSIZE(strings); ++i) {
        if (strings[i]->Length) memcpy(cursor, values[i], strings[i]->Length);
        cursor += strings[i]->Length;
    }
    memcpy(cursor, environment, environment_bytes);
    memcpy(cursor + environment_bytes, inherited, inherited_bytes);
    ChildReference* reference = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(*reference));
    if (!reference) { RtlFreeHeap(GetProcessHeap(), 0, request); return STATUS_NO_MEMORY; }
    wani_process_created child;
    status = (NTSTATUS)wani_process_spawn(request, bytes, &child);
    RtlFreeHeap(GetProcessHeap(), 0, request);
    if (status) { RtlFreeHeap(GetProcessHeap(), 0, reference); return status; }
    {
        __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = lock_children();
        *reference = (ChildReference){children, child.handle, 1};
        children = reference;
    }
    HANDLE process_handle = NULL, thread_handle = NULL;
    status = wani_create_object(WANI_OBJECT_CHILD_PROCESS, 0, process_access,
        process_attributes ? process_attributes->Attributes : 0, reference_child, &child.handle, NULL, &process_handle);
    if (!status) status = wani_create_object(WANI_OBJECT_CHILD_THREAD, 0, thread_access,
        thread_attributes ? thread_attributes->Attributes : 0, reference_child, &child.handle, NULL, &thread_handle);
    if (status) {
        wani_process_terminate(child.handle, ERROR_NOT_ENOUGH_MEMORY);
        if (process_handle) NtClose(process_handle);
    } else {
        *process = process_handle;
        *thread = thread_handle;
        information->State = PsCreateSuccess;
        memset(&information->SuccessState, 0, sizeof(information->SuccessState));
        information->SuccessState.CurrentParameterFlags = parameters->Flags;
        if (client) *client = (CLIENT_ID){ULongToHandle(child.process_id), ULongToHandle(child.thread_id)};
        if (client_size) *client_size = sizeof(CLIENT_ID);
    }
    wani_child_close(child.handle);
    return status;
}
