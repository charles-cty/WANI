/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "common/registry_service.h"
#include <string.h>
#include <wchar.h>
#include "winreg.h"
#include "winnls.h"

static NTSTATUS registry_string(UNICODE_STRING* string, const WCHAR* name)
{
    const SIZE_T units = name ? wcslen(name) : 0;
    if (units > WANI_REGISTRY_MAX_NAME_BYTES / sizeof(WCHAR)) return STATUS_NAME_TOO_LONG;
    string->Length = string->MaximumLength = (USHORT)(units * sizeof(WCHAR));
    string->Buffer = (WCHAR*)name;
    return STATUS_SUCCESS;
}

static void free_registry_buffer(void* pointer)
{
    void* allocation;
    memcpy(&allocation, pointer, sizeof(allocation));
    if (allocation) RtlFreeHeap(GetProcessHeap(), 0, allocation);
}

static ACCESS_MASK registry_access(ACCESS_MASK access)
{
    const ACCESS_MASK allowed = KEY_ALL_ACCESS;
    if (access & GENERIC_ALL) access = (access & ~GENERIC_ALL) | allowed;
    if (access & GENERIC_READ) access = (access & ~GENERIC_READ) | KEY_READ;
    if (access & GENERIC_WRITE) access = (access & ~GENERIC_WRITE) | KEY_WRITE;
    if (access & GENERIC_EXECUTE) access = (access & ~GENERIC_EXECUTE) | KEY_EXECUTE;
    if (access & MAXIMUM_ALLOWED) access = (access & ~MAXIMUM_ALLOWED) | allowed;
    return access;
}

static NTSTATUS call_registry(uint32_t operation, uint32_t key, uint32_t argument, uint32_t extra,
    const UNICODE_STRING* name, const void* data, ULONG data_bytes, void* output, ULONG capacity,
    wani_registry_result* result)
{
    const ULONG name_bytes = name ? name->Length : 0;
    if (name && ((name_bytes & 1) || name_bytes > name->MaximumLength || (name_bytes && !name->Buffer)))
        return STATUS_INVALID_PARAMETER;
    if ((data_bytes && !data) || (capacity && !output)) return STATUS_ACCESS_VIOLATION;
    const wani_registry_request request = {operation, key, argument, extra, name_bytes, data_bytes};
    if (name_bytes > WANI_REGISTRY_MAX_NAME_BYTES ||
        data_bytes > WANI_MAX_TRANSFER_BYTES - sizeof(request) - name_bytes)
        return STATUS_INVALID_BUFFER_SIZE;
    const ULONG total = sizeof(request) + name_bytes + data_bytes;
    const ULONG limit = WANI_MAX_TRANSFER_BYTES - sizeof(*result);
    if (capacity > limit) capacity = limit;
    *result = (wani_registry_result){0};
    if (total == sizeof(request))
        return (NTSTATUS)wani_registry_service(&request, total, output, capacity, result);
    __attribute__((cleanup(free_registry_buffer))) unsigned char* buffer =
        RtlAllocateHeap(GetProcessHeap(), 0, total);
    if (!buffer) return STATUS_NO_MEMORY;
    memcpy(buffer, &request, sizeof(request));
    if (name_bytes) memcpy(buffer + sizeof(request), name->Buffer, name_bytes);
    if (data_bytes) memcpy(buffer + sizeof(request) + name_bytes, data, data_bytes);
    return (NTSTATUS)wani_registry_service(buffer, total, output, capacity, result);
}

NTSTATUS wani_registry_close(uint32_t id)
{
    wani_registry_result result;
    return call_registry(WANI_REGISTRY_CLOSE, id, 0, 0, NULL, NULL, 0, NULL, 0, &result);
}

static uint32_t win_root(HKEY key)
{
    switch ((uint32_t)(uintptr_t)key) {
    case (uint32_t)(uintptr_t)HKEY_LOCAL_MACHINE: return WANI_REGISTRY_WIN_ROOT + WANI_REGISTRY_LOCAL_MACHINE;
    case (uint32_t)(uintptr_t)HKEY_USERS: return WANI_REGISTRY_WIN_ROOT + WANI_REGISTRY_USERS;
    case (uint32_t)(uintptr_t)HKEY_CURRENT_USER: return WANI_REGISTRY_WIN_ROOT + WANI_REGISTRY_CURRENT_USER;
    case (uint32_t)(uintptr_t)HKEY_CLASSES_ROOT: return WANI_REGISTRY_WIN_ROOT + WANI_REGISTRY_CLASSES_ROOT;
    case (uint32_t)(uintptr_t)HKEY_CURRENT_CONFIG: return WANI_REGISTRY_WIN_ROOT + WANI_REGISTRY_CURRENT_CONFIG;
    default: return 0;
    }
}

static NTSTATUS key_id(HANDLE key, ACCESS_MASK access, BOOL win32, uint32_t* id)
{
    if (win32 && (*id = win_root(key))) return STATUS_SUCCESS;
    return wani_object_id(key, WANI_OBJECT_REGISTRY, access, id);
}

typedef struct {
    UNICODE_STRING name;
    ULONG operation, parent, options, disposition;
    ACCESS_MASK access;
} RegistryOpen;

static NTSTATUS create_registry_object(const void* opaque, uint32_t* id)
{
    RegistryOpen* open = (RegistryOpen*)opaque;
    wani_registry_result result;
    const NTSTATUS status = call_registry(open->operation, open->parent, open->access, open->options,
        &open->name, NULL, 0, NULL, 0, &result);
    if (!status) {
        *id = result.value;
        open->disposition = result.disposition;
    }
    return status;
}

static NTSTATUS open_registry(HANDLE* result, uint32_t parent, const UNICODE_STRING* name,
    ACCESS_MASK access, ULONG attributes, BOOL create, ULONG options, ULONG* disposition)
{
    if (!result || !name) return STATUS_ACCESS_VIOLATION;
    if (attributes & OBJ_INHERIT) return STATUS_NOT_SUPPORTED;
    access = registry_access(access);
    RegistryOpen parameters = {*name, create ? WANI_REGISTRY_CREATE : WANI_REGISTRY_OPEN,
        parent, options, 0, access};
    const NTSTATUS status = wani_create_object(WANI_OBJECT_REGISTRY, 0, access & ~(KEY_WOW64_32KEY | KEY_WOW64_64KEY),
        attributes, create_registry_object, &parameters, NULL, result);
    if (!status && disposition) *disposition = parameters.disposition;
    return status;
}

static BOOL strip_root(UNICODE_STRING* name, const WCHAR* text, BOOL insensitive)
{
    UNICODE_STRING prefix;
    RtlInitUnicodeString(&prefix, text);
    if (name->Length < prefix.Length || RtlCompareUnicodeStrings(prefix.Buffer, prefix.Length / sizeof(WCHAR),
        name->Buffer, prefix.Length / sizeof(WCHAR), insensitive)) return FALSE;
    const USHORT units = prefix.Length / sizeof(WCHAR);
    USHORT separators = 0;
    if (name->Length > prefix.Length) {
        if (name->Buffer[units] != '\\' || name->Length == prefix.Length + sizeof(WCHAR)) return FALSE;
        separators = sizeof(WCHAR);
    }
    name->Length -= prefix.Length + separators;
    name->MaximumLength -= prefix.Length + separators;
    name->Buffer += units + separators / sizeof(WCHAR);
    return TRUE;
}

static NTSTATUS nt_open(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes,
    BOOL create, ULONG options, ULONG* disposition)
{
    if (!result || !attributes || !attributes->ObjectName) return STATUS_ACCESS_VIOLATION;
    if (attributes->Length != sizeof(*attributes)) return STATUS_INVALID_PARAMETER;
    if (attributes->SecurityDescriptor || attributes->SecurityQualityOfService ||
        (attributes->Attributes & ~(OBJ_CASE_INSENSITIVE | OBJ_INHERIT)))
        return STATUS_NOT_SUPPORTED;
    UNICODE_STRING name = *attributes->ObjectName;
    if ((name.Length & 1) || name.Length > name.MaximumLength || (name.Length && !name.Buffer))
        return STATUS_INVALID_PARAMETER;
    uint32_t parent;
    if (attributes->RootDirectory) {
        const NTSTATUS status = key_id(attributes->RootDirectory, create ? KEY_CREATE_SUB_KEY : 0, FALSE, &parent);
        if (status) return status;
    } else {
        const BOOL insensitive = (attributes->Attributes & OBJ_CASE_INSENSITIVE) != 0;
        if (strip_root(&name, L"\\Registry\\Machine", insensitive)) parent = WANI_REGISTRY_LOCAL_MACHINE;
        else if (strip_root(&name, L"\\Registry\\User", insensitive)) parent = WANI_REGISTRY_USERS;
        else return STATUS_OBJECT_PATH_NOT_FOUND;
    }
    return open_registry(result, parent, &name, access, attributes->Attributes, create, options, disposition);
}

NTSTATUS WINAPI NtOpenKey(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes)
{
    return nt_open(result, access, attributes, FALSE, 0, NULL);
}

NTSTATUS WINAPI NtOpenKeyEx(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes, ULONG options)
{
    return options ? STATUS_NOT_SUPPORTED : NtOpenKey(result, access, attributes);
}

NTSTATUS WINAPI NtCreateKey(HANDLE* result, ACCESS_MASK access, const OBJECT_ATTRIBUTES* attributes,
    ULONG title, const UNICODE_STRING* class_name, ULONG options, ULONG* disposition)
{
    if ((class_name && class_name->Length) || (options & ~REG_OPTION_VOLATILE)) return STATUS_NOT_SUPPORTED;
    if (title) return STATUS_INVALID_PARAMETER;
    return nt_open(result, access, attributes, TRUE, options, disposition);
}

static NTSTATUS query_registry(HANDLE key, BOOL win32, ACCESS_MASK access, uint32_t operation,
    ULONG kind, ULONG index, const UNICODE_STRING* name, void* data, ULONG capacity, ULONG* required)
{
    if (!required) return STATUS_ACCESS_VIOLATION;
    uint32_t id;
    NTSTATUS status = key_id(key, access, win32, &id);
    if (status) return status;
    wani_registry_result result;
    status = call_registry(operation, id, kind, index, name, NULL, 0, data, capacity, &result);
    *required = result.value;
    return status;
}

NTSTATUS WINAPI NtQueryKey(HANDLE key, KEY_INFORMATION_CLASS kind, void* data, DWORD capacity, DWORD* required)
{
    return query_registry(key, FALSE, (kind == KeyNameInformation || kind == KeyHandleTagsInformation) ? 0 : KEY_QUERY_VALUE,
        WANI_REGISTRY_QUERY_KEY, kind, 0, NULL, data, capacity, required);
}

NTSTATUS WINAPI NtSetInformationKey(HANDLE key, int kind, void* data, ULONG bytes)
{
    if (kind != 5) return STATUS_INVALID_INFO_CLASS;
    if (bytes != sizeof(ULONG)) return STATUS_INFO_LENGTH_MISMATCH;
    if (!data) return STATUS_ACCESS_VIOLATION;
    uint32_t id;
    NTSTATUS status = key_id(key, 0, FALSE, &id);
    if (status) return status;
    ULONG tags;
    memcpy(&tags, data, sizeof(tags));
    wani_registry_result result;
    return call_registry(WANI_REGISTRY_SET_TAGS, id, tags, 0, NULL, NULL, 0, NULL, 0, &result);
}

typedef struct {
    uint32_t key;
    HANDLE event;
    void* io;
    unsigned width;
    LONG gate;
} Watch;

static void watch_status(Watch* watch, NTSTATUS status)
{
    const uint64_t words[2] = {(uint32_t)status, 0};
    memcpy(watch->io, words, 2 * watch->width);
}

static DWORD WINAPI poll_watch(void* context)
{
    Watch* watch = context;
    while (!__atomic_load_n(&watch->gate, __ATOMIC_ACQUIRE)) Sleep(1);
    if (watch->gate > 0) {
        wani_registry_result result;
        NTSTATUS status;
        while ((status = call_registry(WANI_REGISTRY_POLL, watch->key, 0, 0, NULL, NULL, 0, NULL, 0,
            &result)) == STATUS_PENDING) Sleep(2);
        watch_status(watch, status == STATUS_INVALID_HANDLE ? STATUS_NOTIFY_CLEANUP : status);
        NtSetEvent(watch->event, NULL);
    }
    NtClose(watch->event);
    RtlFreeHeap(GetProcessHeap(), 0, watch);
    return 0;
}

NTSTATUS WINAPI NtNotifyChangeKey(HANDLE key, HANDLE event, PIO_APC_ROUTINE apc, void* context,
    IO_STATUS_BLOCK* io, ULONG filter, BOOLEAN subtree, void* buffer, ULONG size, BOOLEAN async)
{
    if (!io) return STATUS_ACCESS_VIOLATION;
    if (!async || !event || apc || context || buffer || size) return STATUS_NOT_SUPPORTED;
    return wani_watch_key(key, event, io, filter, subtree, sizeof(void*));
}

NTSTATUS wani_watch_key(HANDLE key, HANDLE event, void* io, ULONG filter, BOOLEAN subtree, unsigned width)
{
    if (!io) return STATUS_ACCESS_VIOLATION;
    uint32_t id, ignored;
    NTSTATUS status = key_id(key, KEY_NOTIFY, FALSE, &id);
    if (!status) status = wani_object_id(event, WANI_OBJECT_EVENT, EVENT_MODIFY_STATE, &ignored);
    if (status) return status;
    Watch* watch = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*watch));
    if (!watch) return STATUS_NO_MEMORY;
    watch->key = id;
    watch->io = io;
    watch->width = width;
    status = NtDuplicateObject(GetCurrentProcess(), event, GetCurrentProcess(), &watch->event, 0, 0, DUPLICATE_SAME_ACCESS);
    HANDLE worker = status ? NULL : CreateThread(NULL, 0, poll_watch, watch, 0, NULL);
    if (!worker) {
        if (!status) NtClose(watch->event);
        RtlFreeHeap(GetProcessHeap(), 0, watch);
        return status ? status : STATUS_INSUFFICIENT_RESOURCES;
    }
    NtClose(worker);
    wani_registry_result result;
    status = call_registry(WANI_REGISTRY_WATCH, id, filter & ~0x10000000u, !!subtree, NULL, NULL, 0, NULL, 0, &result);
    if (!status) {
        NtResetEvent(watch->event, NULL);
        watch_status(watch, STATUS_PENDING);
    }
    __atomic_store_n(&watch->gate, status ? -1 : 1, __ATOMIC_RELEASE);
    return status ? status : STATUS_PENDING;
}

NTSTATUS WINAPI NtEnumerateKey(HANDLE key, ULONG index, KEY_INFORMATION_CLASS kind, void* data,
    DWORD capacity, DWORD* required)
{
    return query_registry(key, FALSE, KEY_ENUMERATE_SUB_KEYS, WANI_REGISTRY_ENUM_KEY, kind, index, NULL,
        data, capacity, required);
}

NTSTATUS WINAPI NtQueryValueKey(HANDLE key, const UNICODE_STRING* name, KEY_VALUE_INFORMATION_CLASS kind,
    void* data, DWORD capacity, DWORD* required)
{
    if (!name) return STATUS_ACCESS_VIOLATION;
    return query_registry(key, FALSE, KEY_QUERY_VALUE, WANI_REGISTRY_QUERY_VALUE, kind, 0, name,
        data, capacity, required);
}

NTSTATUS WINAPI NtEnumerateValueKey(HANDLE key, ULONG index, KEY_VALUE_INFORMATION_CLASS kind,
    void* data, ULONG capacity, ULONG* required)
{
    return query_registry(key, FALSE, KEY_QUERY_VALUE, WANI_REGISTRY_ENUM_VALUE, kind, index, NULL,
        data, capacity, required);
}

static NTSTATUS modify_registry(HANDLE key, BOOL win32, ACCESS_MASK access, ULONG operation,
    ULONG type, const UNICODE_STRING* name, const void* data, ULONG bytes)
{
    uint32_t id;
    const NTSTATUS status = key_id(key, access, win32, &id);
    if (status) return status;
    wani_registry_result result;
    return call_registry(operation, id, type, 0, name, data, bytes, NULL, 0, &result);
}

NTSTATUS WINAPI NtSetValueKey(HANDLE key, const UNICODE_STRING* name, ULONG title, ULONG type,
    const void* data, ULONG bytes)
{
    if (!name) return STATUS_ACCESS_VIOLATION;
    if (title) return STATUS_INVALID_PARAMETER;
    return modify_registry(key, FALSE, KEY_SET_VALUE, WANI_REGISTRY_SET_VALUE, type, name, data, bytes);
}

NTSTATUS WINAPI NtDeleteValueKey(HANDLE key, const UNICODE_STRING* name)
{
    if (!name) return STATUS_ACCESS_VIOLATION;
    return modify_registry(key, FALSE, KEY_SET_VALUE, WANI_REGISTRY_DELETE_VALUE, 0, name, NULL, 0);
}

NTSTATUS WINAPI NtDeleteKey(HANDLE key)
{
    return modify_registry(key, FALSE, DELETE, WANI_REGISTRY_DELETE_KEY, 0, NULL, NULL, 0);
}

NTSTATUS WINAPI NtFlushKey(HANDLE key)
{
    return modify_registry(key, FALSE, 0, WANI_REGISTRY_FLUSH, 0, NULL, NULL, 0);
}

NTSTATUS WINAPI RtlOpenCurrentUser(ACCESS_MASK access, HANDLE* result)
{
    UNICODE_STRING name = {0};
    return open_registry(result, WANI_REGISTRY_CURRENT_USER, &name, access, 0, FALSE, 0, NULL);
}

static LSTATUS win_status(NTSTATUS status)
{
    if (status == STATUS_BUFFER_TOO_SMALL || status == STATUS_BUFFER_OVERFLOW) return ERROR_MORE_DATA;
    if (status == STATUS_OBJECT_TYPE_MISMATCH) return ERROR_INVALID_HANDLE;
    return RtlNtStatusToDosErrorNoTeb(status);
}

static LSTATUS win_open(HKEY key, const WCHAR* name, REGSAM access, BOOL create, DWORD options,
    HKEY* result, DWORD* disposition)
{
    if (!result) return ERROR_INVALID_PARAMETER;
    if (options & ~REG_OPTION_VOLATILE) return ERROR_NOT_SUPPORTED;
    uint32_t parent;
    NTSTATUS status = key_id(key, create ? KEY_CREATE_SUB_KEY : 0, TRUE, &parent);
    if (status) return win_status(status);
    if (!create && (!name || !*name) && win_root(key)) {
        *result = key;
        return ERROR_SUCCESS;
    }
    UNICODE_STRING string;
    status = registry_string(&string, name);
    if (status) return win_status(status);
    return win_status(open_registry((HANDLE*)result, parent, &string, access, 0, create, options, disposition));
}

LSTATUS WINAPI RegOpenKeyExW(HKEY key, const WCHAR* name, DWORD options, REGSAM access, HKEY* result)
{
    if (options) return ERROR_NOT_SUPPORTED;
    return win_open(key, name, access, FALSE, 0, result, NULL);
}

LSTATUS WINAPI RegCreateKeyExW(HKEY key, const WCHAR* name, DWORD reserved, WCHAR* class_name,
    DWORD options, REGSAM access, SECURITY_ATTRIBUTES* attributes, HKEY* result, DWORD* disposition)
{
    if (reserved) return ERROR_INVALID_PARAMETER;
    if ((class_name && *class_name) || (attributes && (attributes->lpSecurityDescriptor || attributes->bInheritHandle)))
        return ERROR_NOT_SUPPORTED;
    return win_open(key, name, access, TRUE, options, result, disposition);
}

LSTATUS WINAPI RegOpenCurrentUser(REGSAM access, HKEY* result)
{
    const UNICODE_STRING empty = {0};
    return win_status(open_registry((HANDLE*)result, WANI_REGISTRY_WIN_ROOT + WANI_REGISTRY_CURRENT_USER,
        &empty, access, 0, FALSE, 0, NULL));
}

LSTATUS WINAPI RegCloseKey(HKEY key)
{
    if (win_root(key)) return ERROR_SUCCESS;
    uint32_t id;
    const NTSTATUS status = key_id(key, 0, FALSE, &id);
    return win_status(status ? status : NtClose(key));
}

LSTATUS WINAPI RegOverridePredefKey(HKEY root, HKEY key)
{
    const uint32_t parent = win_root(root);
    if (!parent) return ERROR_INVALID_HANDLE;
    uint32_t id = 0;
    ACCESS_MASK access = 0;
    __attribute__((cleanup(wani_critical_section_release))) RTL_CRITICAL_SECTION* lock = wani_inheritance_lock();
    if (key) {
        const NTSTATUS status = wani_registry_handle(key, &id, &access);
        if (status) return win_status(status);
    }
    wani_registry_result result;
    return win_status(call_registry(WANI_REGISTRY_OVERRIDE, parent, id,
        access, NULL, NULL, 0, NULL, 0, &result));
}

LSTATUS WINAPI RegFlushKey(HKEY key)
{
    return win_status(modify_registry(key, TRUE, 0, WANI_REGISTRY_FLUSH, 0, NULL, NULL, 0));
}

LSTATUS WINAPI RegSetValueExW(HKEY key, const WCHAR* name, DWORD reserved, DWORD type,
    const BYTE* data, DWORD bytes)
{
    if (reserved) return ERROR_INVALID_PARAMETER;
    UNICODE_STRING string;
    const NTSTATUS status = registry_string(&string, name);
    return win_status(status ? status :
        modify_registry(key, TRUE, KEY_SET_VALUE, WANI_REGISTRY_SET_VALUE, type, &string, data, bytes));
}

LSTATUS WINAPI RegDeleteValueW(HKEY key, const WCHAR* name)
{
    UNICODE_STRING string;
    const NTSTATUS status = registry_string(&string, name);
    return win_status(status ? status :
        modify_registry(key, TRUE, KEY_SET_VALUE, WANI_REGISTRY_DELETE_VALUE, 0, &string, NULL, 0));
}

LSTATUS WINAPI RegDeleteKeyExW(HKEY key, const WCHAR* name, REGSAM access, DWORD reserved)
{
    if (!name || !*name || reserved || (access & ~(KEY_WOW64_32KEY | KEY_WOW64_64KEY)))
        return ERROR_INVALID_PARAMETER;
    HKEY opened;
    LSTATUS error = RegOpenKeyExW(key, name, 0, access | DELETE, &opened);
    if (error) return error;
    error = win_status(NtDeleteKey(opened));
    RegCloseKey(opened);
    return error;
}

LSTATUS WINAPI RegDeleteKeyW(HKEY key, const WCHAR* name)
{
    return RegDeleteKeyExW(key, name, 0, 0);
}

static LSTATUS read_value(HKEY key, const WCHAR* name, DWORD index, BOOL enumerate,
    KEY_VALUE_FULL_INFORMATION** result)
{
    UNICODE_STRING string;
    NTSTATUS status = registry_string(&string, name);
    if (status) return win_status(status);
    const ULONG operation = enumerate ? WANI_REGISTRY_ENUM_VALUE : WANI_REGISTRY_QUERY_VALUE;
    const ULONG limit = WANI_MAX_TRANSFER_BYTES - sizeof(wani_registry_result);
    ULONG bytes = 256;
    for (;;) {
        KEY_VALUE_FULL_INFORMATION* value = RtlAllocateHeap(GetProcessHeap(), 0, bytes);
        if (!value) return ERROR_NOT_ENOUGH_MEMORY;
        ULONG required;
        status = query_registry(key, TRUE, KEY_QUERY_VALUE, operation, KeyValueFullInformation,
            index, &string, value, bytes, &required);
        if (!status) {
            *result = value;
            return ERROR_SUCCESS;
        }
        RtlFreeHeap(GetProcessHeap(), 0, value);
        if ((status != STATUS_BUFFER_TOO_SMALL && status != STATUS_BUFFER_OVERFLOW) ||
            required <= bytes || required > limit) return win_status(status);
        bytes = required;
    }
}

static BOOL string_value(DWORD type)
{
    return type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ;
}

static LSTATUS copy_value(const KEY_VALUE_FULL_INFORMATION* value, BOOL ansi, DWORD* type, BYTE* data, DWORD* bytes)
{
    if (type) *type = value->Type;
    if (!bytes) return data ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS;
    const DWORD capacity = *bytes;
    const BYTE* source = (const BYTE*)value + value->DataOffset;
    DWORD length = value->DataLength;
    if (ansi && length && string_value(value->Type)) {
        const int units = length / sizeof(WCHAR);
        const int converted = units ? WideCharToMultiByte(CP_ACP, 0, (const WCHAR*)source, units,
            NULL, 0, NULL, NULL) : 0;
        if (!converted && units) return GetLastError();
        length = (DWORD)converted;
        if (data && length && capacity >= length && !WideCharToMultiByte(CP_ACP, 0,
            (const WCHAR*)source, units, (char*)data, converted, NULL, NULL)) return GetLastError();
    } else if (data && length && capacity >= length) {
        memcpy(data, source, length);
    }
    *bytes = length;
    if (data && capacity < length) return ERROR_MORE_DATA;
    if (data && length && string_value(value->Type)) {
        if (ansi) {
            if (capacity > length && data[length - 1]) data[length] = 0;
        } else if (!(length % sizeof(WCHAR)) && capacity - length >= sizeof(WCHAR)) {
            memset(data + length, 0, sizeof(WCHAR));
        }
    }
    return ERROR_SUCCESS;
}

static LSTATUS query_value(HKEY key, const WCHAR* name, DWORD* type, BYTE* data, DWORD* bytes, BOOL ansi)
{
    if (data && !bytes) return ERROR_INVALID_PARAMETER;
    __attribute__((cleanup(free_registry_buffer))) KEY_VALUE_FULL_INFORMATION* value = NULL;
    const LSTATUS error = read_value(key, name, 0, FALSE, &value);
    return error ? error : copy_value(value, ansi, type, data, bytes);
}

LSTATUS WINAPI RegQueryValueExW(HKEY key, const WCHAR* name, DWORD* reserved,
    DWORD* type, BYTE* data, DWORD* bytes)
{
    if (reserved) return ERROR_INVALID_PARAMETER;
    return query_value(key, name, type, data, bytes, FALSE);
}

static LSTATUS copy_name(const WCHAR* value, ULONG units, void* output, DWORD* size, BOOL ansi)
{
    if (!size || !output) return ERROR_INVALID_PARAMETER;
    if (ansi) {
        const int needed = units ? WideCharToMultiByte(CP_ACP, 0, value, units, NULL, 0, NULL, NULL) : 0;
        if (units && !needed) return GetLastError();
        if (*size <= (DWORD)needed) return ERROR_MORE_DATA;
        if (units && !WideCharToMultiByte(CP_ACP, 0, value, units, output, needed, NULL, NULL))
            return GetLastError();
        ((char*)output)[needed] = 0;
        *size = needed;
    } else {
        if (*size <= units) return ERROR_MORE_DATA;
        memcpy(output, value, units * sizeof(WCHAR));
        ((WCHAR*)output)[units] = 0;
        *size = units;
    }
    return ERROR_SUCCESS;
}

static LSTATUS enum_value(HKEY key, DWORD index, void* name, DWORD* name_size, DWORD* type,
    BYTE* data, DWORD* bytes, BOOL ansi)
{
    if (!name || !name_size || (data && !bytes)) return ERROR_INVALID_PARAMETER;
    __attribute__((cleanup(free_registry_buffer))) KEY_VALUE_FULL_INFORMATION* value = NULL;
    LSTATUS error = read_value(key, NULL, index, TRUE, &value);
    if (error) return error;
    error = copy_value(value, ansi, type, data, bytes);
    if (error) return error;
    return copy_name(value->Name, value->NameLength / sizeof(WCHAR), name, name_size, ansi);
}

LSTATUS WINAPI RegEnumValueW(HKEY key, DWORD index, WCHAR* name, DWORD* name_size, DWORD* reserved,
    DWORD* type, BYTE* data, DWORD* bytes)
{
    if (reserved) return ERROR_INVALID_PARAMETER;
    return enum_value(key, index, name, name_size, type, data, bytes, FALSE);
}

static LSTATUS enum_key(HKEY key, DWORD index, void* name, DWORD* name_size, void* class_name,
    DWORD* class_size, FILETIME* time, BOOL ansi)
{
    if (!name || !name_size || (class_name && !class_size)) return ERROR_INVALID_PARAMETER;
    const ULONG capacity = WANI_MAX_TRANSFER_BYTES - sizeof(wani_registry_result);
    __attribute__((cleanup(free_registry_buffer))) KEY_NODE_INFORMATION* node = RtlAllocateHeap(GetProcessHeap(), 0, capacity);
    if (!node) return ERROR_NOT_ENOUGH_MEMORY;
    ULONG required;
    NTSTATUS status = query_registry(key, TRUE, KEY_ENUMERATE_SUB_KEYS, WANI_REGISTRY_ENUM_KEY,
        KeyNodeInformation, index, NULL, node, capacity, &required);
    if (status) return win_status(status);
    LSTATUS error = copy_name(node->Name, node->NameLength / sizeof(WCHAR), name, name_size, ansi);
    if (error) return error;
    const WCHAR* node_class = node->ClassLength ? (const WCHAR*)((const BYTE*)node + node->ClassOffset) : L"";
    if (class_name) error = copy_name(node_class, node->ClassLength / sizeof(WCHAR), class_name, class_size, ansi);
    else if (class_size) *class_size = node->ClassLength / sizeof(WCHAR);
    if (!error && time) memcpy(time, &node->LastWriteTime, sizeof(*time));
    return error;
}

LSTATUS WINAPI RegEnumKeyExW(HKEY key, DWORD index, WCHAR* name, DWORD* name_size,
    DWORD* reserved, WCHAR* class_name, DWORD* class_size, FILETIME* time)
{
    if (reserved) return ERROR_INVALID_PARAMETER;
    return enum_key(key, index, name, name_size, class_name, class_size, time, FALSE);
}

static LSTATUS query_info(HKEY key, void* class_name, DWORD* class_size, DWORD* subkeys,
    DWORD* max_subkey, DWORD* max_class, DWORD* values, DWORD* max_value, DWORD* max_data,
    DWORD* security, FILETIME* time, BOOL ansi)
{
    if (class_name && !class_size) return ERROR_INVALID_PARAMETER;
    const ULONG capacity = WANI_MAX_TRANSFER_BYTES - sizeof(wani_registry_result);
    __attribute__((cleanup(free_registry_buffer))) KEY_FULL_INFORMATION* info = RtlAllocateHeap(GetProcessHeap(), 0, capacity);
    if (!info) return ERROR_NOT_ENOUGH_MEMORY;
    ULONG required;
    const NTSTATUS status = query_registry(key, TRUE, KEY_QUERY_VALUE, WANI_REGISTRY_QUERY_KEY,
        KeyFullInformation, 0, NULL, info, capacity, &required);
    if (status) return win_status(status);
    if (subkeys) *subkeys = info->SubKeys;
    if (max_subkey) *max_subkey = info->MaxNameLen / sizeof(WCHAR);
    if (max_class) *max_class = info->MaxClassLen / sizeof(WCHAR);
    if (values) *values = info->Values;
    if (max_value) *max_value = info->MaxValueNameLen / sizeof(WCHAR);
    if (max_data) *max_data = info->MaxValueDataLen;
    if (security) *security = 0;
    if (time) memcpy(time, &info->LastWriteTime, sizeof(*time));
    const WCHAR* key_class = info->ClassLength ? (const WCHAR*)((const BYTE*)info + info->ClassOffset) : L"";
    if (class_name) return copy_name(key_class, info->ClassLength / sizeof(WCHAR), class_name, class_size, ansi);
    if (class_size) *class_size = info->ClassLength / sizeof(WCHAR);
    return ERROR_SUCCESS;
}

LSTATUS WINAPI RegQueryInfoKeyW(HKEY key, WCHAR* class_name, DWORD* class_size, DWORD* reserved,
    DWORD* subkeys, DWORD* max_subkey, DWORD* max_class, DWORD* values, DWORD* max_value,
    DWORD* max_data, DWORD* security, FILETIME* time)
{
    if (reserved) return ERROR_INVALID_PARAMETER;
    return query_info(key, class_name, class_size, subkeys, max_subkey, max_class, values,
        max_value, max_data, security, time, FALSE);
}

static LSTATUS wide_string(const char* source, int bytes, WCHAR** result, DWORD* units)
{
    *result = NULL;
    if (units) *units = 0;
    if (!source || !bytes) return ERROR_SUCCESS;
    const int needed = MultiByteToWideChar(CP_ACP, 0, source, bytes, NULL, 0);
    if (!needed) return GetLastError();
    WCHAR* value = RtlAllocateHeap(GetProcessHeap(), 0, (SIZE_T)needed * sizeof(WCHAR));
    if (!value) return ERROR_NOT_ENOUGH_MEMORY;
    *result = value;
    if (!MultiByteToWideChar(CP_ACP, 0, source, bytes, value, needed)) return GetLastError();
    if (units) *units = needed;
    return ERROR_SUCCESS;
}

LSTATUS WINAPI RegOpenKeyExA(HKEY key, const char* name, DWORD options, REGSAM access, HKEY* result)
{
    __attribute__((cleanup(free_registry_buffer))) WCHAR* wide = NULL;
    const LSTATUS error = wide_string(name, -1, &wide, NULL);
    return error ? error : RegOpenKeyExW(key, wide, options, access, result);
}

LSTATUS WINAPI RegCreateKeyExA(HKEY key, const char* name, DWORD reserved, char* class_name,
    DWORD options, REGSAM access, SECURITY_ATTRIBUTES* attributes, HKEY* result, DWORD* disposition)
{
    if (class_name && *class_name) return ERROR_NOT_SUPPORTED;
    __attribute__((cleanup(free_registry_buffer))) WCHAR* wide = NULL;
    const LSTATUS error = wide_string(name, -1, &wide, NULL);
    return error ? error : RegCreateKeyExW(key, wide, reserved, NULL, options, access, attributes, result, disposition);
}

LSTATUS WINAPI RegSetValueExA(HKEY key, const char* name, DWORD reserved, DWORD type,
    const BYTE* data, DWORD bytes)
{
    if (bytes > WANI_MAX_TRANSFER_BYTES || (bytes && !data)) return ERROR_INVALID_PARAMETER;
    __attribute__((cleanup(free_registry_buffer))) WCHAR* wide = NULL;
    __attribute__((cleanup(free_registry_buffer))) WCHAR* value = NULL;
    LSTATUS error = wide_string(name, -1, &wide, NULL);
    if (error) return error;
    if (!string_value(type)) return RegSetValueExW(key, wide, reserved, type, data, bytes);
    DWORD units;
    error = wide_string((const char*)data, bytes, &value, &units);
    return error ? error : RegSetValueExW(key, wide, reserved, type, (const BYTE*)value, units * sizeof(WCHAR));
}

LSTATUS WINAPI RegQueryValueExA(HKEY key, const char* name, DWORD* reserved, DWORD* type, BYTE* data, DWORD* bytes)
{
    if (reserved) return ERROR_INVALID_PARAMETER;
    __attribute__((cleanup(free_registry_buffer))) WCHAR* wide = NULL;
    const LSTATUS error = wide_string(name, -1, &wide, NULL);
    return error ? error : query_value(key, wide, type, data, bytes, TRUE);
}

LSTATUS WINAPI RegEnumValueA(HKEY key, DWORD index, char* name, DWORD* name_size, DWORD* reserved,
    DWORD* type, BYTE* data, DWORD* bytes)
{
    if (reserved) return ERROR_INVALID_PARAMETER;
    return enum_value(key, index, name, name_size, type, data, bytes, TRUE);
}

LSTATUS WINAPI RegEnumKeyExA(HKEY key, DWORD index, char* name, DWORD* name_size, DWORD* reserved,
    char* class_name, DWORD* class_size, FILETIME* time)
{
    if (reserved) return ERROR_INVALID_PARAMETER;
    return enum_key(key, index, name, name_size, class_name, class_size, time, TRUE);
}

LSTATUS WINAPI RegQueryInfoKeyA(HKEY key, char* class_name, DWORD* class_size, DWORD* reserved,
    DWORD* subkeys, DWORD* max_subkey, DWORD* max_class, DWORD* values, DWORD* max_value,
    DWORD* max_data, DWORD* security, FILETIME* time)
{
    if (reserved) return ERROR_INVALID_PARAMETER;
    return query_info(key, class_name, class_size, subkeys, max_subkey, max_class, values,
        max_value, max_data, security, time, TRUE);
}

LSTATUS WINAPI RegDeleteValueA(HKEY key, const char* name)
{
    __attribute__((cleanup(free_registry_buffer))) WCHAR* wide = NULL;
    const LSTATUS error = wide_string(name, -1, &wide, NULL);
    return error ? error : RegDeleteValueW(key, wide);
}

LSTATUS WINAPI RegDeleteKeyExA(HKEY key, const char* name, REGSAM access, DWORD reserved)
{
    __attribute__((cleanup(free_registry_buffer))) WCHAR* wide = NULL;
    const LSTATUS error = wide_string(name, -1, &wide, NULL);
    return error ? error : RegDeleteKeyExW(key, wide, access, reserved);
}

LSTATUS WINAPI RegDeleteKeyA(HKEY key, const char* name)
{
    return RegDeleteKeyExA(key, name, 0, 0);
}

LSTATUS WINAPI RegOpenKeyW(HKEY key, const WCHAR* name, HKEY* result)
{
    return RegOpenKeyExW(key, name, 0, MAXIMUM_ALLOWED, result);
}

LSTATUS WINAPI RegOpenKeyA(HKEY key, const char* name, HKEY* result)
{
    return RegOpenKeyExA(key, name, 0, MAXIMUM_ALLOWED, result);
}

LSTATUS WINAPI RegCreateKeyW(HKEY key, const WCHAR* name, HKEY* result)
{
    return RegCreateKeyExW(key, name, 0, NULL, 0, KEY_READ | KEY_WRITE, NULL, result, NULL);
}

LSTATUS WINAPI RegCreateKeyA(HKEY key, const char* name, HKEY* result)
{
    return RegCreateKeyExA(key, name, 0, NULL, 0, KEY_READ | KEY_WRITE, NULL, result, NULL);
}

static DWORD value_flag(DWORD type)
{
    switch (type) {
    case REG_NONE: return RRF_RT_REG_NONE;
    case REG_SZ: return RRF_RT_REG_SZ;
    case REG_EXPAND_SZ: return RRF_RT_REG_EXPAND_SZ;
    case REG_BINARY: return RRF_RT_REG_BINARY;
    case REG_DWORD: return RRF_RT_REG_DWORD;
    case REG_MULTI_SZ: return RRF_RT_REG_MULTI_SZ;
    case REG_QWORD: return RRF_RT_REG_QWORD;
    default: return 0;
    }
}

static LSTATUS get_value(HKEY key, const WCHAR* subkey, const WCHAR* name, DWORD flags, DWORD* type,
    BYTE* data, DWORD* bytes, BOOL ansi)
{
    const DWORD types = flags & RRF_RT_ANY;
    if ((flags & ~(RRF_RT_ANY | RRF_WOW64_MASK | RRF_NOEXPAND | RRF_ZEROONFAILURE)) ||
        (flags & RRF_WOW64_MASK) == RRF_WOW64_MASK ||
        (types != RRF_RT_ANY && (types & RRF_RT_REG_EXPAND_SZ) && !(flags & RRF_NOEXPAND)) ||
        (data && !bytes)) return ERROR_INVALID_PARAMETER;
    HKEY opened = key;
    LSTATUS error = ERROR_SUCCESS;
    const DWORD capacity = data ? *bytes : 0;
    if (subkey && *subkey) {
        REGSAM access = KEY_QUERY_VALUE;
        if (flags & RRF_SUBKEY_WOW6432KEY) access |= KEY_WOW64_32KEY;
        if (flags & RRF_SUBKEY_WOW6464KEY) access |= KEY_WOW64_64KEY;
        error = RegOpenKeyExW(key, subkey, 0, access, &opened);
    }
    __attribute__((cleanup(free_registry_buffer))) KEY_VALUE_FULL_INFORMATION* value = NULL;
    __attribute__((cleanup(free_registry_buffer))) KEY_VALUE_FULL_INFORMATION* normalized = NULL;
    if (!error) error = read_value(opened, name, 0, FALSE, &value);
    if (opened != key) RegCloseKey(opened);
    if (!error && string_value(value->Type)) {
        const WCHAR* source = (const WCHAR*)((const BYTE*)value + value->DataOffset);
        ULONG units = value->DataLength / sizeof(WCHAR);
        const BOOL expand = value->Type == REG_EXPAND_SZ && !(flags & RRF_NOEXPAND);
        const ULONG terminators = value->Type == REG_MULTI_SZ ? 2 : 1;
        ULONG trailing = 0;
        while (trailing < terminators && trailing < units && source[units - trailing - 1] == 0) ++trailing;
        const size_t header = FIELD_OFFSET(KEY_VALUE_FULL_INFORMATION, Name);
        normalized = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY,
            header + (units + terminators - trailing) * sizeof(WCHAR));
        if (!normalized) error = ERROR_NOT_ENOUGH_MEMORY;
        else {
            WCHAR* text = (WCHAR*)((BYTE*)normalized + header);
            memcpy(text, source, units * sizeof(WCHAR));
            units += terminators - trailing;
            normalized->Type = value->Type;
            normalized->DataOffset = header;
            normalized->DataLength = units * sizeof(WCHAR);
            if (expand) {
                const DWORD needed = ExpandEnvironmentStringsW(text, NULL, 0);
                if (!needed || needed > WANI_MAX_TRANSFER_BYTES / sizeof(WCHAR)) {
                    error = needed ? ERROR_MORE_DATA : GetLastError();
                } else {
                    KEY_VALUE_FULL_INFORMATION* expanded = RtlAllocateHeap(GetProcessHeap(), 0,
                        header + needed * sizeof(WCHAR));
                    if (!expanded) error = ERROR_NOT_ENOUGH_MEMORY;
                    else {
                        const DWORD length = ExpandEnvironmentStringsW(text, (WCHAR*)((BYTE*)expanded + header), needed);
                        RtlFreeHeap(GetProcessHeap(), 0, normalized);
                        normalized = expanded;
                        if (!length || length > needed) error = length ? ERROR_MORE_DATA : GetLastError();
                        normalized->Type = REG_SZ;
                        normalized->DataOffset = header;
                        normalized->DataLength = length * sizeof(WCHAR);
                    }
                }
            }
        }
    }
    if (!error) {
        const KEY_VALUE_FULL_INFORMATION* current = normalized ? normalized : value;
        if (types && types != RRF_RT_ANY && !(types & value_flag(current->Type))) {
            error = ERROR_UNSUPPORTED_TYPE;
        } else if (current->Type == REG_BINARY &&
            ((types == RRF_RT_DWORD && current->DataLength != sizeof(DWORD)) ||
             (types == RRF_RT_QWORD && current->DataLength != sizeof(ULONGLONG)))) {
            error = ERROR_DATATYPE_MISMATCH;
        } else {
            error = copy_value(current, ansi, type, data, bytes);
        }
    }
    if (error && data && (flags & RRF_ZEROONFAILURE)) memset(data, 0, capacity);
    return error;
}

LSTATUS WINAPI RegGetValueW(HKEY key, const WCHAR* subkey, const WCHAR* name, DWORD flags, DWORD* type,
    void* data, DWORD* bytes)
{
    return get_value(key, subkey, name, flags, type, data, bytes, FALSE);
}

LSTATUS WINAPI RegGetValueA(HKEY key, const char* subkey, const char* name, DWORD flags, DWORD* type,
    void* data, DWORD* bytes)
{
    __attribute__((cleanup(free_registry_buffer))) WCHAR* wide_subkey = NULL;
    __attribute__((cleanup(free_registry_buffer))) WCHAR* wide_name = NULL;
    LSTATUS error = wide_string(subkey, -1, &wide_subkey, NULL);
    if (!error) error = wide_string(name, -1, &wide_name, NULL);
    if (!error) return get_value(key, wide_subkey, wide_name, flags, type, data, bytes, TRUE);
    if (data && bytes && (flags & RRF_ZEROONFAILURE)) memset(data, 0, *bytes);
    return error;
}
