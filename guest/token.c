/* SPDX-License-Identifier: Apache-2.0 */
#include "wine-host.h"
#include "wani-nt.h"

_Static_assert(sizeof(TOKEN_STATISTICS) == 56, "Windows token statistics layout");

static const struct {
    BYTE revision, count;
    SID_IDENTIFIER_AUTHORITY authority;
    DWORD subauthority[5];
} administrator = {SID_REVISION, 5, SECURITY_NT_AUTHORITY, {21, 1, 2, 3, 500}};

static const struct {
    BYTE revision, count;
    SID_IDENTIFIER_AUTHORITY authority;
    DWORD subauthority[2];
} administrators = {SID_REVISION, 2, SECURITY_NT_AUTHORITY, {SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS}};

static const SID high_integrity = {SID_REVISION, 1, SECURITY_MANDATORY_LABEL_AUTHORITY, {SECURITY_MANDATORY_HIGH_RID}};

enum {
    impersonation_level_mask = 3,
    impersonation_token = 4,
    token_serial_shift = 3,
    primary_token = 1 << token_serial_shift
};

static NTSTATUS create_token(const void* context, uint32_t* id)
{
    /* The guest handle table serializes calls to this callback. */
    static uint32_t next_serial = 2;
    const uint32_t flags = *(const uint32_t*)context;
    if (flags == primary_token) *id = primary_token;
    else {
        if (next_serial > (UINT32_MAX >> token_serial_shift)) return STATUS_TOO_MANY_OPENED_FILES;
        *id = (next_serial++ << token_serial_shift) | flags;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS token_id(HANDLE token, uint32_t* id)
{
    if (token == GetCurrentProcessToken() || token == GetCurrentThreadEffectiveToken()) {
        *id = primary_token;
        return STATUS_SUCCESS;
    }
    if (token == GetCurrentThreadToken()) return STATUS_NO_TOKEN;
    return wani_object_id(token, WANI_OBJECT_TOKEN, 0, id);
}

NTSTATUS WINAPI NtOpenProcessTokenEx(HANDLE process, DWORD access, DWORD attributes, HANDLE* result)
{
    if (!result) return STATUS_ACCESS_VIOLATION;
    NTSTATUS status;
    if (wani_is_child(process, FALSE)) {
        wani_process_state state;
        status = wani_child_query(process, FALSE, 0, &state);
    } else status = wani_check_process_access(process, 0);
    if (status) return status;
    const uint32_t id = primary_token;
    return wani_create_object(WANI_OBJECT_TOKEN, 0, TOKEN_ALL_ACCESS | access, attributes,
        create_token, &id, NULL, result);
}

NTSTATUS WINAPI NtOpenProcessToken(HANDLE process, DWORD access, HANDLE* result)
{
    return NtOpenProcessTokenEx(process, access, 0, result);
}

NTSTATUS WINAPI NtOpenThreadTokenEx(HANDLE thread, DWORD access, BOOLEAN open_as_self, DWORD attributes, HANDLE* result)
{
    if (!result) return STATUS_ACCESS_VIOLATION;
    if (thread == GetCurrentThread()) return STATUS_NO_TOKEN;
    NTSTATUS status;
    if (wani_is_child(thread, TRUE)) {
        wani_process_state state;
        status = wani_child_query(thread, TRUE, 0, &state);
    } else {
        uint32_t id;
        status = wani_object_id(thread, WANI_OBJECT_THREAD, 0, &id);
    }
    return status ? status : STATUS_NO_TOKEN;
}

NTSTATUS WINAPI NtOpenThreadToken(HANDLE thread, DWORD access, BOOLEAN open_as_self, HANDLE* result)
{
    return NtOpenThreadTokenEx(thread, access, open_as_self, 0, result);
}

NTSTATUS WINAPI NtDuplicateToken(HANDLE source, ACCESS_MASK access, OBJECT_ATTRIBUTES* attributes,
    BOOLEAN effective_only, TOKEN_TYPE type, HANDLE* result)
{
    if (!result) return STATUS_ACCESS_VIOLATION;
    if (type != TokenPrimary && type != TokenImpersonation) return STATUS_INVALID_PARAMETER;
    uint32_t source_id;
    const NTSTATUS status = token_id(source, &source_id);
    if (status) return status;
    SECURITY_IMPERSONATION_LEVEL level =
        source_id & impersonation_token ? (source_id & impersonation_level_mask) : SecurityImpersonation;
    if (attributes) {
        if (attributes->Length != sizeof(*attributes)) return STATUS_INVALID_PARAMETER;
        const SECURITY_QUALITY_OF_SERVICE* qos = attributes->SecurityQualityOfService;
        if (qos) {
            if (qos->Length != sizeof(*qos) || (ULONG)qos->ImpersonationLevel > SecurityDelegation)
                return STATUS_INVALID_PARAMETER;
            level = qos->ImpersonationLevel;
        }
    }
    const uint32_t flags = type == TokenImpersonation ? impersonation_token | level : 0;
    return wani_create_object(WANI_OBJECT_TOKEN, 0, TOKEN_ALL_ACCESS | access,
        attributes ? attributes->Attributes : 0, create_token, &flags, NULL, result);
}

static NTSTATUS token_buffer(void* data, ULONG size, ULONG* returned, ULONG required)
{
    if (returned) *returned = required;
    if (size < required) return STATUS_BUFFER_TOO_SMALL;
    return data ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}

static NTSTATUS token_value(void* data, ULONG size, ULONG* returned, const void* value, ULONG bytes)
{
    const NTSTATUS status = token_buffer(data, size, returned, bytes);
    if (!status) memcpy(data, value, bytes);
    return status;
}

static void sid_pointer(void* data, unsigned pointer_bytes, const void* sid)
{
    if (pointer_bytes == sizeof(uint32_t)) {
        const uint32_t address = (uint32_t)(uintptr_t)sid;
        memcpy(data, &address, sizeof(address));
    } else memcpy(data, &sid, sizeof(sid));
}

static NTSTATUS token_sid(void* data, ULONG size, ULONG* returned, unsigned pointer_bytes,
    const void* sid, ULONG sid_bytes, BOOL with_attributes, ULONG attributes)
{
    const ULONG header = (with_attributes ? 2 : 1) * pointer_bytes;
    const NTSTATUS status = token_buffer(data, size, returned, header + sid_bytes);
    if (status) return status;
    BYTE* copy = (BYTE*)data + header;
    memset(data, 0, header);
    sid_pointer(data, pointer_bytes, copy);
    if (with_attributes) memcpy((BYTE*)data + pointer_bytes, &attributes, sizeof(attributes));
    memcpy(copy, sid, sid_bytes);
    return STATUS_SUCCESS;
}

NTSTATUS wani_query_information_token(HANDLE token, TOKEN_INFORMATION_CLASS kind,
    void* data, ULONG size, ULONG* returned, unsigned pointer_bytes)
{
    uint32_t id;
    const NTSTATUS status = token_id(token, &id);
    if (status) return status;
    const TOKEN_TYPE type = id & impersonation_token ? TokenImpersonation : TokenPrimary;
    const ULONG group_flags = SE_GROUP_MANDATORY | SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_OWNER;
    const ULONG integrity_flags = SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED;
    const uint64_t empty[2] = {0};
    ULONG value = 0;
    switch (kind) {
    case TokenUser:
        return token_sid(data, size, returned, pointer_bytes, &administrator, sizeof(administrator), TRUE, 0);
    case TokenOwner:
        return token_sid(data, size, returned, pointer_bytes, &administrator, sizeof(administrator), FALSE, 0);
    case TokenPrimaryGroup:
        return token_sid(data, size, returned, pointer_bytes, &administrators, sizeof(administrators), FALSE, 0);
    case TokenIntegrityLevel:
        return token_sid(data, size, returned, pointer_bytes, &high_integrity, sizeof(high_integrity), TRUE, integrity_flags);
    case TokenGroups: {
        const ULONG header = 5 * pointer_bytes;
        const ULONG bytes = header + sizeof(administrators) + sizeof(high_integrity);
        const NTSTATUS result = token_buffer(data, size, returned, bytes);
        if (result) return result;
        BYTE* buffer = data;
        BYTE* admin_sid = buffer + header;
        BYTE* integrity_sid = admin_sid + sizeof(administrators);
        memset(buffer, 0, header);
        const ULONG count = 2;
        memcpy(buffer, &count, sizeof(count));
        sid_pointer(buffer + pointer_bytes, pointer_bytes, admin_sid);
        memcpy(buffer + 2 * pointer_bytes, &group_flags, sizeof(group_flags));
        sid_pointer(buffer + 3 * pointer_bytes, pointer_bytes, integrity_sid);
        memcpy(buffer + 4 * pointer_bytes, &integrity_flags, sizeof(integrity_flags));
        memcpy(admin_sid, &administrators, sizeof(administrators));
        memcpy(integrity_sid, &high_integrity, sizeof(high_integrity));
        return STATUS_SUCCESS;
    }
    case TokenStatistics: {
        const TOKEN_STATISTICS statistics = {.TokenId = {id >> token_serial_shift, 0},
            .AuthenticationId = {0x1000, 0}, .ExpirationTime = {.QuadPart = INT64_MAX},
            .TokenType = type, .ImpersonationLevel = type == TokenImpersonation ? id & impersonation_level_mask : SecurityAnonymous,
            .GroupCount = 2, .ModifiedId = {1, 0}};
        return token_value(data, size, returned, &statistics, sizeof(statistics));
    }
    case TokenBnoIsolation:
        return token_value(data, size, returned, empty, 2 * pointer_bytes);
    case TokenType: value = type; break;
    case TokenImpersonationLevel:
        if (type != TokenImpersonation) return STATUS_INVALID_INFO_CLASS;
        value = id & impersonation_level_mask;
        break;
    case TokenSessionId: value = NtCurrentTeb()->Peb->SessionId; break;
    case TokenElevationType: value = TokenElevationTypeDefault; break;
    case TokenElevation:
        if (size != sizeof(value)) {
            if (returned) *returned = sizeof(value);
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        value = TRUE;
        break;
    case TokenMandatoryPolicy: value = TOKEN_MANDATORY_POLICY_NO_WRITEUP; break;
    case TokenAppContainerSid:
    case TokenCapabilities:
    case TokenRestrictedSids:
        return token_value(data, size, returned, empty, pointer_bytes);
    case TokenAppContainerNumber:
    case TokenHasRestrictions:
    case TokenIsAppContainer:
    case TokenIsAppSilo:
    case TokenIsLessPrivilegedAppContainer:
    case TokenIsRestricted:
    case TokenIsSandboxed:
    case TokenPrivateNameSpace:
    case TokenUIAccess:
    case TokenVirtualizationAllowed:
    case TokenVirtualizationEnabled:
        break;
    default: return STATUS_INVALID_INFO_CLASS;
    }
    return token_value(data, size, returned, &value, sizeof(value));
}

NTSTATUS WINAPI NtQueryInformationToken(HANDLE token, TOKEN_INFORMATION_CLASS kind, void* data, ULONG size, ULONG* returned)
{
    return wani_query_information_token(token, kind, data, size, returned, sizeof(void*));
}

NTSTATUS WINAPI NtQuerySecurityAttributesToken(HANDLE token, const UNICODE_STRING* attributes,
    ULONG count, void* data, ULONG size, ULONG* returned)
{
    uint32_t id;
    const NTSTATUS status = token_id(token, &id);
    return status ? status : STATUS_NOT_FOUND;
}
