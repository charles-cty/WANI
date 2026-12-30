#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define __declspec(attribute)
#undef __stdcall
#undef __cdecl
#define __stdcall
#define __cdecl
#define GetModuleHandleW test_GetModuleHandleW
#define GetProcAddress test_GetProcAddress
#define GetProcessHeap test_GetProcessHeap
#define HeapAlloc test_HeapAlloc
#define HeapFree test_HeapFree
#define SetLastError test_SetLastError
#define NtPowerInformation test_NtPowerInformation
#include "../sdk/virtual/iphlpapi.c"
#include "../sdk/virtual/winmm.c"
#include "../sdk/virtual/powrprof.c"
#include "../sdk/virtual/wscapi.c"

#define CHECK(expression) do { if (!(expression)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expression); return 1; } } while (0)

static wani_machine snapshot;
static unsigned char* network_data;
static uint32_t network_bytes, network_status, health_status, last_error, health_value;
static BOOL bridge_available = TRUE;

static const wani_machine* machine_snapshot(void) { return &snapshot; }

static uint32_t host_query(uint32_t kind, uint32_t query, void* output, uint32_t capacity, uint32_t* required)
{
    if (kind == WANI_SYSINFO_SECURITY_HEALTH) {
        *required = sizeof(DWORD);
        if (!(health_status & 0x80000000u) && capacity >= sizeof(DWORD)) *(DWORD*)output = health_value;
        return health_status;
    }
    if (kind != WANI_SYSINFO_NETWORK_INTERFACES) return E_INVALIDARG;
    if (network_status) return network_status;
    const uint32_t offset = query ? query - 1 : 0;
    if (offset > network_bytes) return E_INVALIDARG;
    *required = network_bytes - offset;
    if (!capacity || (!query && capacity < *required)) return 0x8007007au;
    if (*required > capacity) *required = capacity;
    memcpy(output, network_data + offset, *required);
    return 0;
}

static void* bridge(uint32_t kind)
{
    if (kind == WANI_BRIDGE_MACHINE_PROFILE) return (void*)machine_snapshot;
    if (kind == WANI_BRIDGE_SYSTEM_INFO) return (void*)host_query;
    return NULL;
}

HMODULE GetModuleHandleW(LPCWSTR name) { (void)name; return (HMODULE)(uintptr_t)1; }
void* GetProcAddress(HMODULE module, const char* name)
{
    (void)module;
    (void)name;
    return bridge_available ? (void*)bridge : NULL;
}
HANDLE GetProcessHeap(void) { return (HANDLE)(uintptr_t)1; }
void* HeapAlloc(HANDLE heap, DWORD flags, size_t bytes) { (void)heap; (void)flags; return calloc(1, bytes); }
BOOL HeapFree(HANDLE heap, DWORD flags, void* buffer) { (void)heap; (void)flags; free(buffer); return TRUE; }
void SetLastError(DWORD error) { last_error = error; }
NTSTATUS NtPowerInformation(ULONG level, PVOID input, ULONG input_bytes, PVOID output, ULONG output_bytes)
{
    (void)level; (void)input; (void)input_bytes; (void)output; (void)output_bytes;
    return 0xc0000002u;
}

int main(void)
{
    snapshot.audio_error = 5;
    snapshot.audio_devs = 7;
    CHECK(!waveOutGetNumDevs() && last_error == 5);
    snapshot.audio_error = 0;
    CHECK(waveOutGetNumDevs() == snapshot.audio_devs);
    CHECK(PowerDeterminePlatformRoleEx(2) == 0);
    snapshot.platform_role = 8;
    CHECK(PowerDeterminePlatformRoleEx(2) == snapshot.platform_role);
    CHECK(PowerDeterminePlatformRoleEx(99) == 0);

    health_status = 1;
    health_value = 2;
    DWORD health = 99;
    CHECK(WscGetSecurityProviderHealth(1, &health) == health_status && health == health_value);
    health_status = 0x80004005u;
    health = 99;
    CHECK(WscGetSecurityProviderHealth(1, &health) == health_status && health == 99);

    const uint32_t count = 65536u / sizeof(wani_network_interface) + 2;
    network_bytes = offsetof(wani_network_interfaces, rows) + count * sizeof(wani_network_interface);
    network_data = calloc(1, network_bytes);
    CHECK(network_data);
    wani_network_interfaces* source = (void*)network_data;
    source->count = count;
    for (uint32_t index = 0; index < count; ++index) {
        source->rows[index].index = index + 1;
        source->rows[index].mtu = 9000 + index;
        source->rows[index].type = index ? 6 : 24;
    }
    wani_network_interfaces* interfaces = NULL;
    CHECK(!GetIfTable2(&interfaces) && interfaces && !memcmp(interfaces, source, network_bytes));
    FreeMibTable(interfaces);
    snapshot.network_ip_v4 = 0x0500170au;
    DWORD bytes = sizeof(VirtualIpAddrTable);
    VirtualIpAddrTable addresses;
    CHECK(!GetIpAddrTable(&addresses, &bytes, FALSE) && addresses.dwNumEntries == 2);
    CHECK(addresses.table[0].dwIndex == 1 && addresses.table[1].dwIndex == 2 &&
        addresses.table[1].dwAddr == snapshot.network_ip_v4);
    source->count = 0;
    network_bytes = offsetof(wani_network_interfaces, rows);
    CHECK(!GetIfTable2(&interfaces) && interfaces && !interfaces->count);
    FreeMibTable(interfaces);
    bytes = sizeof(addresses);
    CHECK(!GetIpAddrTable(&addresses, &bytes, FALSE) && !addresses.dwNumEntries);
    network_status = 0x80070005u;
    CHECK(GetIfTable2(&interfaces) == 5 && !interfaces);
    bridge_available = FALSE;
    CHECK(GetIfTable2(&interfaces) && !interfaces);
    CHECK(!waveOutGetNumDevs() && last_error == ERROR_NOT_SUPPORTED);
    CHECK(PowerDeterminePlatformRoleEx(2) == 0);
    health = 99;
    CHECK(WscGetSecurityProviderHealth(1, &health) & 0x80000000u);
    CHECK(health == 99);
    free(network_data);
    puts("Virtual host information tests passed");
    return 0;
}
