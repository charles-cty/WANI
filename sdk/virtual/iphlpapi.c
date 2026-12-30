/* SPDX-License-Identifier: Apache-2.0 */
#include "common.h"
#include "common/network.h"

_Static_assert(sizeof(wani_network_interface) == 1352, "MIB_IF_ROW2 x64 size");

typedef struct VirtualIpAddrRow {
    DWORD dwAddr;
    DWORD dwIndex;
    DWORD dwMask;
    DWORD dwBCastAddr;
    DWORD dwReasmSize;
    USHORT unused1;
    USHORT wType;
} VirtualIpAddrRow;

typedef struct VirtualIpAddrTable {
    DWORD dwNumEntries;
    VirtualIpAddrRow table[2];
} VirtualIpAddrTable;

typedef struct VirtualIpAddrString {
    struct VirtualIpAddrString* Next;
    char IpAddress[16];
    char IpMask[16];
    DWORD Context;
    DWORD Pad;
} VirtualIpAddrString;

typedef struct VirtualFixedInfo {
    char HostName[132];
    char DomainName[132];
    VirtualIpAddrString* CurrentDnsServer;
    VirtualIpAddrString DnsServerList;
    UINT NodeType;
    char ScopeId[260];
    UINT EnableRouting;
    UINT EnableProxy;
    UINT EnableDns;
    UINT Pad;
} VirtualFixedInfo;

static DWORD network_error(uint32_t status)
{
    return (status & 0xffff0000u) == 0x80070000u ? status & 0xffffu : 31u;
}

DLL_EXPORT DWORD WINAPI GetIfTable2(wani_network_interfaces** table)
{
    if (!table) return ERROR_INVALID_PARAMETER;
    *table = NULL;
    uint32_t bytes = 0;
    uint32_t status = vdll_system_info(WANI_SYSINFO_NETWORK_INTERFACES, 0, NULL, 0, &bytes);
    if (status != 0x8007007au) return network_error(status);
    if (bytes < offsetof(wani_network_interfaces, rows) ||
        (bytes - offsetof(wani_network_interfaces, rows)) % sizeof(wani_network_interface)) return 13u;
    wani_network_interfaces* out = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, bytes);
    if (!out) return 8u;
    for (uint32_t offset = 0; offset < bytes;) {
        const uint32_t remaining = bytes - offset;
        const uint32_t capacity = remaining < 65536u ? remaining : 65536u;
        uint32_t copied = 0;
        status = vdll_system_info(WANI_SYSINFO_NETWORK_INTERFACES, offset + 1,
            (unsigned char*)out + offset, capacity, &copied);
        if (status || copied != capacity) {
            HeapFree(GetProcessHeap(), 0, out);
            return status ? network_error(status) : 13u;
        }
        offset += copied;
    }
    if (out->count != (bytes - offsetof(wani_network_interfaces, rows)) / sizeof(*out->rows)) {
        HeapFree(GetProcessHeap(), 0, out);
        return 13u;
    }
    *table = out;
    return ERROR_SUCCESS;
}

DLL_EXPORT void WINAPI FreeMibTable(void* memory)
{
    if (memory) HeapFree(GetProcessHeap(), 0, memory);
}

DLL_EXPORT DWORD WINAPI GetIpAddrTable(VirtualIpAddrTable* table, ULONG* size, BOOL order)
{
    (void)order;
    if (!size) return ERROR_INVALID_PARAMETER;
    const wani_machine* machine = vdll_machine();
    if (!machine) return ERROR_NOT_SUPPORTED;
    wani_network_interfaces* interfaces = NULL;
    const DWORD error = GetIfTable2(&interfaces);
    if (error) return error;
    DWORD loopback = 0, primary = 0;
    for (DWORD index = 0; index < interfaces->count; ++index) {
        if (interfaces->rows[index].type == 24 && !loopback) loopback = interfaces->rows[index].index;
        else if (interfaces->rows[index].type != 24 && !primary) primary = interfaces->rows[index].index;
    }
    FreeMibTable(interfaces);
    const ULONG count = (loopback != 0) + (primary != 0);
    const ULONG needed = offsetof(VirtualIpAddrTable, table) + count * sizeof(VirtualIpAddrRow);
    if (!table || *size < needed) {
        *size = needed;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    vdll_zero(table, needed);
    table->dwNumEntries = count;
    DWORD cursor = 0;
    if (loopback) {
        table->table[cursor].dwAddr = 0x0100007fu;
        table->table[cursor].dwIndex = loopback;
        table->table[cursor++].dwMask = 0x000000ffu;
    }
    if (primary) {
        table->table[cursor].dwAddr = machine->network_ip_v4;
        table->table[cursor].dwIndex = primary;
        table->table[cursor].dwMask = 0x00ffffffu;
    }
    for (DWORD index = 0; index < count; ++index) {
        table->table[index].dwBCastAddr = 1;
        table->table[index].dwReasmSize = 65535;
        table->table[index].wType = 1;
    }
    *size = needed;
    return ERROR_SUCCESS;
}

DLL_EXPORT DWORD WINAPI GetNetworkParams(VirtualFixedInfo* info, ULONG* size)
{
    if (!size) return ERROR_INVALID_PARAMETER;
    const ULONG needed = (ULONG)sizeof(VirtualFixedInfo);
    if (!info || *size < needed) {
        *size = needed;
        return ERROR_BUFFER_OVERFLOW;
    }
    const wani_machine* machine = vdll_machine();
    if (!machine) return ERROR_NOT_SUPPORTED;
    vdll_zero(info, needed);
    vdll_wide_to_ascii(machine->computer_name, info->HostName, sizeof(info->HostName));
    vdll_wide_to_ascii(machine->network_dns, info->DnsServerList.IpAddress, sizeof(info->DnsServerList.IpAddress));
    info->CurrentDnsServer = &info->DnsServerList;
    info->NodeType = 1; /* BROADCAST_NODETYPE */
    *size = needed;
    return ERROR_SUCCESS;
}

DLL_EXPORT DWORD WINAPI GetExtendedTcpTable(void* table, DWORD* size, BOOL order, ULONG af, ULONG table_class, ULONG reserved)
{
    (void)order; (void)af; (void)table_class; (void)reserved;
    if (!size) return ERROR_INVALID_PARAMETER;
    if (!table || *size < sizeof(DWORD)) {
        *size = sizeof(DWORD);
        return ERROR_INSUFFICIENT_BUFFER;
    }
    *(DWORD*)table = 0; /* 0 listening/active TCP entries: no host proxy ports leaked */
    *size = sizeof(DWORD);
    return ERROR_SUCCESS;
}
