/* SPDX-License-Identifier: Apache-2.0 */
#include "common.h"

typedef struct VirtualMibIfRow2 {
    uint64_t InterfaceLuid;
    uint32_t InterfaceIndex;
    uint8_t InterfaceGuid[16];
    uint16_t Alias[257];
    uint16_t Description[257];
    uint32_t PhysicalAddressLength;
    uint8_t PhysicalAddress[32];
    uint8_t PermanentPhysicalAddress[32];
    uint32_t Mtu;
    uint32_t Type;
    uint32_t TunnelType;
    uint32_t MediaType;
    uint32_t PhysicalMediumType;
    uint32_t AccessType;
    uint32_t DirectionType;
    uint8_t Flags;
    uint8_t Pad1[3];
    uint32_t OperStatus;
    uint32_t AdminStatus;
    uint32_t MediaConnectState;
    uint8_t NetworkGuid[16];
    uint32_t ConnectionType;
    uint32_t Pad2;
    uint64_t TransmitLinkSpeed;
    uint64_t ReceiveLinkSpeed;
    uint64_t Counters[18];
} VirtualMibIfRow2;

_Static_assert(sizeof(VirtualMibIfRow2) == 1352, "MIB_IF_ROW2 x64 size");

typedef struct VirtualMibIfTable2 {
    uint32_t NumEntries;
    uint32_t Pad;
    VirtualMibIfRow2 Table[2];
} VirtualMibIfTable2;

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

static void copy_wstr(uint16_t* dst, size_t cap, const WCHAR* src)
{
    size_t i = 0;
    while (src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    dst[i] = 0;
}

DLL_EXPORT DWORD WINAPI GetIfTable2(VirtualMibIfTable2** table)
{
    if (!table) return ERROR_INVALID_PARAMETER;
    VirtualMibIfTable2* out = (VirtualMibIfTable2*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*out));
    if (!out) return 8u; /* ERROR_NOT_ENOUGH_MEMORY */
    const wani_machine* machine = vdll_machine();
    out->NumEntries = 2;

    /* Row 0: Loopback */
    VirtualMibIfRow2* lo = &out->Table[0];
    lo->InterfaceLuid = 0x0018000000000000ULL | 1ULL;
    lo->InterfaceIndex = 1;
    copy_wstr(lo->Alias, 257, L"Loopback Pseudo-Interface 1");
    copy_wstr(lo->Description, 257, L"Software Loopback Interface 1");
    lo->Mtu = 0xffffffffu;
    lo->Type = 24; /* IF_TYPE_SOFTWARE_LOOPBACK */
    lo->AccessType = 1;
    lo->DirectionType = 0;
    lo->Flags = 0x02; /* FilterInterface=0, ConnectorPresent=0 */
    lo->OperStatus = 1; /* IfOperStatusUp */
    lo->AdminStatus = 1;
    lo->MediaConnectState = 1;
    lo->ConnectionType = 1;
    lo->TransmitLinkSpeed = 1073741824ULL;
    lo->ReceiveLinkSpeed = 1073741824ULL;

    /* Row 1: Virtual Ethernet with derived/configured MAC */
    VirtualMibIfRow2* eth = &out->Table[1];
    eth->InterfaceLuid = 0x0006000000000000ULL | 2ULL;
    eth->InterfaceIndex = 2;
    copy_wstr(eth->Alias, 257, L"Ethernet");
    copy_wstr(eth->Description, 257, L"Intel(R) Ethernet Connection");
    eth->PhysicalAddressLength = 6;
    if (machine) {
        vdll_copy(eth->PhysicalAddress, machine->network_mac_bytes, 6);
        vdll_copy(eth->PermanentPhysicalAddress, machine->network_mac_bytes, 6);
    } else {
        static const uint8_t fallback[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
        vdll_copy(eth->PhysicalAddress, fallback, 6);
        vdll_copy(eth->PermanentPhysicalAddress, fallback, 6);
    }
    eth->Mtu = 1500;
    eth->Type = 6; /* IF_TYPE_ETHERNET_CSMACD */
    eth->PhysicalMediumType = 14; /* NdisPhysicalMedium802_3 */
    eth->AccessType = 2; /* NET_IF_ACCESS_BROADCAST */
    eth->Flags = 0x05; /* HardwareInterface | ConnectorPresent */
    eth->OperStatus = 1;
    eth->AdminStatus = 1;
    eth->MediaConnectState = 1;
    eth->ConnectionType = 1;
    eth->TransmitLinkSpeed = 1000000000ULL;
    eth->ReceiveLinkSpeed = 1000000000ULL;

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
    const ULONG needed = (ULONG)sizeof(VirtualIpAddrTable);
    if (!table || *size < needed) {
        *size = needed;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    const wani_machine* machine = vdll_machine();
    vdll_zero(table, needed);
    table->dwNumEntries = 2;
    table->table[0].dwAddr = 0x0100007fu; /* 127.0.0.1 */
    table->table[0].dwIndex = 1;
    table->table[0].dwMask = 0x000000ffu;
    table->table[0].dwBCastAddr = 1;
    table->table[0].dwReasmSize = 65535;
    table->table[0].wType = 0x0001; /* MIB_IPADDR_PRIMARY */

    table->table[1].dwAddr = machine && machine->network_ip_v4 ? machine->network_ip_v4 : 0x6401a8c0u; /* 192.168.1.100 */
    table->table[1].dwIndex = 2;
    table->table[1].dwMask = 0x00ffffffu; /* 255.255.255.0 */
    table->table[1].dwBCastAddr = 1;
    table->table[1].dwReasmSize = 65535;
    table->table[1].wType = 0x0001;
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
    vdll_zero(info, needed);
    if (machine && machine->computer_name[0])
        vdll_wide_to_ascii(machine->computer_name, info->HostName, sizeof(info->HostName));
    else
        vdll_copy(info->HostName, "WORKSTATION", 12);
    if (machine && machine->network_dns[0])
        vdll_wide_to_ascii(machine->network_dns, info->DnsServerList.IpAddress, sizeof(info->DnsServerList.IpAddress));
    else
        vdll_copy(info->DnsServerList.IpAddress, "8.8.8.8", 8);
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
