#ifndef WANI_MACHINE_H
#define WANI_MACHINE_H
#include <stdint.h>

#define WANI_MACHINE_VERSION 5u
#define WANI_MACHINE_LOCALE_UNITS 85u

typedef struct wani_os_version {
    uint32_t size, major, minor, build, platform;
    uint16_t service_pack[128];
    uint16_t service_pack_major, service_pack_minor, suite_mask;
    uint8_t product_type, reserved;
} wani_os_version;

typedef struct wani_machine {
    uint32_t version;
#define WANI_MACHINE_UINT(name, key, value, minimum, maximum) uint32_t name;
#define WANI_MACHINE_STRING(name, key, value, capacity) uint16_t name[capacity];
#include "machine_fields.inc"
#undef WANI_MACHINE_UINT
#undef WANI_MACHINE_STRING
    wani_os_version os;
    uint32_t os_product;
    uint32_t page_bytes, allocation_granularity;
    uint64_t processor_mask;
    uint32_t processors;
    uint32_t processor_features_low;
    uint32_t processor_features_high;
    uint32_t physical_pages;
    uint32_t firmware_type;
    uint32_t firmware_error;
    uint32_t platform_role;
    uint32_t audio_devs;
    uint32_t audio_error;
    uint32_t network_ip_v4;
    uint32_t network_dns_v4;
    uint8_t network_mac_bytes[6];
    uint8_t reserved_net[2];
    uint8_t firmware_seed[16];
    uint32_t system_lcid, user_lcid, ui_language;
    uint16_t volume_guids[26][49];
} wani_machine;

#endif
