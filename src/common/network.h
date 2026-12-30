#ifndef WANI_NETWORK_H
#define WANI_NETWORK_H
#include <stdint.h>

typedef struct wani_network_interface {
    uint64_t luid;
    uint32_t index;
    uint8_t guid[16];
    uint16_t alias[257], description[257];
    uint32_t address_length;
    uint8_t address[32], permanent_address[32];
    uint32_t mtu, type, tunnel_type, media_type, physical_medium_type, access_type, direction_type;
    uint8_t flags, padding[3];
    uint32_t oper_status, admin_status, media_connect_state;
    uint8_t network_guid[16];
    uint32_t connection_type, reserved;
    uint64_t transmit_speed, receive_speed, counters[18];
} wani_network_interface;

typedef struct wani_network_interfaces {
    uint32_t count, reserved;
    wani_network_interface rows[1];
} wani_network_interfaces;

#endif
