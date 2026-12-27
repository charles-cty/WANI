/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_REGISTRY_SERVICE_H
#define WANI_REGISTRY_SERVICE_H
#include "guest_abi.h"

#define WANI_REGISTRY_LOCAL_MACHINE 1u
#define WANI_REGISTRY_USERS 2u
#define WANI_REGISTRY_CURRENT_USER 3u
#define WANI_REGISTRY_CLASSES_ROOT 4u
#define WANI_REGISTRY_CURRENT_CONFIG 5u
#define WANI_REGISTRY_ROOTS 5u
#define WANI_REGISTRY_WIN_ROOT 8u
#define WANI_REGISTRY_FIRST_KEY 16u
#define WANI_REGISTRY_MAX_NAME_BYTES 32766u
/* Keep the token SID and the persistent HKCU path in sync. */
#define WANI_USER_SID(format) format(21, 0, 0, 0, 1000)
#define WANI_SID_NUMBERS(a, b, c, d, e) a, b, c, d, e
#define WANI_SID_STRING(a, b, c, d, e) "S-1-5-" #a "-" #b "-" #c "-" #d "-" #e
#define WANI_REGISTRY_USER_SID WANI_USER_SID(WANI_SID_STRING)

enum wani_registry_operation {
    WANI_REGISTRY_OPEN = 1, WANI_REGISTRY_CREATE, WANI_REGISTRY_QUERY_KEY,
    WANI_REGISTRY_ENUM_KEY, WANI_REGISTRY_QUERY_VALUE, WANI_REGISTRY_ENUM_VALUE,
    WANI_REGISTRY_SET_VALUE, WANI_REGISTRY_DELETE_KEY, WANI_REGISTRY_DELETE_VALUE,
    WANI_REGISTRY_CLOSE, WANI_REGISTRY_OVERRIDE, WANI_REGISTRY_FLUSH,
    WANI_REGISTRY_SET_TAGS, WANI_REGISTRY_WATCH, WANI_REGISTRY_POLL
};

/* The header is followed by name_bytes of UTF-16LE and data_bytes of value data.
 * argument is an access mask, information class, or value type, by operation.
 * extra is an enumeration index or the create options.
 */
typedef struct wani_registry_request {
    uint32_t operation, key, argument, extra, name_bytes, data_bytes;
} wani_registry_request;

typedef struct wani_registry_result {
    uint32_t value; /* Key ID, or required bytes for a query. */
    uint32_t disposition; /* Creation disposition. */
} wani_registry_result;

#ifdef __cplusplus
extern "C"
#endif
WANI_SERVICE("registry_service") uint32_t wani_registry_service(const void* request,
    uint32_t request_bytes, void* output, uint32_t capacity, wani_registry_result* result);
#endif
