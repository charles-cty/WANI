/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WANI_TEXT_SERVICE_H
#define WANI_TEXT_SERVICE_H
#include <stdint.h>

enum wani_text_operation {
    WANI_TEXT_CP_INFO = 1, WANI_TEXT_LOCALE_INFO, WANI_TEXT_LOCALE_ID,
    WANI_TEXT_LOCALE_NAME, WANI_TEXT_DEFAULT_LOCALE, WANI_TEXT_MAP,
    WANI_TEXT_COMPARE, WANI_TEXT_CLASSIFY, WANI_TEXT_DECODE, WANI_TEXT_ENCODE,
    WANI_TEXT_ENUM_LOCALES, WANI_TEXT_CODE_PAGES, WANI_TEXT_CLASSIFY_ANSI,
    WANI_TEXT_SYSTEM_MESSAGE, WANI_TEXT_DEBUG_OUTPUT, WANI_TEXT_UNICODE_TEST,
    WANI_TEXT_COMPARE_ANSI
};

/* The header is followed by a terminated UTF-16 locale name, source bytes,
 * and other bytes, in that order. No record contains a process pointer. */
typedef struct wani_text_request {
    uint32_t operation, flags, id, argument;
    uint32_t locale_units, source_bytes, other_bytes, reserved;
} wani_text_request;

typedef struct wani_text_result {
    uint32_t value, error, bytes, detail;
} wani_text_result;

/* Each enumeration record is followed by units UTF-16 units, including NUL. */
typedef struct wani_locale_entry {
    uint32_t flags, units;
} wani_locale_entry;

#endif
