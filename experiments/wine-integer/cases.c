/* SPDX-License-Identifier: Apache-2.0 */
#include "winternl.h"

struct TestCase {
    uint64_t value;
    uint32_t base;
    const char* expected;
};
#include "wine_cases.h"

/* The oracle strings come from .NET conversion, independently of WINE. */
uint32_t run_tests(void)
{
    uint32_t check = 0;
    for (unsigned index = 0; index < sizeof(test_cases) / sizeof(test_cases[0]); ++index) {
        const struct TestCase* test = &test_cases[index];
        unsigned digits = 0;
        while (test->expected[digits]) ++digits;
        const int valid = test->base == 0 || test->base == 2 || test->base == 8 ||
                          test->base == 10 || test->base == 16;

        const unsigned lengths[] = {0, digits - 1, digits, digits + 1, 70};
        for (unsigned variant = 0; variant < 5; ++variant) {
            char buffer[80];
            for (unsigned i = 0; i < 80; ++i) buffer[i] = 'Z';
            const unsigned length = lengths[variant];
            const NTSTATUS expected = !valid ? STATUS_INVALID_PARAMETER :
                length < digits ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
            ++check;
            if (RtlLargeIntegerToChar(&test->value, test->base, length, buffer + 1) != expected)
                return check;
            for (unsigned i = 0; i < 80; ++i) {
                char value = 'Z';
                if (expected == STATUS_SUCCESS && i >= 1 && i <= digits)
                    value = test->expected[i - 1];
                if (expected == STATUS_SUCCESS && length > digits && i == digits + 1)
                    value = 0;
                ++check;
                if (buffer[i] != value) return check;
            }
            ++check;
            const NTSTATUS null_expected = expected == STATUS_SUCCESS ? STATUS_ACCESS_VIOLATION : expected;
            if (RtlLargeIntegerToChar(&test->value, test->base, length, NULL) != null_expected)
                return check;
        }

        const unsigned byte_lengths[] = {0, digits * 2 - 1, digits * 2, digits * 2 + 1, digits * 2 + 2};
        /* Characterize an upstream edge case explicitly: an odd capacity of
         * digits * 2 + 1 succeeds and writes one byte past MaximumLength.
         * The larger owned buffer contains the write. This is not a WANI ABI
         * guarantee; native WINE and WASM must expose the same observation.
         */
        for (unsigned variant = 0; variant < 5; ++variant) {
            WCHAR buffer[80];
            for (unsigned i = 0; i < 80; ++i) buffer[i] = 0x5a5a;
            UNICODE_STRING output = {0x1234, (uint16_t)byte_lengths[variant], buffer + 1};
            const NTSTATUS expected = !valid ? STATUS_INVALID_PARAMETER :
                byte_lengths[variant] <= digits * 2 ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
            ++check;
            if (RtlInt64ToUnicodeString(test->value, test->base, &output) != expected) return check;
            ++check;
            if (output.Length != (valid ? digits * 2 : 0x1234)) return check;
            for (unsigned i = 0; i < 80; ++i) {
                WCHAR value = 0x5a5a;
                if (expected == STATUS_SUCCESS && i >= 1 && i <= digits)
                    value = (WCHAR)test->expected[i - 1];
                if (expected == STATUS_SUCCESS && i == digits + 1) value = 0;
                ++check;
                if (buffer[i] != value) return check;
            }
        }
    }
    return 0;
}

