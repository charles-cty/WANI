/* SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct { const char* name; const char* result; const char* behavior; const char* parameters; } Export;
#define WANI_PE_EXPORT(name, result, behavior, parameters, expression) {#name, #result, #behavior, #parameters},
static const Export exports[] = {
#include "exports.inc"
};
#undef WANI_PE_EXPORT

static uint64_t hash_text(uint64_t hash, const char* text)
{
    do { hash = (hash ^ (unsigned char)*text) * UINT64_C(1099511628211); } while (*text++);
    return hash;
}

int main(void)
{
    uint64_t abi = UINT64_C(14695981039346656037);
    for (unsigned i = 0; i < sizeof(exports) / sizeof(exports[0]); ++i) {
        abi = hash_text(abi, exports[i].name);
        abi = hash_text(abi, exports[i].result);
        abi = hash_text(abi, exports[i].behavior);
        abi = hash_text(abi, exports[i].parameters);
    }
    printf("{\"version\":1,\"abi\":\"%llu\",\"libraries\":[\"kernel32.dll\",\"kernelbase.dll\"],\"exports\":[", (unsigned long long)abi);
    for (unsigned i = 0; i < sizeof(exports) / sizeof(exports[0]); ++i) {
        const Export* item = &exports[i];
        printf("%s{\"id\":%u,\"name\":\"%s\",\"result\":\"%s\",\"behavior\":\"%s\",\"parameters\":[", i ? "," : "", i, item->name, item->result, item->behavior);
        int first = 1;
        for (const char* p = item->parameters; *p; ) {
            if (*p == '(' || *p == ')' || *p == ',' || *p == ' ') { ++p; continue; }
            const char* start = p;
            while (*p && *p != ')' && *p != ',' && *p != ' ') ++p;
            printf("%s\"%.*s\"", first ? "" : ",", (int)(p - start), start);
            first = 0;
        }
        fputs("]}", stdout);
    }
    return puts("]}") < 0;
}
