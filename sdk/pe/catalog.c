/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>

typedef struct { const char* name; const char* result; const char* behavior; const char* parameters; } Export;
#define WANI_PE_EXPORT(name, result, behavior, parameters, expression) {#name, #result, #behavior, #parameters},
static const Export exports[] = {
#include "exports.inc"
};
#undef WANI_PE_EXPORT

int main(void)
{
    fputs("{\"exports\":[", stdout);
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
