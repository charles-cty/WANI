/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>

typedef struct { const char* name; const char* result; const char* behavior; const char* parameters; const char* dispatch; } Export;
#define WANI_PE_LOCAL(name, result, parameters, operation) {#name, #result, "local", #parameters, #operation},
#define WANI_PE_EXPORT(name, result, behavior, parameters, expression) {#name, #result, #behavior, #parameters, NULL},
static const Export exports[] = {
#include "exports.inc"
};
#undef WANI_PE_EXPORT
#undef WANI_PE_LOCAL

#define WANI_MODULE(name, kind) name,
static const char* modules[] = {
#include "../../guest/modules.inc"
};
#undef WANI_MODULE

int main(void)
{
    fputs("{\"modules\":[", stdout);
    for (unsigned i = 0; i < sizeof(modules) / sizeof(modules[0]); ++i)
        printf("%s\"%s\"", i ? "," : "", modules[i]);
    fputs("],\"exports\":[", stdout);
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
        putchar(']');
        if (item->dispatch) printf(",\"dispatch\":\"%s\"", item->dispatch);
        putchar('}');
    }
    return puts("]}") < 0;
}
