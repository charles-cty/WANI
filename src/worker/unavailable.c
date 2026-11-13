/* SPDX-License-Identifier: Apache-2.0 */
/* These optional engine entry points are outside this embedding's contract.
 * MSVC resolves their references before removing unused functions. Each fails
 * immediately if reached. The link-map check requires their removal.
 */
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <errno.h>

FILE* fopen(const char* path, const char* mode) { abort(); }
int fclose(FILE* stream) { abort(); }
size_t fread(void* buffer, size_t size, size_t count, FILE* stream) { abort(); }
int fseek(FILE* stream, long offset, int origin) { abort(); }
long ftell(FILE* stream) { abort(); }
int remove(const char* path) { abort(); }
int rename(const char* old_path, const char* new_path) { abort(); }
long long strtoll(const char* text, char** end, int base) { abort(); }
unsigned long long strtoull(const char* text, char** end, int base) { abort(); }
int* _errno(void) { abort(); }
int isspace(int value) { abort(); }

