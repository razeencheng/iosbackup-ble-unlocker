#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Zero-allocation flat JSON object reader and string escaper.
 * Scans only top-level keys of the given JSON object span [json, json+len).
 */

bool json_get_string(const char *json, size_t len, const char *key,
                     char *out, size_t out_size);

bool json_get_int(const char *json, size_t len, const char *key, int64_t *out);

bool json_get_bool(const char *json, size_t len, const char *key, bool *out);

bool json_get_object(const char *json, size_t len, const char *key,
                     const char **sub_ptr, size_t *sub_len);

size_t json_escape_string(const char *src, char *out, size_t out_size);
