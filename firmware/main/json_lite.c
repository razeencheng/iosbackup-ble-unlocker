#include "json_lite.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

static void skip_ws(const char *s, size_t len, size_t *pos)
{
    while (*pos < len && (s[*pos] == ' ' || s[*pos] == '\t' || s[*pos] == '\r' || s[*pos] == '\n')) {
        (*pos)++;
    }
}

static bool skip_string(const char *s, size_t len, size_t *pos)
{
    if (*pos >= len || s[*pos] != '"') return false;
    (*pos)++;
    while (*pos < len) {
        char c = s[(*pos)++];
        if (c == '\\') {
            if (*pos >= len) return false;
            (*pos)++;
        } else if (c == '"') {
            return true;
        }
    }
    return false;
}

static bool skip_value(const char *s, size_t len, size_t *pos);

static bool skip_container(const char *s, size_t len, size_t *pos, char open_ch, char close_ch)
{
    if (*pos >= len || s[*pos] != open_ch) return false;
    (*pos)++;
    int depth = 1;
    while (*pos < len && depth > 0) {
        char c = s[*pos];
        if (c == '"') {
            if (!skip_string(s, len, pos)) return false;
            continue;
        }
        if (c == open_ch) depth++;
        else if (c == close_ch) depth--;
        (*pos)++;
    }
    return depth == 0;
}

static bool skip_value(const char *s, size_t len, size_t *pos)
{
    skip_ws(s, len, pos);
    if (*pos >= len) return false;
    char c = s[*pos];
    if (c == '"') return skip_string(s, len, pos);
    if (c == '{') return skip_container(s, len, pos, '{', '}');
    if (c == '[') return skip_container(s, len, pos, '[', ']');
    while (*pos < len) {
        c = s[*pos];
        if (c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            break;
        }
        (*pos)++;
    }
    return true;
}

static bool find_key_value(const char *json, size_t len, const char *key,
                           size_t *val_start, size_t *val_end)
{
    if (!json || !key) return false;
    size_t pos = 0;
    skip_ws(json, len, &pos);
    if (pos >= len || json[pos] != '{') return false;
    pos++;

    size_t key_len = strlen(key);
    while (pos < len) {
        skip_ws(json, len, &pos);
        if (pos >= len) return false;
        if (json[pos] == '}') return false;
        if (json[pos] != '"') return false;

        size_t ks = pos + 1;
        if (!skip_string(json, len, &pos)) return false;
        size_t ke = pos - 1;

        skip_ws(json, len, &pos);
        if (pos >= len || json[pos] != ':') return false;
        pos++;
        skip_ws(json, len, &pos);

        size_t vs = pos;
        if (!skip_value(json, len, &pos)) return false;
        size_t ve = pos;

        if ((ke - ks) == key_len && memcmp(json + ks, key, key_len) == 0) {
            *val_start = vs;
            *val_end = ve;
            return true;
        }

        skip_ws(json, len, &pos);
        if (pos < len && json[pos] == ',') {
            pos++;
        }
    }
    return false;
}

bool json_get_string(const char *json, size_t len, const char *key,
                     char *out, size_t out_size)
{
    if (!out || out_size == 0) return false;
    size_t vs = 0, ve = 0;
    if (!find_key_value(json, len, key, &vs, &ve)) return false;
    if (ve - vs < 2 || json[vs] != '"' || json[ve - 1] != '"') return false;

    size_t w = 0;
    for (size_t i = vs + 1; i < ve - 1; i++) {
        char c = json[i];
        if (c == '\\') {
            if (i + 1 >= ve - 1) return false;
            char esc = json[++i];
            switch (esc) {
            case '"':  c = '"'; break;
            case '\\': c = '\\'; break;
            case '/':  c = '/'; break;
            case 'b':  c = '\b'; break;
            case 'f':  c = '\f'; break;
            case 'n':  c = '\n'; break;
            case 'r':  c = '\r'; break;
            case 't':  c = '\t'; break;
            case 'u': {
                if (i + 4 >= ve - 1) return false;
                unsigned int code = 0;
                for (int k = 0; k < 4; k++) {
                    char h = json[i + 1 + k];
                    code <<= 4;
                    if (h >= '0' && h <= '9') code |= (unsigned int)(h - '0');
                    else if (h >= 'a' && h <= 'f') code |= (unsigned int)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') code |= (unsigned int)(h - 'A' + 10);
                    else return false;
                }
                i += 4;
                if (code > 0x7F) return false;
                c = (char)code;
                break;
            }
            default:
                return false;
            }
        }
        if (w + 1 >= out_size) return false;
        out[w++] = c;
    }
    out[w] = '\0';
    return true;
}

bool json_get_int(const char *json, size_t len, const char *key, int64_t *out)
{
    if (!out) return false;
    size_t vs = 0, ve = 0;
    if (!find_key_value(json, len, key, &vs, &ve)) return false;
    if (vs >= ve || ve - vs > 24) return false;
    char tmp[32];
    memcpy(tmp, json + vs, ve - vs);
    tmp[ve - vs] = '\0';
    char *endp = NULL;
    long long v = strtoll(tmp, &endp, 10);
    if (!endp || *endp != '\0') return false;
    *out = (int64_t)v;
    return true;
}

bool json_get_bool(const char *json, size_t len, const char *key, bool *out)
{
    if (!out) return false;
    size_t vs = 0, ve = 0;
    if (!find_key_value(json, len, key, &vs, &ve)) return false;
    size_t n = ve - vs;
    if (n == 4 && memcmp(json + vs, "true", 4) == 0) {
        *out = true;
        return true;
    }
    if (n == 5 && memcmp(json + vs, "false", 5) == 0) {
        *out = false;
        return true;
    }
    return false;
}

bool json_get_object(const char *json, size_t len, const char *key,
                     const char **sub_ptr, size_t *sub_len)
{
    if (!sub_ptr || !sub_len) return false;
    size_t vs = 0, ve = 0;
    if (!find_key_value(json, len, key, &vs, &ve)) return false;
    if (ve - vs < 2 || json[vs] != '{' || json[ve - 1] != '}') return false;
    *sub_ptr = json + vs;
    *sub_len = ve - vs;
    return true;
}

size_t json_escape_string(const char *src, char *out, size_t out_size)
{
    if (!out || out_size == 0) return 0;
    if (!src) {
        out[0] = '\0';
        return 0;
    }
    size_t w = 0;
    for (size_t i = 0; src[i] != '\0'; i++) {
        unsigned char c = (unsigned char)src[i];
        const char *rep = NULL;
        switch (c) {
        case '"':  rep = "\\\""; break;
        case '\\': rep = "\\\\"; break;
        case '\n': rep = "\\n"; break;
        case '\r': rep = "\\r"; break;
        case '\t': rep = "\\t"; break;
        default: break;
        }
        if (rep) {
            if (w + 2 >= out_size) break;
            out[w++] = rep[0];
            out[w++] = rep[1];
        } else if (c >= 0x20 && c != 0x7F) {
            /* Allow printable ASCII and valid UTF-8 multibyte bytes (>= 0x80) verbatim. */
            if (w + 1 >= out_size) break;
            out[w++] = (char)c;
        }
    }
    out[w] = '\0';
    return w;
}
