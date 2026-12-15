#include "es_events.h"

#include <string.h>

int aegis_roots_add(aegis_roots *roots, const char *path) {
    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/') {
        len--;
    }
    if (len == 0 || path[0] != '/' || roots->count >= AEGIS_MAX_ROOTS) {
        return -1;
    }
    roots->paths[roots->count] = path;
    roots->lens[roots->count] = len;
    roots->count++;
    return 0;
}

int aegis_under_root(const aegis_roots *roots, const char *path, size_t len) {
    for (size_t i = 0; i < roots->count; i++) {
        size_t rl = roots->lens[i];
        if (rl == 1) {                     /* "/" watches everything */
            return 1;
        }
        if (len >= rl && memcmp(path, roots->paths[i], rl) == 0 &&
            (len == rl || path[rl] == '/')) {
            return 1;
        }
    }
    return 0;
}

/* Length of the valid UTF-8 sequence at s, or 0 if it is not valid. */
static size_t utf8_len(const unsigned char *s, size_t left) {
    unsigned char c = s[0];
    size_t n;
    unsigned int cp;
    if (c < 0x80) {
        return 1;
    } else if ((c & 0xE0) == 0xC0) {
        n = 2; cp = c & 0x1F;
    } else if ((c & 0xF0) == 0xE0) {
        n = 3; cp = c & 0x0F;
    } else if ((c & 0xF8) == 0xF0) {
        n = 4; cp = c & 0x07;
    } else {
        return 0;
    }
    if (n > left) {
        return 0;
    }
    for (size_t i = 1; i < n; i++) {
        if ((s[i] & 0xC0) != 0x80) {
            return 0;
        }
        cp = (cp << 6) | (s[i] & 0x3F);
    }
    if ((n == 2 && cp < 0x80) || (n == 3 && cp < 0x800) || (n == 4 && cp < 0x10000) ||
        cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
        return 0;                          /* overlong, too large or a surrogate */
    }
    return n;
}

void aegis_json_string(FILE *out, const char *s, size_t len) {
    const unsigned char *p = (const unsigned char *)s;
    fputc('"', out);
    size_t i = 0;
    while (i < len) {
        unsigned char c = p[i];
        if (c == '"' || c == '\\') {
            fputc('\\', out);
            fputc(c, out);
            i++;
        } else if (c == '\n') {
            fputs("\\n", out); i++;
        } else if (c == '\r') {
            fputs("\\r", out); i++;
        } else if (c == '\t') {
            fputs("\\t", out); i++;
        } else if (c < 0x20 || c == 0x7F) {
            fprintf(out, "\\u%04x", c); i++;
        } else {
            size_t n = utf8_len(p + i, len - i);
            if (n == 0) {
                fputs("\\ufffd", out);     /* replacement character */
                i++;
            } else {
                fwrite(p + i, 1, n, out);
                i += n;
            }
        }
    }
    fputc('"', out);
}

void aegis_emit(FILE *out, const char *kind, int pid, const char *process,
                const char *path, size_t path_len, const char *extra, size_t extra_len) {
    fputs("{\"type\":", out);
    aegis_json_string(out, kind, strlen(kind));
    fprintf(out, ",\"pid\":%d,\"process\":", pid);
    aegis_json_string(out, process ? process : "", process ? strlen(process) : 0);
    fputs(",\"path\":", out);
    aegis_json_string(out, path, path_len);
    if (extra != NULL) {
        fputs(",\"extra\":", out);
        aegis_json_string(out, extra, extra_len);
    }
    fputs("}\n", out);
    fflush(out);
}

void aegis_emit_error(FILE *out, const char *code, const char *detail) {
    fputs("{\"type\":\"error\",\"code\":", out);
    aegis_json_string(out, code, strlen(code));
    fputs(",\"detail\":", out);
    aegis_json_string(out, detail, strlen(detail));
    fputs("}\n", out);
    fflush(out);
}
