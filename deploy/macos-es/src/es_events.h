/*
 * Aegis Sentinel Endpoint Security helper: the parts that do not need the
 * EndpointSecurity framework (JSON lines and the folder filter), so a plain
 * test program can exercise them on any macOS runner.
 */
#ifndef AEGIS_ES_EVENTS_H
#define AEGIS_ES_EVENTS_H

#include <stddef.h>
#include <stdio.h>

#define AEGIS_MAX_ROOTS 64

typedef struct {
    const char *paths[AEGIS_MAX_ROOTS];
    size_t lens[AEGIS_MAX_ROOTS];
    size_t count;
} aegis_roots;

/* Adds a watched folder; a trailing slash is ignored. 0 on success. */
int aegis_roots_add(aegis_roots *roots, const char *path);

/* 1 if path is a watched folder or lies under one, else 0. */
int aegis_under_root(const aegis_roots *roots, const char *path, size_t len);

/* Writes s (len bytes) as a JSON string, quotes included. Control bytes and
 * invalid UTF-8 are escaped, so every line stays valid JSON. */
void aegis_json_string(FILE *out, const char *s, size_t len);

/* One line per event. kind is "write", "rename" or "exec". For "rename",
 * path is the new name and extra the old one; for "exec", path is the program
 * and extra the command line. extra may be NULL. */
void aegis_emit(FILE *out, const char *kind, int pid, const char *process,
                const char *path, size_t path_len, const char *extra, size_t extra_len);

/* {"type":"error","code":...,"detail":...} */
void aegis_emit_error(FILE *out, const char *code, const char *detail);

#endif
