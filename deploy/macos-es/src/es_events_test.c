/* Checks the JSON lines and the folder filter; built and run by
 * deploy/macos-es/build.sh --test and tests/test_runtime_es.py. Prints the
 * lines it makes so the Python test can parse them back. */
#include <stdio.h>
#include <string.h>

#include "es_events.h"

static int failures = 0;

static void expect(int cond, const char *what) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", what);
        failures++;
    }
}

int main(void) {
    aegis_roots roots = {0};
    expect(aegis_roots_add(&roots, "/Users/me/Documents/") == 0, "add with slash");
    expect(aegis_roots_add(&roots, "relative") != 0, "relative refused");
    const char *a = "/Users/me/Documents/x.txt";
    const char *b = "/Users/me/DocumentsOld/x.txt";
    const char *c = "/Users/me/Documents";
    expect(aegis_under_root(&roots, a, strlen(a)), "file under root");
    expect(!aegis_under_root(&roots, b, strlen(b)), "sibling prefix is not under root");
    expect(aegis_under_root(&roots, c, strlen(c)), "root itself");

    const char odd[] = "/Users/me/Documents/q\"u\\o\nte\x01\xff\xc3\xa9.txt";
    aegis_emit(stdout, "write", 42, "evil\"name", odd, sizeof(odd) - 1, NULL, 0);
    const char cmd[] = "tmutil deletelocalsnapshots /";
    aegis_emit(stdout, "exec", 7, "tmutil", "/usr/bin/tmutil", 15, cmd, sizeof(cmd) - 1);
    aegis_emit_error(stdout, "not_entitled", "no entitlement");
    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    return 0;
}
