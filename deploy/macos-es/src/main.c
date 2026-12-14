/*
 * Aegis Sentinel Endpoint Security helper.
 *
 * Subscribes to three NOTIFY events and writes one JSON line per event on
 * stdout for core/runtime_es.py:
 *   close   a file under a watched folder closed after being modified
 *   rename  a file renamed into or inside a watched folder
 *   exec    tmutil or diskutil started (snapshot deletion is judged in Python)
 * The first line is {"type":"ready"} or {"type":"error","code":...}.
 *
 * It only observes. It never denies an operation (no AUTH events) and never
 * signals a process; stopping a process stays with the Python containment
 * code and its rules.
 *
 * Two ways to run it:
 *   child   aegis-es-helper [--] FOLDER...  (started by the Python service;
 *           lines go to stdout)
 *   system extension  started by sysextd with no arguments; folders come
 *           from ROOTS_FILE (one absolute path per line) and lines go to the
 *           one client connected to SOCKET_PATH (root only, mode 0600).
 *
 * Running it needs the com.apple.developer.endpoint-security.client
 * entitlement (granted by Apple), root, and Full Disk Access. Without the
 * entitlement es_new_client() fails with ERR_NOT_ENTITLED and the helper says
 * so on its first line and exits 3. See docs/MACOS_ENDPOINT_SECURITY.md.
 */
#include <EndpointSecurity/EndpointSecurity.h>
#include <bsm/libbsm.h>
#include <dispatch/dispatch.h>
#include <limits.h>
#include <mach/mach.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "es_events.h"

#define EXIT_USAGE 2
#define EXIT_NOT_ENTITLED 3
#define EXIT_NOT_PERMITTED 4
#define EXIT_NOT_PRIVILEGED 5
#define EXIT_OTHER 6

#define ROOTS_FILE "/Library/Application Support/Aegis Sentinel/es-roots.conf"
#define SOCKET_PATH "/var/run/aegis-sentinel-es.sock"

static aegis_roots g_roots;
static FILE *g_out;                        /* stdout, or the connected client */
static pthread_mutex_t g_out_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_socket_mode;

/* Every event line goes through here; in socket mode a failed write drops
 * the client and later lines are discarded until the next one connects. */
static void emit(const char *kind, int pid, const char *process, const char *path,
                 size_t path_len, const char *extra, size_t extra_len) {
    pthread_mutex_lock(&g_out_lock);
    if (g_out != NULL) {
        aegis_emit(g_out, kind, pid, process, path, path_len, extra, extra_len);
        if (ferror(g_out) && g_socket_mode) {
            fclose(g_out);
            g_out = NULL;
        }
    }
    pthread_mutex_unlock(&g_out_lock);
}

static const char *base_name(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static int pid_of(const es_process_t *proc) {
    return (int)audit_token_to_pid(proc->audit_token);
}

static const char *name_of(const es_process_t *proc) {
    return base_name(proc->executable->path.data);
}

static void on_close(const es_message_t *msg) {
    const es_event_close_t *ev = &msg->event.close;
    if (!ev->modified) {
        return;
    }
    const es_string_token_t *p = &ev->target->path;
    if (!aegis_under_root(&g_roots, p->data, p->length)) {
        return;
    }
    emit("write", pid_of(msg->process), name_of(msg->process),
               p->data, p->length, NULL, 0);
}

static void on_rename(const es_message_t *msg) {
    const es_event_rename_t *ev = &msg->event.rename;
    const es_string_token_t *src = &ev->source->path;
    char dest[PATH_MAX * 2];
    size_t dlen;
    if (ev->destination_type == ES_DESTINATION_TYPE_EXISTING_FILE) {
        const es_string_token_t *d = &ev->destination.existing_file->path;
        dlen = d->length < sizeof(dest) ? d->length : sizeof(dest) - 1;
        memcpy(dest, d->data, dlen);
    } else {
        const es_string_token_t *dir = &ev->destination.new_path.dir->path;
        const es_string_token_t *file = &ev->destination.new_path.filename;
        int n = snprintf(dest, sizeof(dest), "%.*s/%.*s", (int)dir->length, dir->data,
                         (int)file->length, file->data);
        if (n < 0) {
            return;
        }
        dlen = (size_t)n < sizeof(dest) ? (size_t)n : sizeof(dest) - 1;
    }
    dest[dlen] = '\0';
    if (!aegis_under_root(&g_roots, dest, dlen)) {
        return;
    }
    emit("rename", pid_of(msg->process), name_of(msg->process),
               dest, dlen, src->data, src->length);
}

static void on_exec(const es_message_t *msg) {
    const es_event_exec_t *ev = &msg->event.exec;
    const char *prog = name_of(ev->target);
    if (strcmp(prog, "tmutil") != 0 && strcmp(prog, "diskutil") != 0) {
        return;
    }
    char line[4096];
    size_t used = 0;
    uint32_t argc = es_exec_arg_count(ev);
    for (uint32_t i = 0; i < argc && used < sizeof(line) - 1; i++) {
        es_string_token_t arg = es_exec_arg(ev, i);
        if (i > 0) {
            line[used++] = ' ';
        }
        size_t take = arg.length;
        if (take > sizeof(line) - 1 - used) {
            take = sizeof(line) - 1 - used;
        }
        memcpy(line + used, arg.data, take);
        used += take;
    }
    line[used] = '\0';
    const es_string_token_t *exe = &ev->target->executable->path;
    /* The new image's pid is the same as the caller's after exec. */
    emit("exec", pid_of(ev->target), prog, exe->data, exe->length, line, used);
}

static void handle(es_client_t *client, const es_message_t *msg) {
    (void)client;
    switch (msg->event_type) {
    case ES_EVENT_TYPE_NOTIFY_CLOSE:
        on_close(msg);
        break;
    case ES_EVENT_TYPE_NOTIFY_RENAME:
        on_rename(msg);
        break;
    case ES_EVENT_TYPE_NOTIFY_EXEC:
        on_exec(msg);
        break;
    default:
        break;
    }
}

static int fail(es_new_client_result_t res) {
    switch (res) {
    case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED:
        aegis_emit_error(stdout, "not_entitled",
                         "this build lacks the com.apple.developer.endpoint-security.client "
                         "entitlement");
        return EXIT_NOT_ENTITLED;
    case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED:
        aegis_emit_error(stdout, "not_permitted",
                         "Full Disk Access (TCC) has not been granted to this helper");
        return EXIT_NOT_PERMITTED;
    case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED:
        aegis_emit_error(stdout, "not_privileged", "Endpoint Security clients must run as root");
        return EXIT_NOT_PRIVILEGED;
    case ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS:
        aegis_emit_error(stdout, "too_many_clients", "the system has too many ES clients");
        return EXIT_OTHER;
    default:
        aegis_emit_error(stdout, "es_new_client_failed", "es_new_client returned an error");
        return EXIT_OTHER;
    }
}

/* Reads one absolute folder per line; the strings live until exit. */
static int read_roots_file(void) {
    FILE *f = fopen(ROOTS_FILE, "r");
    if (f == NULL) {
        return -1;
    }
    char line[PATH_MAX];
    while (fgets(line, sizeof(line), f) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        char *copy = strdup(line);
        if (copy == NULL || aegis_roots_add(&g_roots, copy) != 0) {
            free(copy);
        }
    }
    fclose(f);
    return 0;
}

/* Accepts one client at a time on SOCKET_PATH; a new client replaces the old. */
static int serve_socket(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strlcpy(addr.sun_path, SOCKET_PATH, sizeof(addr.sun_path));
    unlink(SOCKET_PATH);
    mode_t old = umask(077);
    int bound = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    umask(old);
    if (bound != 0 || chmod(SOCKET_PATH, 0600) != 0 || listen(fd, 1) != 0) {
        close(fd);
        return -1;
    }
    dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0,
                                                   dispatch_get_global_queue(0, 0));
    dispatch_source_set_event_handler(src, ^{
        int client = accept(fd, NULL, NULL);
        if (client < 0) {
            return;
        }
        uid_t uid;
        gid_t gid;
        if (getpeereid(client, &uid, &gid) != 0 || uid != 0) {
            close(client);                 /* root only */
            return;
        }
        FILE *out = fdopen(client, "w");
        if (out == NULL) {
            close(client);
            return;
        }
        pthread_mutex_lock(&g_out_lock);
        if (g_out != NULL) {
            fclose(g_out);
        }
        g_out = out;
        fputs("{\"type\":\"ready\",\"version\":1}\n", g_out);
        fflush(g_out);
        pthread_mutex_unlock(&g_out_lock);
    });
    dispatch_resume(src);
    return 0;
}

int main(int argc, char **argv) {
    int first = 1;
    if (argc > 1 && strcmp(argv[1], "--") == 0) {
        first = 2;
    }
    g_socket_mode = (argc == 1);
    if (g_socket_mode) {
        signal(SIGPIPE, SIG_IGN);          /* a client going away is not fatal */
        if (read_roots_file() != 0) {
            fprintf(stderr, "aegis-es: cannot read %s\n", ROOTS_FILE);
        }
    } else {
        signal(SIGPIPE, SIG_DFL);          /* the reader went away: stop */
        g_out = stdout;
        for (int i = first; i < argc; i++) {
            if (aegis_roots_add(&g_roots, argv[i]) != 0) {
                aegis_emit_error(stdout, "usage",
                                 "each folder must be an absolute path (64 at most)");
                return EXIT_USAGE;
            }
        }
    }
    if (g_roots.count == 0) {
        aegis_emit_error(stdout, "usage", "usage: aegis-es-helper [--] FOLDER...");
        return EXIT_USAGE;
    }

    es_client_t *client = NULL;
    es_new_client_result_t res = es_new_client(&client, ^(es_client_t *c, const es_message_t *m) {
        handle(c, m);
    });
    if (res != ES_NEW_CLIENT_RESULT_SUCCESS) {
        return fail(res);
    }

    /* Our own writes to stdout go to a pipe, but mute ourselves anyway. */
    audit_token_t self;
    mach_msg_type_number_t size = TASK_AUDIT_TOKEN_COUNT;
    if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self, &size) == KERN_SUCCESS) {
        es_mute_process(client, &self);
    }

    es_event_type_t events[] = {ES_EVENT_TYPE_NOTIFY_CLOSE, ES_EVENT_TYPE_NOTIFY_RENAME,
                                ES_EVENT_TYPE_NOTIFY_EXEC};
    if (es_subscribe(client, events, (uint32_t)(sizeof(events) / sizeof(events[0]))) != ES_RETURN_SUCCESS) {
        aegis_emit_error(stdout, "subscribe_failed", "es_subscribe failed");
        es_delete_client(client);
        return EXIT_OTHER;
    }
    if (g_socket_mode) {
        if (serve_socket() != 0) {
            fprintf(stderr, "aegis-es: cannot listen on %s: %s\n", SOCKET_PATH, strerror(errno));
            es_delete_client(client);
            return EXIT_OTHER;
        }
    } else {
        fputs("{\"type\":\"ready\",\"version\":1}\n", stdout);
        fflush(stdout);
    }
    dispatch_main();
}
