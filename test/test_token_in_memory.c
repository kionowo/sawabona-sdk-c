/* Usage is authenticated with the token the validation RETURNED, not with
 * whatever the token file holds at the moment of the call.
 *
 * `sawabona_track_usage` re-read the cached entry for its Bearer token on
 * every call. Two ordinary situations then sent usage unauthenticated after
 * an online validation the engine had just granted: a cache directory that
 * cannot be written (the validation is best-effort about the cache, and
 * succeeds), and a token file removed underneath the process. The server
 * answered 401 to a client holding a perfectly good token.
 *
 * The client now keeps the accepted token in memory. This test runs a
 * server on a loopback port that records whether each usage request carried
 * `Authorization: Bearer`, and drives both situations.
 */
#define _GNU_SOURCE
#include "sawabona.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

static const char *CACHE_DIR   = "/tmp/sawabona-c-token-in-memory-test";
static const char *LICENSE_KEY = "TEST-TOKEN-IN-MEMORY-KEY";
static const char *PRODUCT     = "demo";
static const char *TOKEN       = "a.eyJmZWF0dXJlcyI6W119.c"; /* payload {"features":[]} */

typedef struct {
    int usage_reqs;
    int usage_with_bearer;
    int usage_with_this_token;
} mock_state;

static int failures;

/* ---- the server ----------------------------------------------------------- */

static void send_json(int fd, const char *body) {
    char hdr[256];
    int bl = (int)strlen(body);
    int hl = snprintf(hdr, sizeof hdr, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                      "Content-Length: %d\r\nConnection: close\r\n\r\n", bl);
    if (write(fd, hdr, (size_t)hl) < 0) return;
    if (write(fd, body, (size_t)bl) < 0) return;
}

static void handle_conn(int fd, mock_state *st) {
    char req[16384]; size_t len = 0; ssize_t n;
    size_t body_start = 0; long clen = -1;
    while (len < sizeof(req) - 1) {
        n = read(fd, req + len, sizeof(req) - 1 - len);
        if (n <= 0) break;
        len += (size_t)n; req[len] = '\0';
        if (!body_start) {
            char *he = strstr(req, "\r\n\r\n");
            if (he) {
                body_start = (size_t)(he - req) + 4;
                char *cl = strcasestr(req, "Content-Length:");
                if (cl) clen = strtol(cl + 15, NULL, 10);
            }
        }
        if (body_start && (clen < 0 || (long)(len - body_start) >= clen)) break;
    }
    if (strstr(req, "/geometric-proof/challenge")) {
        send_json(fd, "{\"challenge_id\":\"chal_kat0000000001\",\"seed\":7654321,"
                      "\"ops\":[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}],"
                      "\"require_gpv\":false}");
    } else if (strstr(req, "/licenses/validate")) {
        char body[256];
        snprintf(body, sizeof body, "{\"token\":\"%s\",\"expires_at\":\"\",\"quota\":1000000000}", TOKEN);
        send_json(fd, body);
    } else if (strstr(req, "/licenses/usage")) {
        st->usage_reqs++;
        const char *auth = strcasestr(req, "Authorization: Bearer ");
        if (auth) {
            st->usage_with_bearer++;
            if (strncmp(auth + strlen("Authorization: Bearer "), TOKEN, strlen(TOKEN)) == 0)
                st->usage_with_this_token++;
        }
        send_json(fd, "{\"status\":\"ok\",\"current_usage\":1,\"usage_limit\":1000000000}");
    } else {
        send_json(fd, "{}");
    }
}

static int start_listener(int *port) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return -1;
    int one = 1; setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = 0;
    if (bind(lfd, (struct sockaddr *)&a, sizeof a) != 0) { close(lfd); return -1; }
    if (listen(lfd, 16) != 0) { close(lfd); return -1; }
    socklen_t al = sizeof a;
    if (getsockname(lfd, (struct sockaddr *)&a, &al) != 0) { close(lfd); return -1; }
    *port = ntohs(a.sin_port);
    return lfd;
}

static void run_server(int lfd, mock_state *st) {
    signal(SIGPIPE, SIG_IGN);
    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) { if (errno == EINTR) continue; break; }
        handle_conn(cfd, st);
        close(cfd);
    }
    _exit(0);
}

/* ---- the client ----------------------------------------------------------- */

static sawabona_client *client_for(const char *url, const char *cache_dir) {
    sawabona_config cfg = {0};
    cfg.server_url = url;
    cfg.allow_insecure_http = 1;
    cfg.license_key = LICENSE_KEY;
    cfg.product_slug = PRODUCT;
    cfg.cache_dir = cache_dir;
    cfg.timeout_seconds = 3;
    cfg.retry_attempts = 1;
    cfg.allow_unsigned_fallback = 1;
    char *err = NULL;
    sawabona_client *c = sawabona_client_new(&cfg, &err);
    if (!c) { fprintf(stderr, "  FAIL: client_new: %s\n", err ? err : "?"); exit(1); }
    sawabona_free_string(err);
    return c;
}

static int validate_ok(sawabona_client *c, const char *what) {
    sawabona_validation v = {0}; char *err = NULL;
    int rc = sawabona_validate(c, &v, &err);
    int ok = rc == SAWABONA_SDK_OK && v.valid && v.source && strcmp(v.source, "online") == 0;
    if (!ok) { fprintf(stderr, "  FAIL: %s: validate rc=%d valid=%d (%s)\n", what, rc, v.valid, err ? err : "-"); failures++; }
    sawabona_validation_free(&v);
    sawabona_free_string(err);
    return ok;
}

static int usage_ok(sawabona_client *c, const char *what) {
    sawabona_usage u = {0}; char *err = NULL;
    int rc = sawabona_track_usage(c, "api_call", 1, NULL, &u, &err);
    int ok = rc == SAWABONA_SDK_OK && u.status && strcmp(u.status, "ok") == 0;
    if (!ok) { fprintf(stderr, "  FAIL: %s: track_usage rc=%d status=%s (%s)\n", what, rc, u.status ? u.status : "-", err ? err : "-"); failures++; }
    sawabona_usage_free(&u);
    sawabona_free_string(err);
    return ok;
}

static void expect_authenticated(const mock_state *st, int before, const char *what) {
    if (st->usage_reqs != before + 1) {
        fprintf(stderr, "  FAIL: %s: %d usage request(s) reached the server, expected %d\n",
                what, st->usage_reqs, before + 1);
        failures++;
        return;
    }
    if (st->usage_with_this_token != before + 1) {
        fprintf(stderr, "  FAIL: %s: the usage request did not carry the validated token\n", what);
        failures++;
        return;
    }
    printf("  ok: %s\n", what);
}

static void reset_dir(const char *dir) {
    char cmd[256]; snprintf(cmd, sizeof cmd, "rm -rf %s", dir); int r = system(cmd); (void)r;
    mkdir(dir, 0700);
}

int main(void) {
    printf("sawabona-sdk-c token-in-memory test:\n");
    mock_state *st = mmap(NULL, sizeof *st, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (st == MAP_FAILED) { perror("mmap"); return 1; }
    memset(st, 0, sizeof *st);
    int port = 0;
    int lfd = start_listener(&port);
    if (lfd < 0) { perror("listen"); return 1; }
    pid_t server = fork();
    if (server == 0) run_server(lfd, st);
    close(lfd);
    char url[64]; snprintf(url, sizeof url, "http://127.0.0.1:%d", port);

    /* 1. The cache cannot be written: the directory is a regular file. The
     *    validation is granted all the same, and the usage must be
     *    authenticated with the token it returned. */
    {
        const char *as_file = "/tmp/sawabona-c-token-in-memory-notadir";
        unlink(as_file);
        FILE *f = fopen(as_file, "w"); if (f) fclose(f);
        sawabona_client *c = client_for(url, as_file);
        int before = st->usage_reqs;
        if (validate_ok(c, "validate with an unwritable cache")) {
            if (usage_ok(c, "usage after an unwritable cache"))
                expect_authenticated(st, before, "usage stays authenticated when the token cache could not be written");
        }
        sawabona_client_free(c);
        unlink(as_file);
    }

    /* 2. The token file is removed after the validation. The client keeps
     *    what it was granted. */
    {
        reset_dir(CACHE_DIR);
        sawabona_client *c = client_for(url, CACHE_DIR);
        int before = st->usage_reqs;
        if (validate_ok(c, "validate with a writable cache")) {
            char cmd[256]; snprintf(cmd, sizeof cmd, "rm -f %s/*", CACHE_DIR); int r = system(cmd); (void)r;
            if (usage_ok(c, "usage after the token file was removed"))
                expect_authenticated(st, before, "usage stays authenticated after the token file was removed");
        }
        sawabona_client_free(c);
    }

    /* 3. A refusal clears the token with the grant: usage after
     *    sawabona_invalidate_cache sends nothing it was not granted. */
    {
        reset_dir(CACHE_DIR);
        sawabona_client *c = client_for(url, CACHE_DIR);
        if (validate_ok(c, "validate before a refusal")) {
            sawabona_invalidate_cache(c);
            int before_bearer = st->usage_with_bearer;
            sawabona_usage u = {0}; char *err = NULL;
            sawabona_track_usage(c, "api_call", 1, NULL, &u, &err);
            sawabona_usage_free(&u); sawabona_free_string(err);
            if (st->usage_with_bearer != before_bearer) {
                fprintf(stderr, "  FAIL: usage after a refusal still carried the revoked token\n");
                failures++;
            } else {
                printf("  ok: a refusal clears the token with the grant\n");
            }
        }
        sawabona_client_free(c);
    }

    kill(server, SIGTERM);
    waitpid(server, NULL, 0);
    if (failures) { fprintf(stderr, "%d failure(s)\n", failures); return 1; }
    printf("all passed\n");
    return 0;
}
