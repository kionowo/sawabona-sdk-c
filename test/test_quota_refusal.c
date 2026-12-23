/* A quota refusal retires a buffered event; a throttle keeps it.
 *
 * The engine answers POST /api/v1/licenses/usage with 429 and
 * reason "quota_exhausted" when the period's allowance cannot hold the event.
 * That refusal is permanent for the event: replayed later it is refused again,
 * and after the reset it would be charged to the wrong period. A 429 with no
 * reason is the request throttle and is worth retrying under the same key.
 *
 * Drives the public interface (sawabona_track_usage,
 * sawabona_take_dropped_usage, sawabona_quota_resets_at) against an in-process
 * mock engine with an allowance, a period reset and key dedup.
 */
#define _GNU_SOURCE
#include "sawabona.h"

#include <cjson/cJSON.h>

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

static const char *CACHE_DIR   = "/tmp/sawabona-c-quota-test-cache";
static const char *LICENSE_KEY = "TEST-QUOTA-LICENSE-KEY";
static const char *UNREACHABLE = "http://127.0.0.1:9";
static const char *RESETS_AT   = "2026-11-01T00:00:00Z";

#define MAX_KEYS 64
#define KEY_CAP  40
typedef struct {
    long allowance, used;
    int  throttle_next;
    int  n_seen;  char seen[MAX_KEYS][KEY_CAP];
    int  n_recv;  char recv[MAX_KEYS][KEY_CAP];
} engine_state;

static int fails = 0;
static void check(int ok, const char *what) {
    printf("  %s: %s\n", ok ? "ok" : "FAIL", what);
    if (!ok) fails++;
}

/* ---- mock engine ---------------------------------------------------------- */

static void send_status(int fd, long status, const char *body) {
    char hdr[256];
    int bl = (int)strlen(body);
    int hl = snprintf(hdr, sizeof hdr,
        "HTTP/1.1 %ld X\r\nContent-Type: application/json\r\n"
        "Content-Length: %d\r\nConnection: close\r\n\r\n", status, bl);
    if (write(fd, hdr, (size_t)hl) < 0) return;
    if (write(fd, body, (size_t)bl) < 0) return;
}

static int has_key(char (*keys)[KEY_CAP], int n, const char *k) {
    for (int i = 0; i < n; i++) if (strcmp(keys[i], k) == 0) return 1;
    return 0;
}

static void handle_conn(int fd, engine_state *st) {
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
    if (!strstr(req, "/licenses/usage")) { send_status(fd, 404, "{}"); return; }
    cJSON *b = cJSON_Parse(req + body_start);
    cJSON *jk = b ? cJSON_GetObjectItemCaseSensitive(b, "idempotency_key") : NULL;
    cJSON *ju = b ? cJSON_GetObjectItemCaseSensitive(b, "units") : NULL;
    const char *key = cJSON_IsString(jk) ? jk->valuestring : "";
    long units = cJSON_IsNumber(ju) ? (long)ju->valuedouble : 0;
    if (st->n_recv < MAX_KEYS) snprintf(st->recv[st->n_recv++], KEY_CAP, "%s", key);
    if (st->throttle_next > 0) {
        st->throttle_next--;
        send_status(fd, 429, "{\"error\":\"rate_limited\",\"message\":\"slow down\",\"status\":429}");
    } else if (has_key(st->seen, st->n_seen, key)) {
        send_status(fd, 200, "{\"status\":\"ok\"}");
    } else if (st->used + units > st->allowance) {
        char env[256];
        snprintf(env, sizeof env,
                 "{\"error\":\"rate_limited\",\"message\":\"quota\",\"status\":429,"
                 "\"reason\":\"quota_exhausted\",\"resets_at\":\"%s\"}", RESETS_AT);
        send_status(fd, 429, env);
    } else {
        if (st->n_seen < MAX_KEYS) snprintf(st->seen[st->n_seen++], KEY_CAP, "%s", key);
        st->used += units;
        send_status(fd, 200, "{\"status\":\"ok\"}");
    }
    cJSON_Delete(b);
}

static void run_engine(int lfd, engine_state *st) {
    signal(SIGPIPE, SIG_IGN);
    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) { if (errno == EINTR) continue; break; }
        handle_conn(cfd, st);
        close(cfd);
    }
    _exit(0);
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

/* ---- client helpers ------------------------------------------------------- */

static sawabona_client *client_for(const char *url) {
    sawabona_config cfg = {0};
    cfg.server_url = url;
    cfg.allow_insecure_http = 1;
    cfg.license_key = LICENSE_KEY;
    cfg.product_slug = "demo";
    cfg.cache_dir = CACHE_DIR;
    cfg.timeout_seconds = 3;
    cfg.retry_attempts = 1;
    cfg.allow_unsigned_fallback = 1;
    char *err = NULL;
    sawabona_client *c = sawabona_client_new(&cfg, &err);
    if (!c) fprintf(stderr, "client_new failed: %s\n", err ? err : "?");
    sawabona_free_string(err);
    return c;
}

static int track(sawabona_client *c, const char *ev, char **status_out) {
    sawabona_usage u = {0}; char *err = NULL;
    int rc = sawabona_track_usage(c, ev, 1, NULL, &u, &err);
    if (status_out) *status_out = u.status ? strdup(u.status) : NULL;
    sawabona_usage_free(&u); sawabona_free_string(err);
    return rc;
}

static void reset_cache_dir(void) {
    char cmd[256]; snprintf(cmd, sizeof cmd, "rm -rf %s", CACHE_DIR); int r = system(cmd); (void)r;
    mkdir(CACHE_DIR, 0700);
}

/* ---- tests ---------------------------------------------------------------- */

static void test_quota_refusal_then_reset(const char *url, engine_state *st) {
    printf("a quota refusal retires buffered events; new ones pass after the reset:\n");
    reset_cache_dir();
    memset(st, 0, sizeof *st);

    sawabona_client *off = client_for(UNREACHABLE);
    if (!off) { fails++; return; }
    int offline = 1;
    for (int i = 0; i < 3; i++) offline &= track(off, "api_call", NULL) == SAWABONA_SDK_ERR_USAGE;
    sawabona_client_free(off);
    check(offline, "three events buffered while the engine is unreachable");

    sawabona_client *c = client_for(url);
    if (!c) { fails++; return; }
    char *status = NULL;
    int rc = track(c, "api_call", &status);
    check(rc == SAWABONA_SDK_ERR_QUOTA_EXHAUSTED, "live event over the allowance returns ERR_QUOTA_EXHAUSTED");
    check(status && strcmp(status, "quota_exhausted") == 0, "out->status is \"quota_exhausted\"");
    free(status);
    const char *ra = sawabona_quota_resets_at(c);
    check(ra && strcmp(ra, RESETS_AT) == 0, "sawabona_quota_resets_at gives the reset date");
    check(st->n_recv == 4, "the engine saw three replays and the live event");

    char *json = NULL, *err = NULL;
    check(sawabona_take_dropped_usage(c, &json, &err) == SAWABONA_SDK_OK, "take_dropped_usage succeeds");
    cJSON *arr = json ? cJSON_Parse(json) : NULL;
    int n = cJSON_IsArray(arr) ? cJSON_GetArraySize(arr) : -1;
    check(n == 3, "all three buffered events reported as dropped");
    int shape = n == 3, keys_match = n == 3;
    for (int i = 0; i < n; i++) {
        cJSON *d = cJSON_GetArrayItem(arr, i);
        cJSON *ev = cJSON_GetObjectItemCaseSensitive(d, "event_type");
        cJSON *un = cJSON_GetObjectItemCaseSensitive(d, "units");
        cJSON *rs = cJSON_GetObjectItemCaseSensitive(d, "reason");
        cJSON *at = cJSON_GetObjectItemCaseSensitive(d, "resets_at");
        cJSON *k  = cJSON_GetObjectItemCaseSensitive(d, "idempotency_key");
        shape &= cJSON_IsString(ev) && strcmp(ev->valuestring, "api_call") == 0
              && cJSON_IsNumber(un) && un->valuedouble == 1
              && cJSON_IsString(rs) && strcmp(rs->valuestring, "quota_exhausted") == 0
              && cJSON_IsString(at) && strcmp(at->valuestring, RESETS_AT) == 0;
        keys_match &= cJSON_IsString(k) && has_key(st->recv, 3, k->valuestring);
    }
    check(shape, "each dropped event carries event type, units, reason, resets_at");
    check(keys_match, "the dropped keys are the ones the replay sent");
    cJSON_Delete(arr); sawabona_free_string(json); sawabona_free_string(err);

    json = NULL;
    sawabona_take_dropped_usage(c, &json, NULL);
    check(json && strcmp(json, "[]") == 0, "each dropped event is handed over once");
    sawabona_free_string(json);

    /* The period resets: the next call sends the new event and nothing else. */
    char retired[3][KEY_CAP];
    for (int i = 0; i < 3; i++) snprintf(retired[i], KEY_CAP, "%s", st->recv[i]);
    st->used = 0; st->allowance = 10; st->n_recv = 0;
    rc = track(c, "api_call", NULL);
    check(rc == SAWABONA_SDK_OK, "after the reset a new event is accepted");
    check(st->n_recv == 1 && !has_key(retired, 3, st->recv[0]),
          "retired events are not resent (the buffer is empty)");
    check(st->used == 1, "the engine counted exactly the new event");
    sawabona_client_free(c);
}

static void test_throttle_keeps_event(const char *url, engine_state *st) {
    printf("a throttle without a reason keeps the buffered event:\n");
    reset_cache_dir();
    memset(st, 0, sizeof *st);
    st->allowance = 10;

    sawabona_client *off = client_for(UNREACHABLE);
    if (!off) { fails++; return; }
    track(off, "api_call", NULL);
    sawabona_client_free(off);

    sawabona_client *c = client_for(url);
    if (!c) { fails++; return; }
    st->throttle_next = 1;
    check(track(c, "live", NULL) == SAWABONA_SDK_OK, "replay throttled, live event accepted");
    char *json = NULL;
    sawabona_take_dropped_usage(c, &json, NULL);
    check(json && strcmp(json, "[]") == 0, "a throttle drops nothing");
    sawabona_free_string(json);

    char throttled[KEY_CAP];
    snprintf(throttled, KEY_CAP, "%s", st->recv[0]);
    track(c, "live", NULL);
    check(st->n_recv == 4 && strcmp(st->recv[2], throttled) == 0,
          "the next call resends the throttled event under the same key");
    check(has_key(st->seen, st->n_seen, throttled), "the retried event is counted");

    st->throttle_next = 1;
    int rc = track(c, "live", NULL);
    check(rc == SAWABONA_SDK_ERR, "a live throttle is SAWABONA_SDK_ERR, not a quota refusal");
    sawabona_client_free(c);
}

int main(void) {
    printf("sawabona-sdk-c quota refusal test:\n");
    engine_state *st = mmap(NULL, sizeof *st, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (st == MAP_FAILED) { perror("mmap"); return 1; }
    memset(st, 0, sizeof *st);

    int port = 0;
    int lfd = start_listener(&port);
    if (lfd < 0) { fprintf(stderr, "could not start listener\n"); return 1; }
    pid_t srv = fork();
    if (srv < 0) { perror("fork"); return 1; }
    if (srv == 0) run_engine(lfd, st);
    close(lfd);

    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    test_quota_refusal_then_reset(url, st);
    test_throttle_keeps_event(url, st);

    kill(srv, SIGTERM);
    waitpid(srv, NULL, 0);
    reset_cache_dir();
    rmdir(CACHE_DIR);
    if (fails) { printf("FAILED (%d)\n", fails); return 1; }
    printf("all passed\n");
    return 0;
}
