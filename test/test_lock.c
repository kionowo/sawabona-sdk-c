/* Multi-process test for the per-license inter-process cache lock.
 *
 * N child processes concurrently apply usage deltas to the SAME cache entry
 * through the PUBLIC interface (sawabona_track_usage against an unreachable
 * server → offline buffering → the locked read-modify-write in the SDK). The
 * parent then asserts the summed delta equals exactly N*M (no lost / duplicated
 * increments) and that the cache file is still a well-formed, correctly-sealed
 * entry.
 *
 * Without the flock-guarded RMW this races and undercounts; with it the total
 * is exact. The test seeds a valid sealed entry first because offline usage
 * buffering (like the Python SDK) only accumulates onto an already-cached
 * token.
 */
#define _POSIX_C_SOURCE 200809L
#include "sawabona.h"
#include "sawabona_proof.h"

#include <cjson/cJSON.h>

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>

/* 8 processes contend on the same entry; each applies M_DELTAS deltas. Every
 * delta is a durable (fsync'd) atomic replace serialized by the entry lock, so
 * the count is kept modest — contention, not volume, exercises the race. */
#define N_CHILDREN 8
#define M_DELTAS   20
#define EXPECTED   (N_CHILDREN * M_DELTAS)

static const char *CACHE_DIR   = "/tmp/sawabona-c-lock-test-cache";
static const char *LICENSE_KEY = "TEST-LOCK-LICENSE-KEY";
static const char *PRODUCT     = "demo";
static const char *SERVER      = "http://127.0.0.1:9"; /* refused → offline */
static const char *EVENT       = "api_call";

/* sha256 hex via the shared kernel; returns a malloc'd libc string. */
static char *sha256hex(const char *s) {
    char *hex = NULL, *e = NULL;
    if (sawabona_sha256_hex((const unsigned char *)s, strlen(s), &hex, &e) != SAWABONA_OK) {
        sawabona_string_free(e); return NULL;
    }
    char *owned = strdup(hex);
    sawabona_string_free(hex);
    return owned;
}

/* HMAC-SHA256(key, data) hex via the shared kernel; malloc'd libc string. */
static char *hmac_hex(const char *key, const char *data) {
    char *mac = NULL, *e = NULL;
    if (sawabona_hmac_sha256((const unsigned char *)key, strlen(key),
                             (const unsigned char *)data, strlen(data), &mac, &e) != SAWABONA_OK) {
        sawabona_string_free(e); return NULL;
    }
    char *owned = strdup(mac);
    sawabona_string_free(mac);
    return owned;
}

/* Reconstruct the SDK's device hash: sha256hex(product_slug ":" hostname). */
static char *device_hash(void) {
    char host[256] = {0};
    if (gethostname(host, sizeof host - 1) != 0) strcpy(host, "unknown");
    char in[512];
    snprintf(in, sizeof in, "%s:%s", PRODUCT, host);
    return sha256hex(in);
}

/* The SDK's cache path: <dir>/license_<first16 of sha256hex(key)>.json */
static char *cache_file_path(void) {
    char *kh = sha256hex(LICENSE_KEY);
    if (!kh) return NULL;
    kh[16] = '\0';
    char *p = malloc(strlen(CACHE_DIR) + 64);
    if (p) sprintf(p, "%s/license_%s.json", CACHE_DIR, kh);
    free(kh);
    return p;
}

/* Compute the seal MAC exactly as the SDK does: HMAC over `serialized` with a
 * key = sha256hex("cache:" + device_hash) ASCII-hex string. */
static char *seal_mac(const char *serialized) {
    char *dh = device_hash();
    if (!dh) return NULL;
    char keyin[600];
    snprintf(keyin, sizeof keyin, "cache:%s", dh);
    free(dh);
    char *seal = sha256hex(keyin);
    if (!seal) return NULL;
    char *mac = hmac_hex(seal, serialized);
    free(seal);
    return mac;
}

/* Write a valid sealed cache entry with empty usage_deltas and a fresh
 * cached_at so cache_load accepts it. */
static int seed_cache(void) {
    cJSON *inner = cJSON_CreateObject();
    cJSON_AddStringToObject(inner, "token", "seed-token");
    cJSON_AddArrayToObject(inner, "features");
    cJSON_AddStringToObject(inner, "expires_at", "");
    cJSON_AddNumberToObject(inner, "quota", 1e9);
    cJSON_AddObjectToObject(inner, "usage_deltas");
    cJSON_AddNumberToObject(inner, "cached_at", (double)time(NULL));
    char *data = cJSON_PrintUnformatted(inner);
    cJSON_Delete(inner);
    if (!data) return -1;

    char *mac = seal_mac(data);
    if (!mac) { free(data); return -1; }
    cJSON *outer = cJSON_CreateObject();
    cJSON_AddStringToObject(outer, "data", data);
    cJSON_AddStringToObject(outer, "mac", mac);
    char *txt = cJSON_PrintUnformatted(outer);
    cJSON_Delete(outer); free(data); free(mac);
    if (!txt) return -1;

    char *path = cache_file_path();
    int rc = -1;
    if (path) {
        FILE *f = fopen(path, "wb");
        if (f) { fwrite(txt, 1, strlen(txt), f); fclose(f); rc = 0; }
        free(path);
    }
    free(txt);
    return rc;
}

static void run_child(void) {
    sawabona_config cfg = {0};
    cfg.server_url = SERVER;
    cfg.allow_insecure_http = 1;
    cfg.license_key = LICENSE_KEY;
    cfg.product_slug = PRODUCT;
    cfg.cache_dir = CACHE_DIR;
    cfg.timeout_seconds = 2;
    cfg.allow_unsigned_fallback = 1; /* no pinned key in this cache-lock test */
    char *err = NULL;
    sawabona_client *c = sawabona_client_new(&cfg, &err);
    if (!c) { fprintf(stderr, "child client_new failed: %s\n", err ? err : "?"); _exit(2); }
    for (int i = 0; i < M_DELTAS; i++) {
        sawabona_usage u = {0}; char *uerr = NULL;
        /* transport fails → SDK buffers the delta locally under the entry lock */
        sawabona_track_usage(c, EVENT, 1, NULL, &u, &uerr);
        sawabona_usage_free(&u);
        sawabona_free_string(uerr);
    }
    sawabona_client_free(c);
    _exit(0);
}

/* Read the final entry, verify the seal, and return the accumulated delta
 * (or -1 if unreadable / seal mismatch). */
/* The buffered deltas moved OUT of the token entry and into their own file: a
 * usage event is recorded before anything has validated, so its home cannot be
 * the validation's home. The shape inside is unchanged. */
static char *spool_file_path(void) {
    char *kh = sha256hex(LICENSE_KEY);
    if (!kh) return NULL;
    kh[16] = '\0';
    char *p = malloc(strlen(CACHE_DIR) + 64);
    if (p) sprintf(p, "%s/license_%s.usage.json", CACHE_DIR, kh);
    free(kh);
    return p;
}

static long read_final_delta(void) {
    char *path = spool_file_path();
    if (!path) return -1;
    FILE *f = fopen(path, "rb"); free(path);
    if (!f) return -1;
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return -1; }
    char *txt = malloc((size_t)sz + 1);
    if (!txt) { fclose(f); return -1; }
    size_t rd = fread(txt, 1, (size_t)sz, f); fclose(f); txt[rd] = '\0';

    cJSON *outer = cJSON_Parse(txt); free(txt);
    if (!outer) return -1;
    cJSON *jd = cJSON_GetObjectItemCaseSensitive(outer, "data");
    cJSON *jm = cJSON_GetObjectItemCaseSensitive(outer, "mac");
    long delta = -1;
    if (cJSON_IsString(jd) && cJSON_IsString(jm)) {
        char *want = seal_mac(jd->valuestring);
        if (want && strcmp(want, jm->valuestring) == 0) { /* seal still valid */
            cJSON *inner = cJSON_Parse(jd->valuestring);
            if (inner) {
                /* Every offline call is its own bucket: the delta is their sum. */
                cJSON *deltas = cJSON_GetObjectItemCaseSensitive(inner, "usage_deltas");
                cJSON *list = deltas ? cJSON_GetObjectItemCaseSensitive(deltas, EVENT) : NULL;
                if (cJSON_IsArray(list)) {
                    delta = 0;
                    cJSON *b = NULL;
                    cJSON_ArrayForEach(b, list) {
                        cJSON *ju = cJSON_GetObjectItemCaseSensitive(b, "units");
                        if (cJSON_IsNumber(ju)) delta += (long)ju->valuedouble;
                    }
                }
                cJSON_Delete(inner);
            }
        }
        free(want);
    }
    cJSON_Delete(outer);
    return delta;
}

int main(void) {
    printf("sawabona-sdk-c inter-process cache-lock test:\n");
    /* clean slate */
    { char cmd[256]; snprintf(cmd, sizeof cmd, "rm -rf %s", CACHE_DIR); int r = system(cmd); (void)r; }
    if (mkdir(CACHE_DIR, 0700) != 0) { perror("mkdir cache dir"); return 1; }

    if (seed_cache() != 0) { fprintf(stderr, "seed_cache failed\n"); return 1; }

    pid_t pids[N_CHILDREN];
    for (int i = 0; i < N_CHILDREN; i++) {
        pid_t p = fork();
        if (p < 0) { perror("fork"); return 1; }
        if (p == 0) run_child(); /* never returns */
        pids[i] = p;
    }
    int fails = 0;
    for (int i = 0; i < N_CHILDREN; i++) {
        int st = 0;
        waitpid(pids[i], &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            fprintf(stderr, "child %d exited abnormally (status=%d)\n", i, st); fails++;
        }
    }

    long delta = read_final_delta();
    if (delta < 0) {
        fprintf(stderr, "  FAIL: cache file unreadable or seal mismatch after concurrency\n");
        fails++;
    } else if (delta != EXPECTED) {
        fprintf(stderr, "  FAIL: delta lost/duplicated: got %ld, expected %d\n", delta, EXPECTED);
        fails++;
    } else {
        printf("  ok: %d concurrent deltas (%d procs x %d) summed exactly to %ld; entry parseable + sealed\n",
               EXPECTED, N_CHILDREN, M_DELTAS, delta);
    }

    if (fails) { printf("FAILED (%d)\n", fails); return 1; }
    printf("all passed\n");
    return 0;
}
