/* See interleave_mock.h. */
#define _GNU_SOURCE
#include "interleave_mock.h"
#include "sawabona_proof.h"

#include <cjson/cJSON.h>

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>

#define IL_EVENT    "api"
#define IL_MAX_KEYS 32
#define IL_KEY_CAP  48

/* Shared with the forked engine (MAP_SHARED), so the parent reads what it saw. */
typedef struct {
    int mode;
    int injected;                     /* B was written while A's POST was in flight */
    int merged_post;                  /* some POST carried 8 units: A and B summed */
    int n_keys;                       /* keys committed, first sighting only */
    char keys[IL_MAX_KEYS][IL_KEY_CAP];
    long units[IL_MAX_KEYS];          /* units committed under each key */
} il_state;

static il_state *il = NULL;
static pid_t il_server = -1;
static char il_dir[512], il_license[256], il_product[128];

/* ---- the SDK's sealed on-disk format ------------------------------------ */

static char *il_sha256hex(const char *s) {
    char *hex = NULL, *e = NULL;
    if (sawabona_sha256_hex((const unsigned char *)s, strlen(s), &hex, &e) != SAWABONA_OK) {
        sawabona_string_free(e); return NULL;
    }
    char *owned = strdup(hex); sawabona_string_free(hex); return owned;
}

static char *il_hmac_hex(const char *key, const char *data) {
    char *mac = NULL, *e = NULL;
    if (sawabona_hmac_sha256((const unsigned char *)key, strlen(key),
                             (const unsigned char *)data, strlen(data), &mac, &e) != SAWABONA_OK) {
        sawabona_string_free(e); return NULL;
    }
    char *owned = strdup(mac); sawabona_string_free(mac); return owned;
}

static char *il_entry_path(const char *suffix) {
    char *kh = il_sha256hex(il_license);
    if (!kh) return NULL;
    kh[16] = '\0';
    size_t n = strlen(il_dir) + 64;
    char *p = malloc(n);
    if (p) snprintf(p, n, "%s/license_%s%s", il_dir, kh, suffix);
    free(kh);
    return p;
}

static char *il_seal(const char *data) {
    char host[256] = {0};
    if (gethostname(host, sizeof host - 1) != 0) strcpy(host, "unknown");
    char in[512]; snprintf(in, sizeof in, "%s:%s", il_product, host);
    char *dh = il_sha256hex(in);
    if (!dh) return NULL;
    char keyin[600]; snprintf(keyin, sizeof keyin, "cache:%s", dh); free(dh);
    char *seal = il_sha256hex(keyin);
    if (!seal) return NULL;
    char *mac = il_hmac_hex(seal, data); free(seal);
    return mac;
}

static cJSON *il_read_at(char *path) {
    if (!path) return NULL;
    FILE *f = fopen(path, "rb"); free(path);
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return NULL; }
    char *txt = malloc((size_t)sz + 1);
    if (!txt) { fclose(f); return NULL; }
    size_t rd = fread(txt, 1, (size_t)sz, f); fclose(f); txt[rd] = '\0';
    cJSON *outer = cJSON_Parse(txt); free(txt);
    if (!outer) return NULL;
    cJSON *jd = cJSON_GetObjectItemCaseSensitive(outer, "data");
    cJSON *jm = cJSON_GetObjectItemCaseSensitive(outer, "mac");
    cJSON *inner = NULL;
    if (cJSON_IsString(jd) && cJSON_IsString(jm)) {
        char *want = il_seal(jd->valuestring);
        if (want && strcmp(want, jm->valuestring) == 0) inner = cJSON_Parse(jd->valuestring);
        free(want);
    }
    cJSON_Delete(outer);
    return inner;
}

static cJSON *il_read(void) { return il_read_at(il_entry_path(".json")); }

/* Buffered usage lives in its own sealed file now: a usage event is recorded
 * before anything has validated, so its home cannot be the validation's home.
 * The shape inside is unchanged. */
static cJSON *il_read_spool(void) { return il_read_at(il_entry_path(".usage.json")); }

static int il_write_at(cJSON *inner, const char *suffix);

static int il_write(cJSON *inner) { return il_write_at(inner, ".json"); }
static int il_write_spool(cJSON *inner) { return il_write_at(inner, ".usage.json"); }

static int il_write_at(cJSON *inner, const char *suffix) {
    char *data = cJSON_PrintUnformatted(inner);
    if (!data) return -1;
    char *mac = il_seal(data);
    cJSON *outer = cJSON_CreateObject();
    cJSON_AddStringToObject(outer, "data", data);
    cJSON_AddStringToObject(outer, "mac", mac ? mac : "");
    char *txt = cJSON_PrintUnformatted(outer);
    cJSON_Delete(outer); free(data); free(mac);
    char *path = il_entry_path(suffix);
    int rc = -1;
    if (txt && path) {
        size_t n = strlen(path) + 8;
        char *tmp = malloc(n);
        if (tmp) {
            snprintf(tmp, n, "%s.tmp", path);
            FILE *f = fopen(tmp, "wb");
            if (f) {
                fwrite(txt, 1, strlen(txt), f);
                fclose(f);
                rc = rename(tmp, path) == 0 ? 0 : -1;
            }
            free(tmp);
        }
    }
    free(path); free(txt);
    return rc;
}

static cJSON *il_bucket(long units, const char *key) {
    cJSON *b = cJSON_CreateObject();
    cJSON_AddNumberToObject(b, "units", (double)units);
    cJSON_AddStringToObject(b, "idempotency_key", key);
    return b;
}

/* New usage of the same event, arriving while A's POST is in flight. Written
 * under the SDK's own entry lock, as a concurrent track call would be. */
static void il_inject_b(void) {
    char *lp = il_entry_path(".lock");
    if (!lp) return;
    int fd = open(lp, O_RDWR | O_CREAT, 0600); free(lp);
    if (fd < 0) return;
    if (flock(fd, LOCK_EX) == 0) {
        cJSON *inner = il_read_spool();
        if (!inner) inner = cJSON_CreateObject();
        if (inner) {
            cJSON *deltas = cJSON_GetObjectItemCaseSensitive(inner, "usage_deltas");
            if (!cJSON_IsObject(deltas)) {
                cJSON_DeleteItemFromObjectCaseSensitive(inner, "usage_deltas");
                deltas = cJSON_AddObjectToObject(inner, "usage_deltas");
            }
            cJSON *list = cJSON_GetObjectItemCaseSensitive(deltas, IL_EVENT);
            if (!cJSON_IsArray(list)) list = cJSON_AddArrayToObject(deltas, IL_EVENT);
            cJSON_AddItemToArray(list, il_bucket(3, "B"));
            if (il_write_spool(inner) == 0) il->injected = 1;
            cJSON_Delete(inner);
        }
        flock(fd, LOCK_UN);
    }
    close(fd);
}

/* ---- the mock engine ----------------------------------------------------- */

static void il_send(int fd, int status, const char *body) {
    char hdr[256];
    int bl = (int)strlen(body);
    int hl = snprintf(hdr, sizeof hdr,
        "HTTP/1.1 %d X\r\nContent-Type: application/json\r\n"
        "Content-Length: %d\r\nConnection: close\r\n\r\n", status, bl);
    if (write(fd, hdr, (size_t)hl) < 0) return;
    if (write(fd, body, (size_t)bl) < 0) return;
}

static int il_key_index(const char *key) {
    for (int i = 0; i < il->n_keys; i++)
        if (strcmp(il->keys[i], key) == 0) return i;
    return -1;
}

static void il_handle(int fd) {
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
    if (!strstr(req, "/licenses/usage")) { il_send(fd, 404, "{}"); return; }

    cJSON *jb = cJSON_Parse(req + body_start);
    cJSON *ju = jb ? cJSON_GetObjectItemCaseSensitive(jb, "units") : NULL;
    cJSON *jk = jb ? cJSON_GetObjectItemCaseSensitive(jb, "idempotency_key") : NULL;
    long units = cJSON_IsNumber(ju) ? (long)ju->valuedouble : 0;
    char key[IL_KEY_CAP] = {0};
    if (cJSON_IsString(jk)) snprintf(key, sizeof key, "%s", jk->valuestring);
    cJSON_Delete(jb);

    if (units == 8) il->merged_post = 1;
    int first_a = strcmp(key, "A") == 0 && !il->injected;
    if (first_a && il->mode == SAWABONA_INTERLEAVE_REFUSED) {
        il_inject_b();
        il_send(fd, 503, "{\"error\":\"unavailable\"}"); /* nothing committed */
        return;
    }
    if (il_key_index(key) < 0 && il->n_keys < IL_MAX_KEYS) {
        /* First sighting commits (UNIQUE(license_id, idempotency_key)); a
         * repeat returns the original answer and commits nothing. */
        int idx = il->n_keys++;
        snprintf(il->keys[idx], IL_KEY_CAP, "%s", key);
        il->units[idx] = units;
        if (first_a) { il_inject_b(); return; } /* committed, answer lost */
    }
    il_send(fd, 200, "{\"status\":\"ok\",\"current_usage\":0,\"usage_limit\":1000000000}");
}

int sawabona_interleave_start(int mode, const char *cache_dir, const char *license_key,
                              const char *product) {
    snprintf(il_dir, sizeof il_dir, "%s", cache_dir);
    snprintf(il_license, sizeof il_license, "%s", license_key);
    snprintf(il_product, sizeof il_product, "%s", product);
    char cmd[600]; snprintf(cmd, sizeof cmd, "rm -rf '%s'", il_dir);
    if (system(cmd) != 0) { /* nothing to remove */ }
    mkdir(il_dir, 0700);

    il = mmap(NULL, sizeof *il, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (il == MAP_FAILED) { il = NULL; return -1; }
    memset(il, 0, sizeof *il);
    il->mode = mode;

    cJSON *inner = cJSON_CreateObject();
    cJSON_AddStringToObject(inner, "token", "seed-token");
    cJSON_AddArrayToObject(inner, "features");
    cJSON_AddStringToObject(inner, "expires_at", "");
    cJSON_AddNumberToObject(inner, "quota", 1e9);
    cJSON *list = cJSON_AddArrayToObject(cJSON_AddObjectToObject(inner, "usage_deltas"), IL_EVENT);
    cJSON_AddItemToArray(list, il_bucket(5, "A"));
    cJSON_AddNumberToObject(inner, "cached_at", (double)time(NULL));
    int wrote = il_write(inner);
    cJSON_Delete(inner);
    if (wrote != 0) return -1;

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return -1;
    int one = 1; setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = 0;
    socklen_t al = sizeof a;
    if (bind(lfd, (struct sockaddr *)&a, sizeof a) != 0 || listen(lfd, 16) != 0 ||
        getsockname(lfd, (struct sockaddr *)&a, &al) != 0) { close(lfd); return -1; }

    il_server = fork();
    if (il_server < 0) { close(lfd); return -1; }
    if (il_server == 0) {
        signal(SIGPIPE, SIG_IGN);
        for (;;) {
            int cfd = accept(lfd, NULL, NULL);
            if (cfd < 0) { if (errno == EINTR) continue; break; }
            il_handle(cfd);
            close(cfd);
        }
        _exit(0);
    }
    close(lfd);
    return ntohs(a.sin_port);
}

static int il_check(int cond, const char *msg) {
    printf(cond ? "  ok: %s\n" : "  FAIL: %s\n", msg);
    fflush(stdout);
    return cond ? 0 : 1;
}

int sawabona_interleave_finish(void) {
    if (!il) return il_check(0, "the mock engine was started");
    if (il_server > 0) { kill(il_server, SIGTERM); waitpid(il_server, NULL, 0); il_server = -1; }

    /* What is still buffered: bucket count over every event, units per key. */
    int buckets = -1;
    long a = -1, b = -1;
    /* Buffered usage lives in the spool now; an entry written before the spool
     * existed may still carry some until a take drains it. What is "still
     * buffered" is the two together. */
    for (int src = 0; src < 2; src++) {
        cJSON *inner = src == 0 ? il_read_spool() : il_read();
        if (!inner) continue;
        if (buckets < 0) buckets = 0;
        cJSON *deltas = cJSON_GetObjectItemCaseSensitive(inner, "usage_deltas");
        cJSON *ev = NULL;
        cJSON_ArrayForEach(ev, deltas) {
            cJSON *bk = NULL;
            cJSON_ArrayForEach(bk, ev) {
                buckets++;
                cJSON *jk = cJSON_GetObjectItemCaseSensitive(bk, "idempotency_key");
                cJSON *ju = cJSON_GetObjectItemCaseSensitive(bk, "units");
                long u = cJSON_IsNumber(ju) ? (long)ju->valuedouble : -1;
                if (cJSON_IsString(jk) && strcmp(jk->valuestring, "A") == 0) a = u;
                if (cJSON_IsString(jk) && strcmp(jk->valuestring, "B") == 0) b = u;
            }
        }
        cJSON_Delete(inner);
    }

    int ia = il_key_index("A"), ib = il_key_index("B");
    int fails = 0;
    fails += il_check(il->injected, "new usage under key B arrived while A's POST was in flight");
    fails += il_check(!il->merged_post, "no POST carried A and B merged into 8 units");
    if (il->mode == SAWABONA_INTERLEAVE_LOST_ANSWER) {
        fails += il_check(ia >= 0 && il->units[ia] == 5, "key A charged exactly once, at 5 units");
        fails += il_check(ib >= 0 && il->units[ib] == 3, "key B charged exactly once, at 3 units");
        fails += il_check(buckets == 0, "the buffer is drained");
    } else {
        fails += il_check(ia < 0, "the refused key A was not charged");
        fails += il_check(buckets == 2 && a == 5 && b == 3,
                          "A and B stay two buckets: A = 5 (not 8), B = 3");
    }
    munmap(il, sizeof *il);
    il = NULL;
    return fails;
}
