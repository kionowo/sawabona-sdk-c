/* Offline usage take-and-clear + replay + rebuffer + idempotency test.
 *
 * The C SDK BUFFERS offline usage deltas (cache_bump_delta) and REPLAYS them
 * over HTTP on the next successful contact, exactly once, without dropping them
 * across a token refresh. It also checks a STABLE idempotency key
 * per buffered delta bucket so a lost response after a server-side commit cannot
 * re-bill on retry. This test drives the PUBLIC interface (sawabona_track_usage
 * / sawabona_validate) against a real in-process mock HTTP server and asserts:
 *
 *  1. reconnect replay — usage buffered while offline is replayed to the server
 *     exactly once on the next successful call, and the buffer empties;
 *  2. token-refresh preservation — a validate() that rewrites the cache entry
 *     with a fresh token MERGES prior buffered deltas rather than dropping them;
 *  3. dropped-response idempotency — when the server COMMITS the
 *     units but the response is LOST on the first attempt, the retry resends the
 *     SAME idempotency key so the mmap unit counter increments EXACTLY once;
 *  4. distinct deltas get distinct keys; a token refresh preserves the key;
 *  5. concurrent_replay (ported from the TypeScript SDK, through the shared
 *     interleave_mock) — units under different keys never share a bucket;
 *  6. an entry in the old shape (one number per event) reads as buckets, and
 *     the quota check sums them against the SIGNED limit — the
 *     number written in the cache file never decides;
 *  7. a licence refused at the CHALLENGE stage is a denial, not an outage.
 *
 * The mock server is idempotency-aware: it commits a POST /api/v1/licenses/usage
 * only the FIRST time it sees a given idempotency_key (mirroring the server's
 * UNIQUE(license_id, idempotency_key) dedup), counting committed `units` through
 * a shared (mmap) state so "exactly once" is checked against ground truth. It
 * can be armed to DROP a response after committing, to simulate a lost reply.
 */
#define _GNU_SOURCE
#include "sawabona.h"
#include "sawabona_proof.h"
#include "interleave_mock.h"

#include <cjson/cJSON.h>
#include <sodium.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static const char *CACHE_DIR   = "/tmp/sawabona-c-replay-test-cache";
static const char *LICENSE_KEY = "TEST-REPLAY-LICENSE-KEY";
static const char *PRODUCT     = "demo";
static const char *UNREACHABLE = "http://127.0.0.1:9"; /* refused → offline */
static const char *EVENT       = "api_call";
static const char *EVENT2      = "storage_gb";

#define N_OFFLINE 5   /* units buffered while offline before the reconnect */

/* Shared mock-server state (mmap'd MAP_SHARED so the forked server and the
 * parent observe the same counters + dedup table). */
#define MAX_KEYS 128
#define KEY_CAP  40
typedef struct {
    long total_units;         /* committed (deduped) units on /licenses/usage */
    long usage_reqs;          /* number of usage requests received */
    int  drop_count;          /* remaining responses to drop (fault injection) */
    int  n_keys;              /* recorded idempotency keys */
    char keys[MAX_KEYS][KEY_CAP];
    long key_units[MAX_KEYS]; /* units committed under each recorded key */
    long challenge_status;    /* non-zero: the challenge answers this refusal */
    int  challenge_reqs;      /* challenge requests received */
} mock_state;

/* ---- cache-seal helpers (reconstruct the SDK's sealed on-disk format) ----- */

static char *sha256hex(const char *s) {
    char *hex = NULL, *e = NULL;
    if (sawabona_sha256_hex((const unsigned char *)s, strlen(s), &hex, &e) != SAWABONA_OK) {
        sawabona_string_free(e); return NULL;
    }
    char *owned = strdup(hex); sawabona_string_free(hex); return owned;
}
static char *hmac_hex(const char *key, const char *data) {
    char *mac = NULL, *e = NULL;
    if (sawabona_hmac_sha256((const unsigned char *)key, strlen(key),
                             (const unsigned char *)data, strlen(data), &mac, &e) != SAWABONA_OK) {
        sawabona_string_free(e); return NULL;
    }
    char *owned = strdup(mac); sawabona_string_free(mac); return owned;
}
static char *device_hash(void) {
    char host[256] = {0};
    if (gethostname(host, sizeof host - 1) != 0) strcpy(host, "unknown");
    char in[512]; snprintf(in, sizeof in, "%s:%s", PRODUCT, host);
    return sha256hex(in);
}
static char *cache_file_path(void) {
    char *kh = sha256hex(LICENSE_KEY);
    if (!kh) return NULL;
    kh[16] = '\0';
    char *p = malloc(strlen(CACHE_DIR) + 64);
    if (p) sprintf(p, "%s/license_%s.json", CACHE_DIR, kh);
    free(kh); return p;
}
/* Buffered deltas live beside the entry now, in their own sealed file. */
static char *spool_file_path(void) {
    char *kh = sha256hex(LICENSE_KEY);
    if (!kh) return NULL;
    kh[16] = '\0';
    char *p = malloc(strlen(CACHE_DIR) + 64);
    if (p) sprintf(p, "%s/license_%s.usage.json", CACHE_DIR, kh);
    free(kh); return p;
}

static char *seal_mac(const char *serialized) {
    char *dh = device_hash(); if (!dh) return NULL;
    char keyin[600]; snprintf(keyin, sizeof keyin, "cache:%s", dh); free(dh);
    char *seal = sha256hex(keyin); if (!seal) return NULL;
    char *mac = hmac_hex(seal, serialized); free(seal); return mac;
}

/* Seal and write `inner` as the cache entry. */
static int write_inner(cJSON *inner) {
    char *data = cJSON_PrintUnformatted(inner);
    if (!data) return -1;
    char *mac = seal_mac(data); if (!mac) { free(data); return -1; }
    cJSON *outer = cJSON_CreateObject();
    cJSON_AddStringToObject(outer, "data", data);
    cJSON_AddStringToObject(outer, "mac", mac);
    char *txt = cJSON_PrintUnformatted(outer);
    cJSON_Delete(outer); free(data); free(mac);
    if (!txt) return -1;
    char *path = cache_file_path(); int rc = -1;
    if (path) { FILE *f = fopen(path, "wb"); if (f) { fwrite(txt, 1, strlen(txt), f); fclose(f); rc = 0; } free(path); }
    free(txt); return rc;
}

static cJSON *base_inner(double quota) {
    cJSON *inner = cJSON_CreateObject();
    /* A decodable unsigned JWT (payload "{}", no exp): the insecure offline
     * cache refuses a token whose payload it cannot read. */
    cJSON_AddStringToObject(inner, "token", "seed.e30.token");
    cJSON_AddArrayToObject(inner, "features");
    cJSON_AddStringToObject(inner, "expires_at", "");
    cJSON_AddNumberToObject(inner, "quota", quota);
    cJSON_AddNumberToObject(inner, "cached_at", (double)time(NULL));
    return inner;
}

/* Write a valid sealed entry with a token, big quota and empty deltas. */
static int seed_cache(void) {
    cJSON *inner = base_inner(1e9);
    cJSON_AddObjectToObject(inner, "usage_deltas");
    int rc = write_inner(inner);
    cJSON_Delete(inner);
    return rc;
}

/* Parse + unseal the on-disk entry; returns the inner object (caller frees) or
 * NULL if missing / seal-mismatch. */
static cJSON *load_inner_at(char *path) {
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
        char *want = seal_mac(jd->valuestring);
        if (want && strcmp(want, jm->valuestring) == 0) inner = cJSON_Parse(jd->valuestring);
        free(want);
    }
    cJSON_Delete(outer);
    return inner;
}

/* The on-disk bucket list for `event` (a detached copy; caller frees) or NULL. */
static cJSON *load_inner(void) { return load_inner_at(cache_file_path()); }

/* Every bucket for `event`, from the spool AND from anything an older version
 * left inside the entry — which is exactly what a take drains. */
static cJSON *read_buckets(const char *event) {
    cJSON *copy = cJSON_CreateArray();
    int seen = 0;
    char *(*paths[2])(void) = { spool_file_path, cache_file_path };
    for (int i = 0; i < 2; i++) {
        cJSON *inner = load_inner_at(paths[i]());
        if (!inner) continue;
        seen = 1;
        cJSON *deltas = cJSON_GetObjectItemCaseSensitive(inner, "usage_deltas");
        cJSON *list = deltas ? cJSON_GetObjectItemCaseSensitive(deltas, event) : NULL;
        cJSON *b = NULL;
        if (cJSON_IsArray(list)) cJSON_ArrayForEach(b, list)
            cJSON_AddItemToArray(copy, cJSON_Duplicate(b, 1));
        cJSON_Delete(inner);
    }
    if (!seen) { cJSON_Delete(copy); return NULL; }
    return copy;
}

/* Buffered units for `event`, summed over its buckets (verifying the seal).
 * -1 if the entry is missing / unsealed; 0 when nothing is buffered. */
static long read_delta_ev(const char *event) {
    cJSON *list = read_buckets(event);
    if (!list) return -1;
    long total = 0;
    cJSON *b = NULL;
    cJSON_ArrayForEach(b, list) {
        cJSON *ju = cJSON_GetObjectItemCaseSensitive(b, "units");
        if (cJSON_IsNumber(ju)) total += (long)ju->valuedouble;
    }
    cJSON_Delete(list);
    return total;
}
static long read_delta(void) { return read_delta_ev(EVENT); }

/* The idempotency key of `event`'s bucket number `idx` and its units (malloc'd;
 * caller frees), or NULL if there is no such bucket. */
static char *read_bucket(const char *event, int idx, long *units) {
    cJSON *list = read_buckets(event);
    if (!list) return NULL;
    cJSON *b = cJSON_GetArrayItem(list, idx);
    cJSON *jk = b ? cJSON_GetObjectItemCaseSensitive(b, "idempotency_key") : NULL;
    cJSON *ju = b ? cJSON_GetObjectItemCaseSensitive(b, "units") : NULL;
    char *owned = cJSON_IsString(jk) ? strdup(jk->valuestring) : NULL;
    if (units) *units = cJSON_IsNumber(ju) ? (long)ju->valuedouble : -1;
    cJSON_Delete(list);
    return owned;
}
static char *read_delta_key_at(const char *event, int idx) { return read_bucket(event, idx, NULL); }

/* Every bucket key of `event`, comma-joined in order (malloc'd; caller frees),
 * or NULL when nothing is buffered. */
static char *read_delta_keys(const char *event) {
    cJSON *list = read_buckets(event);
    if (!list || !list->child) { cJSON_Delete(list); return NULL; }
    size_t cap = 1;
    cJSON *b = NULL;
    cJSON_ArrayForEach(b, list) cap += KEY_CAP + 1;
    char *out = calloc(cap, 1);
    cJSON_ArrayForEach(b, list) {
        cJSON *jk = cJSON_GetObjectItemCaseSensitive(b, "idempotency_key");
        if (out && cJSON_IsString(jk)) {
            if (out[0]) strcat(out, ",");
            strncat(out, jk->valuestring, KEY_CAP);
        }
    }
    cJSON_Delete(list);
    return out;
}

/* Units the mock committed under `key`; -1 if it never saw the key. */
static long committed_under(const mock_state *st, const char *key) {
    for (int i = 0; i < st->n_keys; i++)
        if (strcmp(st->keys[i], key) == 0) return st->key_units[i];
    return -1;
}

/* ---- mock HTTP server (challenge / validate / usage) --------------------- */

static long parse_units(const char *body) {
    const char *k = strstr(body, "\"units\"");
    if (!k) return 0;
    k += 7;
    while (*k && (*k == ':' || *k == ' ')) k++;
    return strtol(k, NULL, 10);
}

/* Extract the JSON string value of "idempotency_key" (empty if absent). */
static void parse_idem_key(const char *body, char *out, size_t cap) {
    out[0] = '\0';
    const char *k = strstr(body, "\"idempotency_key\"");
    if (!k) return;
    k = strchr(k, ':');
    if (!k) return;
    k++;
    while (*k == ' ' || *k == '\t') k++;
    if (*k != '"') return;
    k++;
    size_t i = 0;
    while (*k && *k != '"' && i + 1 < cap) out[i++] = *k++;
    out[i] = '\0';
}

static void send_status(int fd, long status, const char *body) {
    char hdr[256];
    int bl = (int)strlen(body);
    int hl = snprintf(hdr, sizeof hdr,
        "HTTP/1.1 %ld X\r\nContent-Type: application/json\r\n"
        "Content-Length: %d\r\nConnection: close\r\n\r\n", status, bl);
    if (write(fd, hdr, (size_t)hl) < 0) return;
    if (write(fd, body, (size_t)bl) < 0) return;
}
static void send_json(int fd, const char *body) { send_status(fd, 200, body); }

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
    const char *body = req + body_start;
    if (strstr(req, "/geometric-proof/challenge") && st->challenge_status) {
        st->challenge_reqs++;
        char env[256];
        snprintf(env, sizeof env, "{\"error\":\"license_revoked\",\"message\":\"License has been revoked\","
                                  "\"status\":%ld,\"reason\":\"license_revoked\"}", st->challenge_status);
        send_status(fd, st->challenge_status, env);
    } else if (strstr(req, "/geometric-proof/challenge")) {
        st->challenge_reqs++;
        send_json(fd, "{\"challenge_id\":\"chal_kat0000000001\",\"seed\":7654321,"
                      "\"ops\":[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}],"
                      "\"require_gpv\":false}");
    } else if (strstr(req, "/licenses/validate")) {
        /* token middle segment = base64url({"features":[]}) so jwt decode is clean */
        send_json(fd, "{\"token\":\"a.eyJmZWF0dXJlcyI6W119.c\",\"expires_at\":\"\",\"quota\":1000000000}");
    } else if (strstr(req, "/licenses/usage")) {
        long units = parse_units(body);
        char key[KEY_CAP]; parse_idem_key(body, key, sizeof key);
        st->usage_reqs++;
        int seen = 0;
        for (int i = 0; i < st->n_keys; i++)
            if (strcmp(st->keys[i], key) == 0) { seen = 1; break; }
        if (!seen) {
            /* First sighting of this key → COMMIT (mirrors UNIQUE(license_id,
             * idempotency_key)). A repeat of the same key records nothing. */
            if (key[0] && st->n_keys < MAX_KEYS) {
                st->key_units[st->n_keys] = units;
                snprintf(st->keys[st->n_keys++], KEY_CAP, "%s", key);
            }
            st->total_units += units;
        }
        if (st->drop_count > 0) {
            /* Fault injection: the units are already committed above, but the
             * response is LOST — close without replying so the client sees a
             * transport error and must retry. */
            st->drop_count--;
            return;
        }
        send_json(fd, "{\"status\":\"ok\",\"current_usage\":0,\"usage_limit\":1000000000}");
    } else {
        send_json(fd, "{}");
    }
}

static void run_mock_server(int lfd, mock_state *st) {
    signal(SIGPIPE, SIG_IGN);
    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) { if (errno == EINTR) continue; break; }
        handle_conn(cfd, st);
        close(cfd);
    }
    _exit(0);
}

/* Bind an ephemeral loopback port; returns the listening fd and sets *port. */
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

/* ---- client factory ------------------------------------------------------ */

static sawabona_client *client_for(const char *url) {
    sawabona_config cfg = {0};
    cfg.server_url = url;
    cfg.allow_insecure_http = 1;
    cfg.license_key = LICENSE_KEY;
    cfg.product_slug = PRODUCT;
    cfg.cache_dir = CACHE_DIR;
    cfg.timeout_seconds = 3;
    cfg.retry_attempts = 1;              /* offline path: fail fast to buffering */
    cfg.allow_unsigned_fallback = 1;     /* no pinned key in this test */
    char *err = NULL;
    sawabona_client *c = sawabona_client_new(&cfg, &err);
    if (!c) fprintf(stderr, "client_new failed: %s\n", err ? err : "?");
    sawabona_free_string(err);
    return c;
}

/* ---- a signed entitlement, minted here ----------------------------------- */

/* The allowance is whatever the engine SIGNED. The cache file is
 * sealed with a key derivable on this machine, so its `quota` is the limited
 * party's own writing and may not decide anything. The legacy case below
 * carries BOTH a generous unsigned quota and a signed limit of 10, so the
 * assertions can only pass if the signed one governs. */
static const char *KID          = "ed25519-replay-test";
static const char *SEED_LICENSE = "33333333-3333-3333-3333-333333333333";
static unsigned char SIGN_SK[crypto_sign_SECRETKEYBYTES];
static char SIGN_PK_B64[128];

static void ensure_key(void) {
    static int done = 0;
    if (done) return;
    if (sodium_init() < 0) { fprintf(stderr, "sodium_init failed\n"); exit(1); }
    unsigned char pk[crypto_sign_PUBLICKEYBYTES];
    crypto_sign_keypair(pk, SIGN_SK);
    sodium_bin2base64(SIGN_PK_B64, sizeof SIGN_PK_B64, pk, sizeof pk,
                      sodium_base64_VARIANT_ORIGINAL);
    done = 1;
}

/* An envelope for THIS licence, product and machine, signing one limit. */
static cJSON *signed_envelope_with_limit(double api_calls_month) {
    ensure_key();
    char *dh = device_hash();
    long long now = (long long)time(NULL);
    cJSON *p = cJSON_CreateObject();
    cJSON_AddNumberToObject(p, "schema_version", 1);
    cJSON_AddStringToObject(p, "token_type", "entitlement_v1");
    cJSON_AddStringToObject(p, "kid", KID);
    cJSON_AddStringToObject(p, "license_id", SEED_LICENSE);
    cJSON_AddStringToObject(p, "tenant_id", "tenant-replay");
    cJSON_AddStringToObject(p, "product_slug", PRODUCT);
    cJSON_AddItemToObject(p, "features", cJSON_CreateArray());
    if (dh) cJSON_AddStringToObject(p, "device_hash", dh);
    /* The binding to the licence key this entry belongs to — without it the
     * offline path refuses the envelope, which is the point of the field. */
    {
        char in[512];
        snprintf(in, sizeof in, "sawabona-entitlement-key-binding:v1:%s", LICENSE_KEY);
        char *kd = sha256hex(in);
        if (kd) { cJSON_AddStringToObject(p, "license_key_digest", kd); free(kd); }
    }
    cJSON *ent = cJSON_AddObjectToObject(p, "entitlements");
    cJSON_AddItemToObject(ent, "features", cJSON_CreateArray());
    cJSON *limits = cJSON_AddObjectToObject(ent, "limits");
    cJSON_AddNumberToObject(limits, "api_calls_month", api_calls_month);
    cJSON_AddStringToObject(p, "jti", "jti-replay");
    cJSON_AddNumberToObject(p, "iat", (double)now);
    cJSON_AddNumberToObject(p, "nbf", (double)now);
    cJSON_AddNumberToObject(p, "exp", (double)(now + 3600));
    free(dh);

    char *payload = cJSON_PrintUnformatted(p);
    cJSON_Delete(p);
    if (!payload) return NULL;
    size_t plen = strlen(payload);
    unsigned char sig[crypto_sign_BYTES];
    crypto_sign_detached(sig, NULL, (const unsigned char *)payload, plen, SIGN_SK);
    size_t b64len = sodium_base64_ENCODED_LEN(plen, sodium_base64_VARIANT_ORIGINAL);
    char *pb64 = malloc(b64len);
    char sb64[256];
    if (!pb64) { free(payload); return NULL; }
    sodium_bin2base64(pb64, b64len, (const unsigned char *)payload, plen,
                      sodium_base64_VARIANT_ORIGINAL);
    sodium_bin2base64(sb64, sizeof sb64, sig, sizeof sig, sodium_base64_VARIANT_ORIGINAL);
    free(payload);

    cJSON *env = cJSON_CreateObject();
    cJSON_AddNumberToObject(env, "schema_version", 1);
    cJSON_AddStringToObject(env, "kid", KID);
    cJSON_AddStringToObject(env, "payload_b64", pb64);
    cJSON_AddStringToObject(env, "signature", sb64);
    free(pb64);
    return env;
}

/* Same client, with the minting key pinned so the envelope can be verified. */
static sawabona_client *client_with_keys(const char *url) {
    ensure_key();
    sawabona_config cfg = {0};
    cfg.server_url = url;
    cfg.allow_insecure_http = 1;
    cfg.license_key = LICENSE_KEY;
    cfg.product_slug = PRODUCT;
    cfg.cache_dir = CACHE_DIR;
    cfg.timeout_seconds = 3;
    cfg.retry_attempts = 1;
    const char *kids[] = {KID};
    const char *pubs[] = {SIGN_PK_B64};
    cfg.trusted_kids = kids;
    cfg.trusted_pubkeys_b64 = pubs;
    cfg.trusted_keys_count = 1;
    char *err = NULL;
    sawabona_client *c = sawabona_client_new(&cfg, &err);
    if (!c) fprintf(stderr, "client_new failed: %s\n", err ? err : "?");
    sawabona_free_string(err);
    return c;
}

static void track_ev(sawabona_client *c, const char *ev, long qty) {
    sawabona_usage u = {0}; char *err = NULL;
    sawabona_track_usage(c, ev, qty, NULL, &u, &err);
    sawabona_usage_free(&u); sawabona_free_string(err);
}
static void track(sawabona_client *c, long qty) { track_ev(c, EVENT, qty); }

static void reset_cache_dir(void) {
    char cmd[256]; snprintf(cmd, sizeof cmd, "rm -rf %s", CACHE_DIR); int r = system(cmd); (void)r;
    mkdir(CACHE_DIR, 0700);
}

static void reset_state(mock_state *st) {
    st->total_units = 0; st->usage_reqs = 0; st->drop_count = 0; st->n_keys = 0;
    st->challenge_status = 0; st->challenge_reqs = 0;
}

/* ---- tests --------------------------------------------------------------- */

static int test_reconnect_replay(const char *mock_url, mock_state *st) {
    int fails = 0;
    reset_cache_dir();
    if (seed_cache() != 0) { fprintf(stderr, "  FAIL: seed_cache\n"); return 1; }
    reset_state(st);

    /* Phase A — buffer N units while the server is unreachable. */
    sawabona_client *off = client_for(UNREACHABLE);
    if (!off) return 1;
    for (int i = 0; i < N_OFFLINE; i++) track(off, 1);
    sawabona_client_free(off);

    long buffered = read_delta();
    if (buffered != N_OFFLINE) {
        fprintf(stderr, "  FAIL: expected %d units buffered offline, got %ld\n", N_OFFLINE, buffered);
        return 1;
    }
    printf("  ok: %d units buffered offline (take-and-clear re-buffer preserves them)\n", N_OFFLINE);

    /* Phase B — reconnect: a successful live call replays the whole buffer. */
    sawabona_client *on = client_for(mock_url);
    if (!on) return 1;
    track(on, 1);  /* live event → replay buffered N, then post the live 1 */

    long after1 = read_delta();
    if (after1 != 0) { fprintf(stderr, "  FAIL: buffer not emptied after replay (delta=%ld)\n", after1); fails++; }
    if (st->total_units != N_OFFLINE + 1) {
        fprintf(stderr, "  FAIL: server saw %ld units after reconnect, expected %d\n", st->total_units, N_OFFLINE + 1);
        fails++;
    }

    /* Phase C — a second live call must NOT re-send the already-replayed units. */
    track(on, 1);
    sawabona_client_free(on);
    if (st->total_units != N_OFFLINE + 2) {
        fprintf(stderr, "  FAIL: buffered units re-sent on the 2nd call (server total=%ld, expected %d)\n",
                st->total_units, N_OFFLINE + 2);
        fails++;
    }
    if (!fails)
        printf("  ok: buffered units replayed EXACTLY once (server total=%ld) and buffer empties\n", st->total_units);
    return fails;
}

static int test_token_refresh_preserves(const char *mock_url, mock_state *st) {
    int fails = 0;
    reset_cache_dir();
    reset_state(st);

    /* 1. Online validate creates a fresh cache entry with a token. */
    sawabona_client *a = client_for(mock_url);
    if (!a) return 1;
    sawabona_validation v = {0}; char *err = NULL;
    int rc = sawabona_validate(a, &v, &err);
    if (rc != SAWABONA_SDK_OK) {
        fprintf(stderr, "  FAIL: initial validate failed (rc=%d, err=%s)\n", rc, err ? err : "?");
        sawabona_validation_free(&v); sawabona_free_string(err); sawabona_client_free(a); return 1;
    }
    sawabona_validation_free(&v); sawabona_free_string(err);

    /* 2. Buffer N units offline onto that entry. */
    sawabona_client *off = client_for(UNREACHABLE);
    if (!off) { sawabona_client_free(a); return 1; }
    for (int i = 0; i < N_OFFLINE; i++) track(off, 1);
    sawabona_client_free(off);
    if (read_delta() != N_OFFLINE) {
        fprintf(stderr, "  FAIL: expected %d buffered before refresh, got %ld\n", N_OFFLINE, read_delta());
        sawabona_client_free(a); return 1;
    }
    char *key_before = read_delta_keys(EVENT);
    if (!key_before) { fprintf(stderr, "  FAIL: no idempotency key stamped on the buffered bucket\n"); sawabona_client_free(a); return 1; }

    /* 3. Re-validate (token refresh): the fresh token must NOT drop the buffer
     *    NOR change its idempotency key. */
    sawabona_validation v2 = {0}; err = NULL;
    rc = sawabona_validate(a, &v2, &err);
    sawabona_validation_free(&v2); sawabona_free_string(err);
    if (rc != SAWABONA_SDK_OK) { fprintf(stderr, "  FAIL: refresh validate failed (rc=%d)\n", rc); free(key_before); sawabona_client_free(a); return 1; }

    long after_refresh = read_delta();
    if (after_refresh != N_OFFLINE) {
        fprintf(stderr, "  FAIL: token refresh DROPPED buffered deltas (got %ld, expected %d)\n",
                after_refresh, N_OFFLINE);
        fails++;
    } else {
        printf("  ok: token refresh preserved %d buffered units\n", N_OFFLINE);
    }
    char *key_after = read_delta_keys(EVENT);
    if (!key_after || strcmp(key_before, key_after) != 0) {
        fprintf(stderr, "  FAIL: token refresh changed the buffered idempotency key (%s -> %s)\n",
                key_before, key_after ? key_after : "(none)");
        fails++;
    } else {
        printf("  ok: token refresh preserved the buffered idempotency key verbatim\n");
    }
    free(key_before); free(key_after);

    /* 4. A live call now replays the preserved buffer exactly once. */
    st->total_units = 0;
    track(a, 1);
    sawabona_client_free(a);
    if (st->total_units != N_OFFLINE + 1) {
        fprintf(stderr, "  FAIL: preserved buffer not replayed exactly once (server=%ld, expected %d)\n",
                st->total_units, N_OFFLINE + 1);
        fails++;
    } else {
        printf("  ok: preserved buffer replayed exactly once after refresh (server total=%ld)\n", st->total_units);
    }
    return fails;
}

/* A server that COMMITS the units then DROPS the response must be
 * safe to retry — the SDK resends the SAME idempotency key, so the units are
 * billed EXACTLY once across the lost-response retry. Each offline call is its
 * own bucket under its own key, so only the bucket whose answer was lost comes
 * back. */
static int test_dropped_response_dedup(const char *mock_url, mock_state *st) {
    int fails = 0;
    reset_cache_dir();
    if (seed_cache() != 0) { fprintf(stderr, "  FAIL: seed_cache\n"); return 1; }
    reset_state(st);

    /* Buffer N units offline: N calls, N buckets, N keys. */
    sawabona_client *off = client_for(UNREACHABLE);
    if (!off) return 1;
    for (int i = 0; i < N_OFFLINE; i++) track(off, 1);
    sawabona_client_free(off);
    if (read_delta() != N_OFFLINE) {
        fprintf(stderr, "  FAIL: expected %d buffered offline, got %ld\n", N_OFFLINE, read_delta());
        return 1;
    }
    char *k_first = read_delta_key_at(EVENT, 0);
    if (!k_first) { fprintf(stderr, "  FAIL: buffered bucket has no idempotency key\n"); return 1; }

    /* Arm the fault: the server COMMITS the first replayed bucket, then drops
     * that answer once. Units-0 live events keep the counter to replayed units. */
    st->drop_count = 1;
    sawabona_client *on = client_for(mock_url);
    if (!on) { free(k_first); return 1; }

    /* Attempt 1: every bucket is committed; the first one's answer is lost, so
     * that bucket alone is re-buffered, under its SAME key. */
    track_ev(on, EVENT, 0);
    long after1 = read_delta();
    if (after1 != 1) {
        fprintf(stderr, "  FAIL: expected only the bucket whose answer was lost back in the buffer (1 unit), got %ld\n", after1);
        fails++;
    }
    if (st->total_units != N_OFFLINE) {
        fprintf(stderr, "  FAIL: server committed %ld units on attempt 1, expected %d\n", st->total_units, N_OFFLINE);
        fails++;
    }
    char *k_re = read_delta_key_at(EVENT, 0);
    char *k_extra = read_delta_key_at(EVENT, 1);
    if (!k_re || strcmp(k_first, k_re) != 0 || k_extra) {
        fprintf(stderr, "  FAIL: re-buffer did not keep the lost bucket's key alone (%s -> %s, extra %s)\n",
                k_first, k_re ? k_re : "(none)", k_extra ? k_extra : "(none)");
        fails++;
    }

    /* Attempt 2: replay resends the SAME key → the server sees it already
     * recorded and does NOT re-bill; the answer arrives so the buffer clears. */
    track_ev(on, EVENT, 0);
    sawabona_client_free(on);
    long after2 = read_delta();
    if (after2 != 0) {
        fprintf(stderr, "  FAIL: buffer not cleared after the deduped retry (delta=%ld)\n", after2);
        fails++;
    }
    if (st->total_units != N_OFFLINE) {
        fprintf(stderr, "  FAIL: dropped-response retry DOUBLE-BILLED (server total=%ld, expected %d)\n",
                st->total_units, N_OFFLINE);
        fails++;
    }
    if (!fails)
        printf("  ok: lost-response retry resent the same key → billed exactly once (server total=%ld)\n",
               st->total_units);
    free(k_first); free(k_re); free(k_extra);
    return fails;
}

/* Distinct delta buckets get distinct idempotency keys. */
static int test_distinct_keys(mock_state *st) {
    int fails = 0;
    reset_cache_dir();
    if (seed_cache() != 0) { fprintf(stderr, "  FAIL: seed_cache\n"); return 1; }
    reset_state(st);

    sawabona_client *off = client_for(UNREACHABLE);
    if (!off) return 1;
    track_ev(off, EVENT, 1);
    track_ev(off, EVENT2, 1);
    sawabona_client_free(off);

    char *k1 = read_delta_key_at(EVENT, 0);
    char *k2 = read_delta_key_at(EVENT2, 0);
    if (!k1 || !k2) {
        fprintf(stderr, "  FAIL: missing idempotency key (%s / %s)\n", k1 ? k1 : "-", k2 ? k2 : "-");
        fails++;
    } else if (strcmp(k1, k2) == 0) {
        fprintf(stderr, "  FAIL: distinct buckets share an idempotency key (%s)\n", k1);
        fails++;
    } else {
        printf("  ok: distinct delta buckets got distinct idempotency keys\n");
    }
    free(k1); free(k2);
    return fails;
}

/* concurrent_replay, ported from the TypeScript SDK. The scenario
 * and its checks live in interleave_mock.c, which the C++ and Ada suites run
 * through their own track_usage too. */
static int test_interleave(int mode, const char *title, int calls) {
    printf("  concurrent_replay — %s:\n", title);
    fflush(stdout);
    const char *dir = "/tmp/sawabona-c-interleave-cache";
    int port = sawabona_interleave_start(mode, dir, LICENSE_KEY, PRODUCT);
    if (port < 0) { fprintf(stderr, "  FAIL: interleave mock did not start\n"); return 1; }
    char url[64]; snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    sawabona_config cfg = {0};
    cfg.server_url = url;
    cfg.allow_insecure_http = 1;
    cfg.license_key = LICENSE_KEY;
    cfg.product_slug = PRODUCT;
    cfg.cache_dir = dir;
    cfg.timeout_seconds = 3;
    cfg.retry_attempts = 1;
    cfg.allow_unsigned_fallback = 1;
    char *err = NULL;
    sawabona_client *c = sawabona_client_new(&cfg, &err);
    sawabona_free_string(err);
    if (!c) { sawabona_interleave_finish(); fprintf(stderr, "  FAIL: client_new\n"); return 1; }
    for (int i = 0; i < calls; i++) track_ev(c, "live", 1);
    sawabona_client_free(c);
    return sawabona_interleave_finish();
}

/* An entry written by an earlier version — one number per event,
 * keys in a parallel usage_delta_keys map — reads as one bucket per event. The
 * quota check sums every bucket, and each bucket replays under its own key. */
static int test_legacy_entry(const char *mock_url, mock_state *st) {
    int fails = 0;
    reset_cache_dir();
    reset_state(st);
    cJSON *inner = base_inner(1e9);   /* an unsigned quota that must NOT decide */
    cJSON_AddStringToObject(inner, "license_id", SEED_LICENSE);
    cJSON_AddItemToObject(inner, "signed_entitlement", signed_envelope_with_limit(10));
    cJSON *deltas = cJSON_AddObjectToObject(inner, "usage_deltas");
    cJSON_AddNumberToObject(deltas, EVENT, 7);
    cJSON_AddNumberToObject(deltas, EVENT2, 2);
    cJSON_AddStringToObject(cJSON_AddObjectToObject(inner, "usage_delta_keys"), EVENT, "legacy-key");
    int rc = write_inner(inner);
    cJSON_Delete(inner);
    if (rc != 0) { fprintf(stderr, "  FAIL: could not write the legacy entry\n"); return 1; }

    /* Offline: the replay fails and re-buffers the converted buckets under their
     * keys; the live call becomes a bucket of its own under a fresh key. */
    sawabona_client *off = client_with_keys(UNREACHABLE);
    if (!off) return 1;
    track(off, 2);
    long legacy_units = -1;
    char *k0 = read_bucket(EVENT, 0, &legacy_units);
    if (!k0 || strcmp(k0, "legacy-key") != 0 || legacy_units != 7) {
        fprintf(stderr, "  FAIL: the legacy quantity did not become one bucket under its key (%s = %ld)\n",
                k0 ? k0 : "(none)", legacy_units);
        fails++;
    }
    free(k0);
    char *kx = read_delta_key_at(EVENT2, 0);
    if (!kx || !kx[0]) { fprintf(stderr, "  FAIL: a legacy quantity without a key got none\n"); fails++; }
    free(kx);
    /* 7 buffered by the legacy entry + 2 tracked above, against the limit of 10
     * the engine signed — while the cache file claims a quota of a billion. */
    if (sawabona_check_quota(off, EVENT, 2)) {
        fprintf(stderr, "  FAIL: quota ignored a bucket: 7 + 2 + 2 > 10 was allowed\n"); fails++;
    }
    if (!sawabona_check_quota(off, EVENT, 1)) {
        fprintf(stderr, "  FAIL: quota over-counted: 7 + 2 + 1 <= 10 was refused\n"); fails++;
    }
    /* "api_calls" is the same signed allowance as "api_call": a bucket under
     * the other spelling counts, whichever spelling asks. */
    track_ev(off, "api_calls", 1);
    if (sawabona_check_quota(off, EVENT, 1)) {
        fprintf(stderr, "  FAIL: a bucket under the alias did not count: 7 + 2 + 1 + 1 > 10 was allowed\n"); fails++;
    }
    if (sawabona_check_quota(off, "api_calls", 1)) {
        fprintf(stderr, "  FAIL: the alias spelling did not see the same sum\n"); fails++;
    }
    if (!sawabona_check_quota(off, "api_calls", 0)) {
        fprintf(stderr, "  FAIL: the alias spelling did not read the same signed limit\n"); fails++;
    }
    if (read_delta_ev("api_calls") != 1) {
        fprintf(stderr, "  FAIL: the alias bucket did not keep its own spelling (%ld)\n", read_delta_ev("api_calls")); fails++;
    }
    sawabona_client_free(off);

    sawabona_client *on = client_for(mock_url);
    if (!on) return fails + 1;
    track_ev(on, EVENT, 0);
    sawabona_client_free(on);
    if (committed_under(st, "legacy-key") != 7) {
        fprintf(stderr, "  FAIL: the legacy bucket was not replayed under its key (%ld)\n",
                committed_under(st, "legacy-key"));
        fails++;
    }
    if (st->total_units != 12 || read_delta() != 0 || read_delta_ev(EVENT2) != 0
        || read_delta_ev("api_calls") != 0) {
        fprintf(stderr, "  FAIL: expected 12 units replayed and an empty buffer (server=%ld, left=%ld+%ld+%ld)\n",
                st->total_units, read_delta(), read_delta_ev(EVENT2), read_delta_ev("api_calls"));
        fails++;
    }
    if (!fails)
        printf("  ok: a legacy entry reads as buckets, the SIGNED limit sums them, each replays under its key\n");
    return fails;
}

/* A licence refused at the CHALLENGE stage is a denial, not an
 * outage. The cache is seeded and the client may serve it offline, so only the
 * classification stands between a refused licence and a working product. A 503
 * is the control: that one IS an outage, and the seeded cache is served. */
static int test_challenge_denied(const char *mock_url, mock_state *st) {
    int fails = 0;
    const long statuses[] = { 400, 401, 403, 404, 503 };
    for (size_t i = 0; i < sizeof statuses / sizeof statuses[0]; i++) {
        long want = statuses[i];
        reset_cache_dir();
        if (seed_cache() != 0) { fprintf(stderr, "  FAIL: seed_cache\n"); return fails + 1; }
        reset_state(st);
        st->challenge_status = want;

        sawabona_config cfg = {0};
        cfg.server_url = mock_url;
        cfg.allow_insecure_http = 1;
        cfg.license_key = LICENSE_KEY;
        cfg.product_slug = PRODUCT;
        cfg.cache_dir = CACHE_DIR;
        cfg.timeout_seconds = 3;
        cfg.retry_attempts = 3;
        cfg.allow_unsigned_fallback = 1;
        cfg.allow_insecure_offline_cache = 1; /* an outage WOULD serve the seeded cache */
        char *err = NULL;
        sawabona_client *c = sawabona_client_new(&cfg, &err);
        sawabona_free_string(err); err = NULL;
        if (!c) { fprintf(stderr, "  FAIL: client_new\n"); return fails + 1; }
        sawabona_validation v = {0};
        int rc = sawabona_validate(c, &v, &err);
        sawabona_client_free(c);

        int before = fails;
        if (want == 503) {
            if (rc != SAWABONA_SDK_OK || !v.source || strcmp(v.source, "cache_fallback") != 0) {
                fprintf(stderr, "  FAIL: 503 control: an outage did not serve the cache (rc=%d)\n", rc); fails++;
            }
            if (st->challenge_reqs != 3) {
                fprintf(stderr, "  FAIL: 503 control: expected 3 challenge attempts, got %d\n", st->challenge_reqs); fails++;
            }
        } else {
            if (rc != SAWABONA_SDK_ERR_INVALID) {
                fprintf(stderr, "  FAIL: %ld at challenge: expected a denial, got rc=%d\n", want, rc); fails++;
            }
            if (v.refusal_status != want || !v.refusal_reason || strcmp(v.refusal_reason, "license_revoked") != 0) {
                fprintf(stderr, "  FAIL: %ld at challenge: status/reason not preserved (%ld, %s)\n",
                        want, v.refusal_status, v.refusal_reason ? v.refusal_reason : "(none)"); fails++;
            }
            if (!err || !strstr(err, "License has been revoked")) {
                fprintf(stderr, "  FAIL: %ld at challenge: message not preserved (%s)\n", want, err ? err : "(none)"); fails++;
            }
            if (st->challenge_reqs != 1) {
                fprintf(stderr, "  FAIL: %ld at challenge: retried (%d requests)\n", want, st->challenge_reqs); fails++;
            }
            cJSON *left = load_inner();
            if (left) { fprintf(stderr, "  FAIL: %ld at challenge: the cache was not invalidated\n", want); fails++; }
            cJSON_Delete(left);
        }
        if (fails == before)
            printf(want == 503 ? "  ok: 503 at challenge is an outage: retried, cache served\n"
                               : "  ok: %ld at challenge is a denial: status, reason and message kept, no retry, cache invalidated\n",
                   want);
        sawabona_validation_free(&v);
        sawabona_free_string(err);
    }
    return fails;
}

int main(void) {
    printf("sawabona-sdk-c offline usage replay + idempotency test:\n");

    mock_state *st = mmap(NULL, sizeof(mock_state), PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (st == MAP_FAILED) { perror("mmap"); return 1; }
    reset_state(st);

    int port = 0;
    int lfd = start_listener(&port);
    if (lfd < 0) { fprintf(stderr, "could not start listener\n"); return 1; }

    pid_t srv = fork();
    if (srv < 0) { perror("fork"); return 1; }
    if (srv == 0) { run_mock_server(lfd, st); /* never returns */ }
    close(lfd);  /* parent does not accept */

    char mock_url[64];
    snprintf(mock_url, sizeof mock_url, "http://127.0.0.1:%d", port);

    int fails = 0;
    fails += test_reconnect_replay(mock_url, st);
    fails += test_token_refresh_preserves(mock_url, st);
    fails += test_dropped_response_dedup(mock_url, st);
    fails += test_distinct_keys(st);
    fails += test_legacy_entry(mock_url, st);
    fails += test_challenge_denied(mock_url, st);
    fails += test_interleave(SAWABONA_INTERLEAVE_REFUSED,
                             "cache level: a re-buffer after take never merges into another key's bucket", 1);
    fails += test_interleave(SAWABONA_INTERLEAVE_LOST_ANSWER,
                             "end to end: a lost replay interleaved with new usage charges each key once", 2);

    kill(srv, SIGTERM);
    waitpid(srv, NULL, 0);

    if (fails) { printf("FAILED (%d)\n", fails); return 1; }
    printf("all passed\n");
    return 0;
}
