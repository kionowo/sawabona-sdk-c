/* Production offline-cache posture test.
 *
 * Two properties:
 *  1. Construction guard — signed entitlements are required by default,
 *     everywhere: a client with no Ed25519 trust anchor refuses to build
 *     unless a development opt-in (allow_unsigned_fallback, or its older
 *     spelling require_signed=-1) is set. Pinning a key builds fine. The
 *     production half (every opt-in refused) is test_trust_anchor.c.
 *  2. Offline-serve refusal — a forged/unsigned cached entitlement is REFUSED
 *     and the entry invalidated when a key is pinned; with no key pinned the
 *     same unsigned entry is still served (TLS-trust), proving the pin is what
 *     flips the posture.
 */
#define _POSIX_C_SOURCE 200809L
#include "sawabona.h"
#include "sawabona_proof.h"

#include <cjson/cJSON.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

/* Same KAT anchor the other tests use — any valid pin is fine here because the
 * seeded cache carries NO signed entitlement, so verify_entitlement is never
 * reached; only the pin's PRESENCE changes the posture. */
static const char *KID    = "ed25519-catalog-1";
static const char *PUBKEY = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";

static const char *CACHE_DIR   = "/tmp/sawabona-c-guard-test-cache";
static const char *LICENSE_KEY = "TEST-GUARD-LICENSE-KEY";
static const char *PRODUCT     = "demo";
static const char *SERVER      = "http://127.0.0.1:9"; /* refused → cache fallback */

/* ---- seal helpers (reconstruct the SDK's sealed on-disk format) ---------- */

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
static char *seal_mac(const char *serialized) {
    char *dh = device_hash(); if (!dh) return NULL;
    char keyin[600]; snprintf(keyin, sizeof keyin, "cache:%s", dh); free(dh);
    char *seal = sha256hex(keyin); if (!seal) return NULL;
    char *mac = hmac_hex(seal, serialized); free(seal); return mac;
}

/* An unsigned JWT ("header.payload.sig") whose payload is `payload_json`. Only
 * the payload is ever read by the SDK, so header and signature are fillers. */
static char *make_jwt(const char *payload_json) {
    static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const unsigned char *in = (const unsigned char *)payload_json;
    size_t n = strlen(payload_json);
    char *out = malloc(n * 2 + 64); /* prefix + 4/3 n + ".sig" + NUL, with room */
    if (!out) return NULL;
    size_t o = 0;
    o += (size_t)sprintf(out, "eyJhbGciOiJIUzI1NiJ9.");
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < n) v |= (unsigned)in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        out[o++] = A[(v >> 18) & 63];
        out[o++] = A[(v >> 12) & 63];
        if (i + 1 < n) out[o++] = A[(v >> 6) & 63];
        if (i + 2 < n) out[o++] = A[v & 63];
    }
    strcpy(out + o, ".sig");
    return out;
}

/* A JWT whose exp is `exp_offset` seconds from now. */
static char *jwt_expiring_in(long exp_offset) {
    char payload[128];
    snprintf(payload, sizeof payload, "{\"sub\":\"x\",\"features\":[\"base\"],\"exp\":%lld}",
             (long long)time(NULL) + exp_offset);
    return make_jwt(payload);
}

/* Seed a valid sealed cache entry with NO signed_entitlement (unsigned),
 * carrying `token`. */
static int seed_unsigned_cache_with(const char *token) {
    cJSON *inner = cJSON_CreateObject();
    cJSON_AddStringToObject(inner, "token", token);
    cJSON *feats = cJSON_AddArrayToObject(inner, "features");
    cJSON_AddItemToArray(feats, cJSON_CreateString("base"));
    cJSON_AddStringToObject(inner, "expires_at", "");
    cJSON_AddObjectToObject(inner, "usage_deltas");
    cJSON_AddNumberToObject(inner, "cached_at", (double)time(NULL));
    char *data = cJSON_PrintUnformatted(inner); cJSON_Delete(inner);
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

/* The default unsigned entry: a well-formed token that expires in an hour. */
static int seed_unsigned_cache(void) {
    char *tok = jwt_expiring_in(3600);
    if (!tok) return -1;
    int rc = seed_unsigned_cache_with(tok);
    free(tok); return rc;
}

static int cache_exists(void) {
    char *path = cache_file_path(); if (!path) return 0;
    struct stat st; int r = stat(path, &st); free(path); return r == 0;
}

static void reset_cache_dir(void) {
    char cmd[256]; snprintf(cmd, sizeof cmd, "rm -rf %s", CACHE_DIR); int r = system(cmd); (void)r;
    mkdir(CACHE_DIR, 0700);
}

/* Build a client with the given knobs; returns NULL on refusal. */
static sawabona_client *build(int require_signed, int allow_unsigned, int pin_key,
                             int allow_insecure_offline, char **err) {
    sawabona_config cfg = {0};
    cfg.server_url = SERVER;
    cfg.allow_insecure_http = 1;
    cfg.license_key = LICENSE_KEY;
    cfg.product_slug = PRODUCT;
    cfg.cache_dir = CACHE_DIR;
    cfg.require_signed = require_signed;
    cfg.allow_unsigned_fallback = allow_unsigned;
    cfg.allow_insecure_offline_cache = allow_insecure_offline;
    cfg.retry_attempts = 1;   /* no server here — fall to cache immediately */
    cfg.timeout_seconds = 2;
    const char *kids[1] = { KID };
    const char *keys[1] = { PUBKEY };
    if (pin_key) { cfg.trusted_kids = kids; cfg.trusted_pubkeys_b64 = keys; cfg.trusted_keys_count = 1; }
    return sawabona_client_new(&cfg, err);
}

static int test_construction_guard(void) {
    int fails = 0;

    /* default (0) and require-signed (1) + no key + no opt-in => REFUSED */
    char *err = NULL;
    sawabona_client *c = build(0, 0, 0, 0, &err);
    if (c) { fprintf(stderr, "  FAIL: the default built without a trust anchor\n"); sawabona_client_free(c); fails++; }
    else printf("  ok: default construction refused without a trust anchor%s\n", err ? " (err set)" : "");
    sawabona_free_string(err);

    err = NULL; c = build(1, 0, 0, 0, &err);
    if (c) { fprintf(stderr, "  FAIL: require-signed built without a trust anchor\n"); sawabona_client_free(c); fails++; }
    else printf("  ok: require-signed construction refused without a pinned key%s\n", err ? " (err set)" : "");
    sawabona_free_string(err);

    /* require-signed + pinned key => OK */
    err = NULL; c = build(1, 0, 1, 0, &err);
    if (!c) { fprintf(stderr, "  FAIL: require-signed refused WITH a pinned key: %s\n", err ? err : "?"); fails++; }
    else { printf("  ok: require-signed construction allowed with a pinned key\n"); sawabona_client_free(c); }
    sawabona_free_string(err);

    /* require-signed + no key + allow_unsigned_fallback => OK (escape hatch) */
    err = NULL; c = build(1, 1, 0, 0, &err);
    if (!c) { fprintf(stderr, "  FAIL: allow_unsigned_fallback did not permit construction: %s\n", err ? err : "?"); fails++; }
    else { printf("  ok: allow_unsigned_fallback permits online-TLS-only construction\n"); sawabona_client_free(c); }
    sawabona_free_string(err);

    /* require_signed = -1 (dev) + no key => OK */
    err = NULL; c = build(-1, 0, 0, 0, &err);
    if (!c) { fprintf(stderr, "  FAIL: dev (require_signed=-1) refused: %s\n", err ? err : "?"); fails++; }
    else { printf("  ok: dev posture (require_signed=-1) builds without a key\n"); sawabona_client_free(c); }
    sawabona_free_string(err);

    /* ENVIRONMENT is not read: set to production it changes nothing, and the
     * development opt-ins still build. */
    setenv("ENVIRONMENT", "production", 1);
    err = NULL; c = build(-1, 0, 0, 1, &err);
    if (!c) { fprintf(stderr, "  FAIL: ENVIRONMENT=production was read: %s\n", err ? err : "?"); fails++; }
    else { printf("  ok: ENVIRONMENT=production means nothing\n"); sawabona_client_free(c); }
    sawabona_free_string(err);
    unsetenv("ENVIRONMENT");

    /* allow_insecure_offline_cache + non-production => OK (dev convenience). */
    err = NULL; c = build(-1, 0, 0, 1, &err);
    if (!c) { fprintf(stderr, "  FAIL: allow_insecure_offline_cache refused in dev: %s\n", err ? err : "?"); fails++; }
    else { printf("  ok: allow_insecure_offline_cache builds in non-production\n"); sawabona_client_free(c); }
    sawabona_free_string(err);

    return fails;
}

static int test_offline_serve_posture(void) {
    int fails = 0;

    /* 1. forged/unsigned cache + pinned key => REFUSED + invalidated */
    reset_cache_dir();
    if (seed_unsigned_cache() != 0) { fprintf(stderr, "  FAIL: could not seed cache\n"); return 1; }
    char *err = NULL;
    sawabona_client *c = build(-1, 0, 1, 0, &err);  /* pinned key; -1 so build is allowed offline */
    if (!c) { fprintf(stderr, "  FAIL: client build failed: %s\n", err ? err : "?"); sawabona_free_string(err); return 1; }
    sawabona_free_string(err); err = NULL;
    sawabona_validation v = {0};
    int rc = sawabona_validate(c, &v, &err);
    if (rc == SAWABONA_SDK_OK) {
        fprintf(stderr, "  FAIL: unsigned cache SERVED despite a pinned key (source=%s)\n", v.source ? v.source : "?");
        fails++;
    } else if (cache_exists()) {
        fprintf(stderr, "  FAIL: refused but did not invalidate the forged cache entry\n");
        fails++;
    } else {
        printf("  ok: unsigned cache refused offline AND invalidated when a key is pinned\n");
    }
    sawabona_validation_free(&v); sawabona_free_string(err);
    sawabona_client_free(c);

    /* 2. same unsigned cache + NO pinned key + allow_unsigned_fallback (the
     *    ONLINE rollout flag) => STILL REFUSED offline. The online flag never
     *    authorizes an unsigned offline cache — proves the two concerns are
     *    separate. */
    reset_cache_dir();
    if (seed_unsigned_cache() != 0) { fprintf(stderr, "  FAIL: could not re-seed cache\n"); return 1; }
    err = NULL; c = build(-1, 1, 0, 0, &err);  /* no key, online-unsigned flag, NO dev flag */
    if (!c) { fprintf(stderr, "  FAIL: client build failed: %s\n", err ? err : "?"); sawabona_free_string(err); return 1; }
    sawabona_free_string(err); err = NULL;
    sawabona_validation v2 = {0};
    rc = sawabona_validate(c, &v2, &err);
    if (rc == SAWABONA_SDK_OK) {
        fprintf(stderr, "  FAIL: unsigned cache SERVED under allow_unsigned_fallback alone (source=%s)\n",
                v2.source ? v2.source : "?");
        fails++;
    } else if (cache_exists()) {
        fprintf(stderr, "  FAIL: online flag path refused but did not invalidate the entry\n");
        fails++;
    } else {
        printf("  ok: online rollout flag (allow_unsigned_fallback) does NOT serve an unsigned offline cache\n");
    }
    sawabona_validation_free(&v2); sawabona_free_string(err);
    sawabona_client_free(c);

    /* 3. same unsigned cache + allow_insecure_offline_cache (dev flag, non-prod)
     *    => SERVED. The distinct dev-only flag is the sole way to serve an
     *    unsigned offline cache. */
    reset_cache_dir();
    if (seed_unsigned_cache() != 0) { fprintf(stderr, "  FAIL: could not re-seed cache\n"); return 1; }
    err = NULL; c = build(-1, 0, 0, 1, &err);  /* no key, dev insecure-offline flag */
    if (!c) { fprintf(stderr, "  FAIL: client build failed: %s\n", err ? err : "?"); sawabona_free_string(err); return 1; }
    sawabona_free_string(err); err = NULL;
    sawabona_validation v3 = {0};
    rc = sawabona_validate(c, &v3, &err);
    if (rc != SAWABONA_SDK_OK || !v3.source || strcmp(v3.source, "cache_fallback") != 0) {
        fprintf(stderr, "  FAIL: dev flag did NOT serve the unsigned offline cache (rc=%d, source=%s, err=%s)\n",
                rc, v3.source ? v3.source : "?", err ? err : "?");
        fails++;
    } else {
        printf("  ok: allow_insecure_offline_cache (dev-only, non-prod) serves the unsigned offline cache\n");
    }
    sawabona_validation_free(&v3); sawabona_free_string(err);
    sawabona_client_free(c);

    return fails;
}

/* The dev-only unsigned offline cache has no signature to check, so the
 * token's own exp is the one thing that can refuse it. An expired token, or one
 * whose payload cannot be read, is refused and the entry dropped — the signed
 * path's treatment of an expired envelope. Mirrors the Go SDK. */
static int test_insecure_cache_honours_token_expiry(void) {
    int fails = 0;
    struct { const char *name; char *token; int served; } cases[] = {
        { "token expired an hour ago",           jwt_expiring_in(-3600), 0 },
        { "token expired 30 s ago (in leeway)",  jwt_expiring_in(-30),   1 },
        { "token valid for an hour",             jwt_expiring_in(3600),  1 },
        { "token payload not decodable",         strdup("not-a-jwt"),    0 },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        reset_cache_dir();
        if (!cases[i].token || seed_unsigned_cache_with(cases[i].token) != 0) {
            fprintf(stderr, "  FAIL: could not seed cache (%s)\n", cases[i].name); fails++;
            free(cases[i].token); continue;
        }
        char *err = NULL;
        sawabona_client *c = build(-1, 0, 0, 1, &err);  /* no key, dev insecure-offline flag */
        sawabona_free_string(err); err = NULL;
        if (!c) { fprintf(stderr, "  FAIL: client build failed (%s)\n", cases[i].name); fails++; free(cases[i].token); continue; }
        sawabona_validation v = {0};
        int rc = sawabona_validate(c, &v, &err);
        int served = rc == SAWABONA_SDK_OK;
        if (served != cases[i].served) {
            fprintf(stderr, "  FAIL: %s: %s\n", cases[i].name,
                    served ? "SERVED by the insecure offline cache" : "refused, should have been served");
            fails++;
        } else if (!served && cache_exists()) {
            fprintf(stderr, "  FAIL: %s: refused but the entry was not invalidated\n", cases[i].name);
            fails++;
        } else {
            printf("  ok: insecure offline cache, %s: %s\n", cases[i].name,
                   served ? "served" : "refused and invalidated");
        }
        sawabona_validation_free(&v); sawabona_free_string(err);
        sawabona_client_free(c);
        free(cases[i].token);
    }
    return fails;
}

int main(void) {
    printf("sawabona-sdk-c offline-cache posture test:\n");
    int fails = 0;
    fails += test_construction_guard();
    fails += test_offline_serve_posture();
    fails += test_insecure_cache_honours_token_expiry();
    if (fails) { printf("FAILED (%d)\n", fails); return 1; }
    printf("all passed\n");
    return 0;
}
