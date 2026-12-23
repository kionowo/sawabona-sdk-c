/* A valid signature is not an answer to "is this MY entitlement" (comments 2
 * and 6), and the quota comes from what the engine SIGNED.
 *
 * The engine signs who the entitlement is for: the licence, the product, the
 * machine, and the challenge it answers. Only `device_hash` was compared, and
 * only when present — so an envelope signed without one worked on every machine
 * at once, and one lifted from another licence's cache file verified perfectly
 * and was served.
 *
 * The quota told the same story from the other side: it came from the cache
 * file's own `quota`, and that file is sealed with a key derivable on this
 * machine — the person being limited could raise their own limit.
 *
 * C++ and Ada wrap this client, so what is proven here holds for them too.
 */
#define _GNU_SOURCE
#include "sawabona.h"
#include "sawabona_proof.h"

#include <cjson/cJSON.h>
#include <sodium.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

static const char *CACHE_DIR   = "/tmp/sawabona-c-identity-test-cache";
static const char *LICENSE_KEY = "TEST-IDENTITY-LICENSE-KEY";
static const char *PRODUCT     = "demo";
static const char *KID         = "ed25519-test-1";
static const char *LICENSE_ID  = "22222222-2222-2222-2222-222222222222";
static const char *UNREACHABLE = "http://127.0.0.1:9";

static int fails = 0;
static void check(int cond, const char *msg) {
    if (cond) printf("  ok: %s\n", msg);
    else { printf("  FAIL: %s\n", msg); fails++; }
}

/* ---- the SDK's sealed on-disk format ------------------------------------ */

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
static int write_inner(cJSON *inner) {
    char *data = cJSON_PrintUnformatted(inner);
    if (!data) return -1;
    char *dh = device_hash();
    char keyin[600]; snprintf(keyin, sizeof keyin, "cache:%s", dh ? dh : ""); free(dh);
    char *seal = sha256hex(keyin);
    char *mac = seal ? hmac_hex(seal, data) : NULL;
    free(seal);
    if (!mac) { free(data); return -1; }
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
static void reset_cache_dir(void) {
    char cmd[256]; snprintf(cmd, sizeof cmd, "rm -rf %s", CACHE_DIR); int r = system(cmd); (void)r;
    mkdir(CACHE_DIR, 0700);
}

/* ---- a signed envelope, minted here -------------------------------------- */

static unsigned char SK[crypto_sign_SECRETKEYBYTES];
static char PUBKEY_B64[128];

static void make_key(void) {
    unsigned char pk[crypto_sign_PUBLICKEYBYTES];
    crypto_sign_keypair(pk, SK);
    sodium_bin2base64(PUBKEY_B64, sizeof PUBKEY_B64, pk, sizeof pk,
                      sodium_base64_VARIANT_ORIGINAL);
}

/* The digest that binds an entitlement to the licence key it was issued for —
 * the same string every SDK computes. Caller owns the result. */
static char *key_digest(const char *license_key) {
    char in[512];
    snprintf(in, sizeof in, "sawabona-entitlement-key-binding:v1:%s", license_key);
    return sha256hex(in);
}

/* An envelope with every identity claim filled; each argument can spoil one.
 * `limits` is a cJSON object or NULL for "nothing signed about limits".
 * `license_key` is the key the engine issued it for — NULL omits the binding
 * entirely, which is the envelope an engine that does not sign the field yet
 * produces. */
static cJSON *envelope_for(const char *product, const char *device, const char *nonce,
                           const char *license_id, cJSON *limits,
                           const char *license_key) {
    long long now = (long long)time(NULL);
    cJSON *p = cJSON_CreateObject();
    cJSON_AddNumberToObject(p, "schema_version", 1);
    cJSON_AddStringToObject(p, "token_type", "entitlement_v1");
    cJSON_AddStringToObject(p, "kid", KID);
    cJSON_AddStringToObject(p, "license_id", license_id);
    cJSON_AddStringToObject(p, "tenant_id", "tenant-abc");
    cJSON_AddStringToObject(p, "product_slug", product);
    cJSON_AddItemToObject(p, "features", cJSON_CreateArray());
    if (device) cJSON_AddStringToObject(p, "device_hash", device);
    if (nonce) cJSON_AddStringToObject(p, "challenge_nonce", nonce);
    if (license_key) {
        char *kd = key_digest(license_key);
        if (kd) { cJSON_AddStringToObject(p, "license_key_digest", kd); free(kd); }
    }
    if (limits) {
        cJSON *ent = cJSON_AddObjectToObject(p, "entitlements");
        cJSON_AddItemToObject(ent, "features", cJSON_CreateArray());
        cJSON_AddItemToObject(ent, "limits", limits);
    }
    cJSON_AddStringToObject(p, "jti", "jti-1");
    cJSON_AddNumberToObject(p, "iat", (double)now);
    cJSON_AddNumberToObject(p, "nbf", (double)now);
    cJSON_AddNumberToObject(p, "exp", (double)(now + 3600));

    char *payload = cJSON_PrintUnformatted(p); cJSON_Delete(p);
    unsigned char sig[crypto_sign_BYTES];
    crypto_sign_detached(sig, NULL, (const unsigned char *)payload, strlen(payload), SK);

    size_t plen = strlen(payload);
    char *pb64 = malloc(sodium_base64_ENCODED_LEN(plen, sodium_base64_VARIANT_ORIGINAL));
    char sb64[256];
    sodium_bin2base64(pb64, sodium_base64_ENCODED_LEN(plen, sodium_base64_VARIANT_ORIGINAL),
                      (const unsigned char *)payload, plen, sodium_base64_VARIANT_ORIGINAL);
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

/* Seed a cache entry carrying `envelope`, written for `entry_license_id`. */
static int seed(cJSON *envelope, const char *entry_license_id, double cached_quota) {
    reset_cache_dir();
    cJSON *inner = cJSON_CreateObject();
    cJSON_AddStringToObject(inner, "token", "seed-token");
    cJSON_AddItemToObject(inner, "features", cJSON_CreateArray());
    cJSON_AddStringToObject(inner, "expires_at", "");
    if (cached_quota > 0) cJSON_AddNumberToObject(inner, "quota", cached_quota);
    cJSON_AddObjectToObject(inner, "usage_deltas");
    if (entry_license_id) cJSON_AddStringToObject(inner, "license_id", entry_license_id);
    cJSON_AddItemToObject(inner, "signed_entitlement", envelope);
    cJSON_AddNumberToObject(inner, "cached_at", (double)time(NULL));
    int rc = write_inner(inner);
    cJSON_Delete(inner);
    return rc;
}

static sawabona_client *client_with_key(void) {
    sawabona_config cfg = {0};
    cfg.server_url = UNREACHABLE;
    cfg.allow_insecure_http = 1;
    cfg.license_key = LICENSE_KEY;
    cfg.product_slug = PRODUCT;
    cfg.cache_dir = CACHE_DIR;
    cfg.timeout_seconds = 2;
    cfg.retry_attempts = 1;
    const char *kids[] = {KID};
    const char *pubs[] = {PUBKEY_B64};
    cfg.trusted_kids = kids;
    cfg.trusted_pubkeys_b64 = pubs;
    cfg.trusted_keys_count = 1;
    char *err = NULL;
    sawabona_client *c = sawabona_client_new(&cfg, &err);
    if (!c) fprintf(stderr, "client_new failed: %s\n", err ? err : "?");
    sawabona_free_string(err);
    return c;
}

static cJSON *limits_of(const char *name, double value, int unlimited) {
    cJSON *l = cJSON_CreateObject();
    if (unlimited) cJSON_AddNullToObject(l, name);
    else cJSON_AddNumberToObject(l, name, value);
    return l;
}

int main(void) {
    if (sodium_init() < 0) { fprintf(stderr, "sodium_init failed\n"); return 1; }
    make_key();
    char *dh = device_hash();
    printf("sawabona-sdk-c entitlement identity + signed quota (comments 2 and 6):\n");

    /* The quota stands on the signed limit, whatever the cache file says. */
    seed(envelope_for(PRODUCT, dh, NULL, LICENSE_ID, limits_of("api_calls_month", 10, 0), LICENSE_KEY),
         LICENSE_ID, 1000000);
    sawabona_client *c = client_with_key();
    if (!c) return 1;
    check(sawabona_check_quota(c, "api_call", 10) == 1, "10 units are within the signed limit of 10");
    check(sawabona_check_quota(c, "api_call", 11) == 0,
          "the cached quota did not decide the answer — it is not signed");
    check(sawabona_check_quota(c, "exports", 1) == 0, "an event with no signed limit fails closed");
    sawabona_client_free(c);

    /* A limit signed as null is unlimited. */
    seed(envelope_for(PRODUCT, dh, NULL, LICENSE_ID, limits_of("api_calls_month", 0, 1), LICENSE_KEY),
         LICENSE_ID, 0);
    c = client_with_key();
    check(sawabona_check_quota(c, "api_call", 1000000) == 1, "a limit signed as null is unlimited");
    sawabona_client_free(c);

    /* Nothing signed about limits grants nothing, however large the cached quota. */
    seed(envelope_for(PRODUCT, dh, NULL, LICENSE_ID, NULL, LICENSE_KEY), LICENSE_ID, 1000000);
    c = client_with_key();
    check(sawabona_check_quota(c, "api_call", 1) == 0,
          "a cached quota with nothing signed behind it grants nothing");
    sawabona_client_free(c);

    /* An entitlement that is not ours is refused, however valid its signature. */
    struct { const char *what; cJSON *env; const char *entry_lid; } cases[] = {
        {"another product",  envelope_for("someone-else", dh, NULL, LICENSE_ID,
                                          limits_of("api_calls_month", 10, 0), LICENSE_KEY), LICENSE_ID},
        {"another machine",  envelope_for(PRODUCT, "somebody-elses-machine", NULL, LICENSE_ID,
                                          limits_of("api_calls_month", 10, 0), LICENSE_KEY), LICENSE_ID},
        {"no machine",       envelope_for(PRODUCT, NULL, NULL, LICENSE_ID,
                                          limits_of("api_calls_month", 10, 0), LICENSE_KEY), LICENSE_ID},
        {"another licence",  envelope_for(PRODUCT, dh, NULL,
                                          "99999999-9999-9999-9999-999999999999",
                                          limits_of("api_calls_month", 10, 0), LICENSE_KEY), LICENSE_ID},
        /* The transplant: everything it carries is genuine, including the
         * licence id copied out of the same cache file. The one thing it cannot
         * carry is a digest of the key THIS client is configured with. */
        {"another licence key", envelope_for(PRODUCT, dh, NULL, LICENSE_ID,
                                          limits_of("api_calls_month", 10, 0),
                                          "SOMEBODY-ELSES-LICENSE-KEY"), LICENSE_ID},
        /* And the engine that does not sign the field yet: refused OFFLINE,
         * because the only other anchor there is the cache document itself. */
        {"no licence-key binding", envelope_for(PRODUCT, dh, NULL, LICENSE_ID,
                                          limits_of("api_calls_month", 10, 0), NULL), LICENSE_ID},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        seed(cases[i].env, cases[i].entry_lid, 0);
        c = client_with_key();
        if (!c) return 1;
        char msg[128];
        snprintf(msg, sizeof msg, "an entitlement for %s is not served", cases[i].what);
        check(sawabona_check_quota(c, "api_call", 1) == 0, msg);
        sawabona_validation v = {0}; char *err = NULL;
        int rc = sawabona_validate(c, &v, &err);
        snprintf(msg, sizeof msg, "an entitlement for %s is not an offline fallback", cases[i].what);
        check(rc != SAWABONA_SDK_OK, msg);
        sawabona_validation_free(&v); sawabona_free_string(err);
        sawabona_client_free(c);
    }

    /* The digest is domain-separated from the engine's stored credential hash,
     * and two keys never share one. */
    {
        char *ours = key_digest(LICENSE_KEY);
        char *theirs = key_digest("SOMEBODY-ELSES-LICENSE-KEY");
        char *bare = sha256hex(LICENSE_KEY);
        check(ours && bare && strcmp(ours, bare) != 0,
              "the digest is not the engine's stored credential hash");
        check(ours && theirs && strcmp(ours, theirs) != 0, "two keys do not share a digest");
        free(ours); free(theirs); free(bare);
    }

    free(dh);
    { char cmd[256]; snprintf(cmd, sizeof cmd, "rm -rf %s", CACHE_DIR); int r = system(cmd); (void)r; }
    if (fails) { printf("FAILED (%d)\n", fails); return 1; }
    printf("all passed\n");
    return 0;
}
