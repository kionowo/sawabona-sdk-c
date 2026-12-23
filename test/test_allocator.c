/* Every string crosses the allocator boundary in the direction it came from.
 *
 * Two allocators meet in this SDK: libc's, behind every strdup and cJSON
 * string the SDK makes, and the proof kernel's (Rust, CString::into_raw),
 * behind every string `sawabona_sha256_hex`, `sawabona_hmac_sha256` and
 * `sawabona_compute_proof_v2` hand out. A string must go home to the one that
 * made it: a kernel string to `sawabona_string_free`, an SDK string to
 * `sawabona_free_string` (libc free). Both mistakes happen to work while the
 * two sides share glibc's malloc, and stop working the moment they do not —
 * a statically linked kernel, a different libc, a debug allocator. The
 * failure is a corrupted heap, discovered far from here.
 *
 * Both mistakes have been made. The spool seal (`seal_mac`) was freed with
 * libc free() on the hot path of every offline usage event; and the offline
 * fallback freed its OWN verification error — a strdup — with the kernel's
 * destructor, on every cached entitlement that
 * failed to verify. AddressSanitizer sees neither: to it both sides are
 * malloc/free.
 *
 * So this binary instruments the boundary itself. The linker's `--wrap`
 * routes every call the SDK makes to the three kernel producers, to the
 * kernel destructor and to libc free() through the functions below, which
 * keep a register of the pointers the kernel handed out and refuse, with the
 * name of the mistake, a kernel pointer reaching free() or a non-kernel
 * pointer reaching `sawabona_string_free`. The scenarios then drive every
 * path that crosses the boundary: sealing and unsealing the spool and the
 * token entry (offline usage, validate, check_quota), and the offline
 * fallback re-verifying a cached signed entitlement that is expired, and one
 * whose signature is wrong, with a key pinned — the path that freed the
 * wrong way.
 *
 * Built under AddressSanitizer as well, which still reports an outright bad
 * free as `invalid free`.
 */
#include "sawabona.h"
#include "sawabona_proof.h"
#include <cjson/cJSON.h>
#include <sodium.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define ROUNDS 40
static const char *CACHE_DIR    = "/tmp/sawabona-c-allocator-test";
static const char *LICENSE_KEY  = "ALLOCATOR-BOUNDARY-KEY";
static const char *PRODUCT      = "demo";
static const char *UNREACHABLE  = "http://127.0.0.1:9"; /* refused → every call stays offline */
static const char *KID          = "ed25519-allocator-test";
static const char *SEED_LICENSE = "44444444-4444-4444-4444-444444444444";

/* ---- the allocator boundary, instrumented --------------------------------- */

#define MAX_LIVE 256
static void *kernel_live[MAX_LIVE];
static size_t kernel_live_n;
static int boundary_failures;
static int in_kernel_destructor;

static void kernel_gave(char *p) {
    if (!p) return;
    if (kernel_live_n < MAX_LIVE) kernel_live[kernel_live_n++] = p;
    else { fprintf(stderr, "  FAIL: more than %d kernel strings live at once\n", MAX_LIVE); boundary_failures++; }
}
static int kernel_owns(const void *p) {
    for (size_t i = 0; i < kernel_live_n; i++) if (kernel_live[i] == p) return 1;
    return 0;
}
static void kernel_took(const void *p) {
    for (size_t i = 0; i < kernel_live_n; i++)
        if (kernel_live[i] == p) { kernel_live[i] = kernel_live[--kernel_live_n]; return; }
}

extern void __real_free(void *p);
void __wrap_free(void *p) {
    if (p && !in_kernel_destructor && kernel_owns(p)) {
        fprintf(stderr, "  FAIL: a string the kernel allocated was freed with libc free()\n");
        boundary_failures++;
        kernel_took(p);
    }
    __real_free(p);
}

extern void __real_sawabona_string_free(char *s);
void __wrap_sawabona_string_free(char *s) {
    if (!s) { __real_sawabona_string_free(s); return; }
    if (!kernel_owns(s)) {
        fprintf(stderr, "  FAIL: a string the C SDK allocated was handed to the kernel's destructor\n");
        boundary_failures++;
        __real_free(s); /* its real owner, so the run can go on */
        return;
    }
    kernel_took(s);
    in_kernel_destructor = 1;
    __real_sawabona_string_free(s);
    in_kernel_destructor = 0;
}

extern int __real_sawabona_sha256_hex(const uint8_t *data, uintptr_t len, char **out_hex, char **out_err);
int __wrap_sawabona_sha256_hex(const uint8_t *data, uintptr_t len, char **out_hex, char **out_err) {
    int rc = __real_sawabona_sha256_hex(data, len, out_hex, out_err);
    if (out_hex) kernel_gave(*out_hex);
    if (out_err) kernel_gave(*out_err);
    return rc;
}

extern int __real_sawabona_hmac_sha256(const uint8_t *key, uintptr_t key_len, const uint8_t *data,
                                       uintptr_t data_len, char **out_hex, char **out_err);
int __wrap_sawabona_hmac_sha256(const uint8_t *key, uintptr_t key_len, const uint8_t *data,
                                uintptr_t data_len, char **out_hex, char **out_err) {
    int rc = __real_sawabona_hmac_sha256(key, key_len, data, data_len, out_hex, out_err);
    if (out_hex) kernel_gave(*out_hex);
    if (out_err) kernel_gave(*out_err);
    return rc;
}

extern int __real_sawabona_compute_proof_v2(const char *license_key, const char *device_hash,
                                            const char *challenge_id, uint64_t seed,
                                            const char *ops_json, uint8_t proof_version,
                                            int require_gpv, char **out_proof,
                                            char **out_gpv_proof, char **out_err);
int __wrap_sawabona_compute_proof_v2(const char *license_key, const char *device_hash,
                                     const char *challenge_id, uint64_t seed,
                                     const char *ops_json, uint8_t proof_version,
                                     int require_gpv, char **out_proof,
                                     char **out_gpv_proof, char **out_err) {
    int rc = __real_sawabona_compute_proof_v2(license_key, device_hash, challenge_id, seed,
                                              ops_json, proof_version, require_gpv,
                                              out_proof, out_gpv_proof, out_err);
    if (out_proof) kernel_gave(*out_proof);
    if (out_gpv_proof) kernel_gave(*out_gpv_proof);
    if (out_err) kernel_gave(*out_err);
    return rc;
}

/* ---- a sealed cache entry, written the way the SDK writes one ----------- */

/* These go through the (wrapped) kernel too, and free its strings its way. */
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

/* ---- a signed entitlement, minted here ----------------------------------- */

static unsigned char SIGN_SK[crypto_sign_SECRETKEYBYTES];
static char SIGN_PK_B64[128];
static void ensure_key(void) {
    static int done = 0;
    if (done) return;
    if (sodium_init() < 0) { fprintf(stderr, "sodium_init failed\n"); exit(1); }
    unsigned char pk[crypto_sign_PUBLICKEYBYTES];
    crypto_sign_keypair(pk, SIGN_SK);
    sodium_bin2base64(SIGN_PK_B64, sizeof SIGN_PK_B64, pk, sizeof pk, sodium_base64_VARIANT_ORIGINAL);
    done = 1;
}

/* An envelope for this licence, product and machine, expiring `exp_offset`
 * seconds from now; `corrupt_signature` flips a byte of the signature. */
static cJSON *signed_envelope(long exp_offset, int corrupt_signature) {
    ensure_key();
    char *dh = device_hash();
    long long now = (long long)time(NULL);
    cJSON *p = cJSON_CreateObject();
    cJSON_AddNumberToObject(p, "schema_version", 1);
    cJSON_AddStringToObject(p, "token_type", "entitlement_v1");
    cJSON_AddStringToObject(p, "kid", KID);
    cJSON_AddStringToObject(p, "license_id", SEED_LICENSE);
    cJSON_AddStringToObject(p, "tenant_id", "tenant-allocator");
    cJSON_AddStringToObject(p, "product_slug", PRODUCT);
    cJSON_AddItemToObject(p, "features", cJSON_CreateArray());
    if (dh) cJSON_AddStringToObject(p, "device_hash", dh);
    {
        char in[512];
        snprintf(in, sizeof in, "sawabona-entitlement-key-binding:v1:%s", LICENSE_KEY);
        char *kd = sha256hex(in);
        if (kd) { cJSON_AddStringToObject(p, "license_key_digest", kd); free(kd); }
    }
    cJSON *ent = cJSON_AddObjectToObject(p, "entitlements");
    cJSON_AddItemToObject(ent, "features", cJSON_CreateArray());
    cJSON *limits = cJSON_AddObjectToObject(ent, "limits");
    cJSON_AddNumberToObject(limits, "api_calls_month", 1000);
    cJSON_AddStringToObject(p, "jti", "jti-allocator");
    cJSON_AddNumberToObject(p, "iat", (double)(now - 7200));
    cJSON_AddNumberToObject(p, "nbf", (double)(now - 7200));
    cJSON_AddNumberToObject(p, "exp", (double)(now + exp_offset));
    free(dh);
    char *payload = cJSON_PrintUnformatted(p);
    cJSON_Delete(p);
    if (!payload) return NULL;
    size_t plen = strlen(payload);
    unsigned char sig[crypto_sign_BYTES];
    crypto_sign_detached(sig, NULL, (const unsigned char *)payload, plen, SIGN_SK);
    if (corrupt_signature) sig[7] ^= 0x5a;
    size_t b64len = sodium_base64_ENCODED_LEN(plen, sodium_base64_VARIANT_ORIGINAL);
    char *pb64 = malloc(b64len);
    char sb64[256];
    if (!pb64) { free(payload); return NULL; }
    sodium_bin2base64(pb64, b64len, (const unsigned char *)payload, plen, sodium_base64_VARIANT_ORIGINAL);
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

/* A cache entry carrying `env` as its signed entitlement, as an online
 * validation would have written it. Takes ownership of `env`. */
static int seed_signed_cache(cJSON *env) {
    cJSON *inner = cJSON_CreateObject();
    cJSON_AddStringToObject(inner, "token", "a.eyJmZWF0dXJlcyI6W119.c");
    cJSON_AddArrayToObject(inner, "features");
    cJSON_AddStringToObject(inner, "expires_at", "");
    cJSON_AddObjectToObject(inner, "usage_deltas");
    cJSON_AddStringToObject(inner, "license_id", SEED_LICENSE);
    cJSON_AddNumberToObject(inner, "cached_at", (double)time(NULL));
    cJSON_AddItemToObject(inner, "signed_entitlement", env);
    int rc = write_inner(inner);
    cJSON_Delete(inner);
    return rc;
}

/* ---- clients -------------------------------------------------------------- */

static void reset_cache_dir(void) {
    char cmd[256]; snprintf(cmd, sizeof cmd, "rm -rf %s", CACHE_DIR); int r = system(cmd); (void)r;
    if (mkdir(CACHE_DIR, 0700) != 0) { perror("mkdir"); exit(1); }
}

static sawabona_client *client_unpinned(void) {
    sawabona_config cfg = {0};
    cfg.server_url = UNREACHABLE;
    cfg.allow_insecure_http = 1;
    cfg.license_key = LICENSE_KEY;
    cfg.product_slug = PRODUCT;
    cfg.cache_dir = CACHE_DIR;
    cfg.timeout_seconds = 2;
    cfg.retry_attempts = 1;
    cfg.allow_unsigned_fallback = 1;
    char *err = NULL;
    sawabona_client *c = sawabona_client_new(&cfg, &err);
    if (!c) { fprintf(stderr, "  FAIL: client_new: %s\n", err ? err : "?"); exit(1); }
    sawabona_free_string(err);
    return c;
}

static sawabona_client *client_pinned(void) {
    ensure_key();
    sawabona_config cfg = {0};
    cfg.server_url = UNREACHABLE;
    cfg.allow_insecure_http = 1;
    cfg.license_key = LICENSE_KEY;
    cfg.product_slug = PRODUCT;
    cfg.cache_dir = CACHE_DIR;
    cfg.timeout_seconds = 2;
    cfg.retry_attempts = 1;
    const char *kids[] = {KID};
    const char *pubs[] = {SIGN_PK_B64};
    cfg.trusted_kids = kids;
    cfg.trusted_pubkeys_b64 = pubs;
    cfg.trusted_keys_count = 1;
    char *err = NULL;
    sawabona_client *c = sawabona_client_new(&cfg, &err);
    if (!c) { fprintf(stderr, "  FAIL: client_new (pinned): %s\n", err ? err : "?"); exit(1); }
    sawabona_free_string(err);
    return c;
}

/* ---- scenarios ------------------------------------------------------------ */

/* Each track_usage seals the spool on write and unseals it on the next read;
 * each validate unseals the entry. Both are seal_mac call sites. */
static void rounds_of_seal_and_unseal(void) {
    reset_cache_dir();
    sawabona_client *c = client_unpinned();
    for (int i = 0; i < ROUNDS; i++) {
        sawabona_usage u = {0}; char *uerr = NULL;
        sawabona_track_usage(c, "api_call", 1, NULL, &u, &uerr);
        sawabona_usage_free(&u);
        sawabona_free_string(uerr);
        sawabona_validation v = {0}; char *verr = NULL;
        sawabona_validate(c, &v, &verr);
        sawabona_validation_free(&v);
        sawabona_free_string(verr);
        (void)sawabona_check_quota(c, "api_call", 1);
    }
    sawabona_invalidate_cache(c);
    sawabona_client_free(c);
    printf("  ok: %d rounds of seal/unseal\n", ROUNDS);
}

/* The offline fallback re-verifies a cached signed entitlement against the
 * pinned key. One that fails — expired, or signed wrong — is refused, and the
 * verification error is released. That release is the one that went to the
 * wrong allocator. */
static void offline_fallback_refuses_a_bad_envelope(const char *what, cJSON *env) {
    reset_cache_dir();
    if (seed_signed_cache(env) != 0) { fprintf(stderr, "  FAIL: seed cache (%s)\n", what); exit(1); }
    sawabona_client *c = client_pinned();
    for (int i = 0; i < 3; i++) {
        sawabona_validation v = {0}; char *verr = NULL;
        int rc = sawabona_validate(c, &v, &verr);
        if (rc == SAWABONA_SDK_OK || v.valid) {
            fprintf(stderr, "  FAIL: a %s cached entitlement was served offline\n", what);
            boundary_failures++;
        }
        sawabona_validation_free(&v);
        sawabona_free_string(verr);
        if (sawabona_has_feature(c, "anything")) {
            fprintf(stderr, "  FAIL: features survived a refused %s entitlement\n", what);
            boundary_failures++;
        }
    }
    sawabona_client_free(c);
    printf("  ok: an %s signed entitlement is refused offline, and its error released\n", what);
}

int main(void) {
    printf("sawabona-sdk-c allocator-boundary test:\n");
    rounds_of_seal_and_unseal();
    offline_fallback_refuses_a_bad_envelope("expired", signed_envelope(-120, 0));
    offline_fallback_refuses_a_bad_envelope("invalidly signed", signed_envelope(3600, 1));
    if (kernel_live_n != 0) {
        fprintf(stderr, "  FAIL: %zu kernel string(s) never returned to the kernel\n", kernel_live_n);
        boundary_failures++;
    }
    if (boundary_failures) {
        fprintf(stderr, "%d allocator-boundary failure(s)\n", boundary_failures);
        return 1;
    }
    printf("all passed\n");
    return 0;
}
