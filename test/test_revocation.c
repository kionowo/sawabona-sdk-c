/* A refusal drops the licence from memory, whatever the disk does.
 *
 *  1. A cached entitlement refused during the offline fallback (expired) was
 *     removed, but nothing remembered the refusal: a valid entry that appeared
 *     afterwards — another process, a restored backup — was served again on
 *     the next offline validate, and check_quota kept reading the cache.
 *     Only a successful online validation may lift a refusal.
 *  2. sawabona_invalidate_cache() returned nothing and ignored every removal
 *     failure, so a refused licence left on disk was reported as dropped.
 *     A server denial now reports the cleanup failure beside it
 *     (sawabona_cache_cleanup_error), and the denial is still what returns.
 *
 * The scenario starts from a real online validation: a forked engine answers
 * the challenge and /validate, a 503 (an outage: retried, then the cache), or
 * a 403 refusal in the engine's envelope, as the test switches it.
 */
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "sawabona.h"
#include "sawabona_proof.h"

#include <cjson/cJSON.h>
#include <sodium.h>

#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *CACHE_DIR   = "/tmp/sawabona-c-revocation-test-cache";
static const char *LICENSE_KEY = "saw_revocation_key";
static const char *PRODUCT     = "test-product";
static const char *LICENSE_ID  = "33333333-3333-3333-3333-333333333333";
static const char *KID         = "ed25519-revocation-1";
#define CHALLENGE_ID "55555555-5555-5555-5555-555555555555"

enum { ONLINE = 0, UNAVAILABLE = 1, DENIED = 2 };

static int fails = 0;
static void check(int cond, const char *msg) {
    printf(cond ? "  ok: %s\n" : "  FAIL: %s\n", msg);
    fflush(stdout);
    if (!cond) fails++;
}

/* ---- crypto + sealing helpers ------------------------------------------ */

static unsigned char SK[crypto_sign_SECRETKEYBYTES];
static char PUBKEY_B64[128];

static char *sha256hex(const char *s) {
    char *hex = NULL, *e = NULL;
    if (sawabona_sha256_hex((const unsigned char *)s, strlen(s), &hex, &e) != SAWABONA_OK) {
        sawabona_string_free(e); return NULL;
    }
    char *owned = strdup(hex); sawabona_string_free(hex); return owned;
}

static char *device_hash(void) {
    char host[256] = {0};
    if (gethostname(host, sizeof host - 1) != 0) strcpy(host, "unknown");
    char in[512]; snprintf(in, sizeof in, "%s:%s", PRODUCT, host);
    return sha256hex(in);
}

/* `license_<16 hex>` + suffix, inside CACHE_DIR. */
static char *entry_path(const char *suffix) {
    char *kh = sha256hex(LICENSE_KEY);
    if (!kh) return NULL;
    kh[16] = '\0';
    char *p = malloc(strlen(CACHE_DIR) + 64);
    if (p) sprintf(p, "%s/license_%s%s", CACHE_DIR, kh, suffix);
    free(kh); return p;
}

static int exists(const char *suffix) {
    char *p = entry_path(suffix); if (!p) return 0;
    struct stat st; int r = lstat(p, &st); free(p); return r == 0;
}

/* A signed entitlement granting "pro" over [nbf, exp], unlimited api calls.
 * Returned as compact JSON; caller frees. */
static char *envelope_json(long long nbf, long long exp) {
    char *dh = device_hash();
    char kin[512]; snprintf(kin, sizeof kin, "sawabona-entitlement-key-binding:v1:%s", LICENSE_KEY);
    char *kd = sha256hex(kin);
    cJSON *p = cJSON_CreateObject();
    cJSON_AddNumberToObject(p, "schema_version", 1);
    cJSON_AddStringToObject(p, "token_type", "entitlement_v1");
    cJSON_AddStringToObject(p, "kid", KID);
    cJSON_AddStringToObject(p, "license_id", LICENSE_ID);
    cJSON_AddStringToObject(p, "tenant_id", "tenant-abc");
    cJSON_AddStringToObject(p, "product_slug", PRODUCT);
    cJSON *f = cJSON_AddArrayToObject(p, "features");
    cJSON_AddItemToArray(f, cJSON_CreateString("pro"));
    cJSON_AddStringToObject(p, "device_hash", dh ? dh : "");
    cJSON_AddStringToObject(p, "challenge_nonce", CHALLENGE_ID);
    cJSON_AddStringToObject(p, "license_key_digest", kd ? kd : "");
    cJSON *ent = cJSON_AddObjectToObject(p, "entitlements");
    cJSON *ef = cJSON_AddArrayToObject(ent, "features");
    cJSON_AddItemToArray(ef, cJSON_CreateString("pro"));
    cJSON *lim = cJSON_AddObjectToObject(ent, "limits");
    cJSON_AddNullToObject(lim, "api_calls_month");
    cJSON_AddStringToObject(p, "jti", "jti-revocation");
    cJSON_AddNumberToObject(p, "iat", (double)nbf);
    cJSON_AddNumberToObject(p, "nbf", (double)nbf);
    cJSON_AddNumberToObject(p, "exp", (double)exp);
    free(dh); free(kd);

    char *payload = cJSON_PrintUnformatted(p); cJSON_Delete(p);
    unsigned char sig[crypto_sign_BYTES];
    crypto_sign_detached(sig, NULL, (const unsigned char *)payload, strlen(payload), SK);
    size_t plen = strlen(payload);
    size_t pcap = sodium_base64_ENCODED_LEN(plen, sodium_base64_VARIANT_ORIGINAL);
    char *pb64 = malloc(pcap);
    char sb64[256];
    sodium_bin2base64(pb64, pcap, (const unsigned char *)payload, plen, sodium_base64_VARIANT_ORIGINAL);
    sodium_bin2base64(sb64, sizeof sb64, sig, sizeof sig, sodium_base64_VARIANT_ORIGINAL);
    free(payload);

    cJSON *env = cJSON_CreateObject();
    cJSON_AddNumberToObject(env, "schema_version", 1);
    cJSON_AddStringToObject(env, "kid", KID);
    cJSON_AddStringToObject(env, "payload_b64", pb64);
    cJSON_AddStringToObject(env, "signature", sb64);
    free(pb64);
    char *out = cJSON_PrintUnformatted(env); cJSON_Delete(env);
    return out;
}

/* Write a sealed cache entry around `envelope`, as a validation would have,
 * dated `cached_at`. */
static int cache_envelope_at(const char *envelope, double cached_at) {
    cJSON *inner = cJSON_CreateObject();
    cJSON_AddStringToObject(inner, "token", "a.eyJmZWF0dXJlcyI6W119.c");
    cJSON *f = cJSON_AddArrayToObject(inner, "features");
    cJSON_AddItemToArray(f, cJSON_CreateString("pro"));
    cJSON_AddStringToObject(inner, "expires_at", "");
    cJSON_AddObjectToObject(inner, "usage_deltas");
    cJSON_AddStringToObject(inner, "license_id", LICENSE_ID);
    cJSON_AddItemToObject(inner, "signed_entitlement", cJSON_Parse(envelope));
    cJSON_AddNumberToObject(inner, "cached_at", cached_at);
    char *data = cJSON_PrintUnformatted(inner); cJSON_Delete(inner);

    char *dh = device_hash();
    char keyin[600]; snprintf(keyin, sizeof keyin, "cache:%s", dh ? dh : ""); free(dh);
    char *seal = sha256hex(keyin);
    char *mac = NULL, *e = NULL;
    sawabona_hmac_sha256((const unsigned char *)seal, strlen(seal),
                         (const unsigned char *)data, strlen(data), &mac, &e);
    free(seal); sawabona_string_free(e);

    cJSON *outer = cJSON_CreateObject();
    cJSON_AddStringToObject(outer, "data", data);
    cJSON_AddStringToObject(outer, "mac", mac ? mac : "");
    char *txt = cJSON_PrintUnformatted(outer);
    cJSON_Delete(outer); free(data); sawabona_string_free(mac);

    char *path = entry_path(".json"); int rc = -1;
    if (path) { FILE *fp = fopen(path, "wb"); if (fp) { fputs(txt, fp); fclose(fp); rc = 0; } free(path); }
    free(txt);
    return rc;
}

static int cache_envelope(const char *envelope) {
    return cache_envelope_at(envelope, (double)time(NULL));
}

/* ---- the engine --------------------------------------------------------- */

/* What the engine saw on the usage endpoint while online (MAP_SHARED). */
struct usage_seen { int requests; long units; int without_bearer; };
static struct usage_seen *seen;

static int *mode;              /* MAP_SHARED: the parent switches it */
static pid_t engine = -1;
static char *validate_body;

static void answer(int cfd) {
    char req[8192];
    ssize_t n = recv(cfd, req, sizeof req - 1, 0);
    if (n <= 0) return;
    req[n] = '\0';
    int status = 200;
    const char *body;
    if (strstr(req, "/licenses/usage")) {
        /* Unavailable: the connection drops with no answer — a transport
         * failure, which is what makes the client buffer the event. */
        if (*mode == UNAVAILABLE) return;
        if (*mode == ONLINE && seen) {
            seen->requests++;
            const char *u = strstr(req, "\"units\":");
            if (u) seen->units += strtol(u + 8, NULL, 10);
            if (!strstr(req, "Authorization: Bearer ")) seen->without_bearer++;
        }
    }
    if (*mode == UNAVAILABLE) { status = 503; body = "{}"; }
    else if (*mode == DENIED) {
        status = 403;
        body = "{\"status\":403,\"message\":\"Licence revoked\",\"reason\":\"license_revoked\"}";
    } else if (strstr(req, "/licenses/usage")) {
        body = "{\"status\":\"ok\"}";
    } else if (strstr(req, "/geometric-proof/challenge")) {
        body = "{\"challenge_id\":\"" CHALLENGE_ID "\",\"seed\":1,\"ops\":[],\"proof_version\":1}";
    } else {
        body = validate_body;
    }
    char head[256];
    int hn = snprintf(head, sizeof head,
                      "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\n"
                      "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                      status, status == 200 ? "OK" : "Error", strlen(body));
    (void)!write(cfd, head, (size_t)hn);
    (void)!write(cfd, body, strlen(body));
}

static int engine_start(const char *envelope) {
    mode = mmap(NULL, sizeof *mode, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (mode == MAP_FAILED) return -1;
    *mode = ONLINE;
    seen = mmap(NULL, sizeof *seen, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (seen == MAP_FAILED) return -1;
    memset(seen, 0, sizeof *seen);
    size_t n = strlen(envelope) + 128;
    validate_body = malloc(n);
    snprintf(validate_body, n,
             "{\"valid\":true,\"token\":\"a.eyJmZWF0dXJlcyI6W119.c\",\"signed_entitlement\":%s}",
             envelope);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return -1;
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = 0;
    socklen_t al = sizeof a;
    if (bind(lfd, (struct sockaddr *)&a, sizeof a) != 0 || listen(lfd, 16) != 0 ||
        getsockname(lfd, (struct sockaddr *)&a, &al) != 0) { close(lfd); return -1; }
    engine = fork();
    if (engine < 0) { close(lfd); return -1; }
    if (engine == 0) {
        signal(SIGPIPE, SIG_IGN);
        for (;;) {
            int cfd = accept(lfd, NULL, NULL);
            if (cfd < 0) { if (errno == EINTR) continue; break; }
            answer(cfd);
            close(cfd);
        }
        _exit(0);
    }
    close(lfd);
    return ntohs(a.sin_port);
}

static void engine_stop(void) {
    if (engine > 0) { kill(engine, SIGTERM); waitpid(engine, NULL, 0); engine = -1; }
    free(validate_body); validate_body = NULL;
    if (mode && mode != MAP_FAILED) munmap(mode, sizeof *mode);
    mode = NULL;
    if (seen && seen != MAP_FAILED) munmap(seen, sizeof *seen);
    seen = NULL;
}

/* ---- client ------------------------------------------------------------- */

static int grace_hours = 0; /* 0: the SDK's default */

static sawabona_client *client_for(int port) {
    char url[64]; snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    sawabona_config cfg = {0};
    cfg.server_url = url;
    cfg.allow_insecure_http = 1;
    cfg.license_key = LICENSE_KEY;
    cfg.product_slug = PRODUCT;
    cfg.cache_dir = CACHE_DIR;
    cfg.timeout_seconds = 5;
    cfg.retry_attempts = 1;
    cfg.offline_grace_hours = grace_hours;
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

/* Validate; returns the rc and copies the source ("" on failure). */
static int validate(sawabona_client *c, char *source, size_t cap, char **reason) {
    sawabona_validation v;
    char *err = NULL;
    int rc = sawabona_validate(c, &v, &err);
    snprintf(source, cap, "%s", rc == SAWABONA_SDK_OK && v.source ? v.source : "");
    if (reason) *reason = v.refusal_reason ? strdup(v.refusal_reason) : NULL;
    sawabona_validation_free(&v);
    sawabona_free_string(err);
    return rc;
}

static void reset_cache_dir(void) {
    char cmd[256]; snprintf(cmd, sizeof cmd, "rm -rf %s", CACHE_DIR);
    int r = system(cmd); (void)r;
    mkdir(CACHE_DIR, 0700);
}

/* ---- scenarios ---------------------------------------------------------- */

static void a_refused_fallback_stays_refused(void) {
    printf("a refused offline fallback drops the licence and stays refused:\n");
    reset_cache_dir();
    long long now = (long long)time(NULL);
    char *valid = envelope_json(now - 60, now + 3600);
    char *expired = envelope_json(now - 7200, now - 3600);
    int port = engine_start(valid);
    sawabona_client *c = port > 0 ? client_for(port) : NULL;
    if (!c) { check(0, "engine and client started"); engine_stop(); free(valid); free(expired); return; }
    char src[32];

    check(validate(c, src, sizeof src, NULL) == SAWABONA_SDK_OK && strcmp(src, "online") == 0,
          "online validation");
    check(sawabona_has_feature(c, "pro"), "the online validation granted pro");

    /* Offline, and the cached entitlement has expired since. */
    cache_envelope(expired);
    *mode = UNAVAILABLE;
    check(validate(c, src, sizeof src, NULL) != SAWABONA_SDK_OK, "an expired cached entitlement is refused");
    check(!sawabona_has_feature(c, "pro"), "a refused cache drops its features");
    check(!exists(".json"), "the refused entry is removed");

    /* A valid entry appearing afterwards does not bring the licence back to
     * THIS client while it is offline. */
    cache_envelope(valid);
    check(validate(c, src, sizeof src, NULL) != SAWABONA_SDK_OK, "a refused cache is not served again offline");
    check(!sawabona_has_feature(c, "pro"), "a refused cache grants nothing");
    check(!sawabona_check_quota(c, "api_call", 1), "check_quota does not read a refused cache");

    /* Only the server lifts the refusal; after that the cache serves again. */
    *mode = ONLINE;
    check(validate(c, src, sizeof src, NULL) == SAWABONA_SDK_OK && strcmp(src, "online") == 0,
          "an online validation lifts the refusal");
    *mode = UNAVAILABLE;
    check(validate(c, src, sizeof src, NULL) == SAWABONA_SDK_OK && strcmp(src, "cache_fallback") == 0,
          "after that the cache serves again");
    check(sawabona_has_feature(c, "pro") && sawabona_check_quota(c, "api_call", 1), "and grants again");

    sawabona_client_free(c);
    engine_stop();
    free(valid); free(expired);
}

static void a_cache_that_cannot_be_removed(void) {
    printf("a cache that cannot be removed still loses the licence, and says so:\n");
    reset_cache_dir();
    long long now = (long long)time(NULL);
    char *valid = envelope_json(now - 60, now + 3600);
    int port = engine_start(valid);
    sawabona_client *c = port > 0 ? client_for(port) : NULL;
    if (!c) { check(0, "engine and client started"); engine_stop(); free(valid); return; }
    char src[32];

    validate(c, src, sizeof src, NULL);
    check(sawabona_has_feature(c, "pro"), "the online validation granted pro");

    /* A non-empty directory where the usage spool belongs: remove(3) refuses
     * it, which is a real removal failure, not a simulated one. */
    char *spool = entry_path(".usage.json");
    mkdir(spool, 0700);
    char keep[600]; snprintf(keep, sizeof keep, "%s/keep", spool);
    FILE *fp = fopen(keep, "w"); if (fp) { fputs("x", fp); fclose(fp); }
    free(spool);

    check(sawabona_invalidate_cache(c) == SAWABONA_SDK_ERR,
          "invalidate_cache reports the file it could not remove");
    check(sawabona_cache_cleanup_error(c) != NULL, "and says which");
    check(!sawabona_has_feature(c, "pro"), "the licence is dropped anyway");
    check(!sawabona_check_quota(c, "api_call", 1), "check_quota does not read a refused cache");

    validate(c, src, sizeof src, NULL);
    check(sawabona_has_feature(c, "pro"), "an online validation brings it back");
    check(sawabona_cache_cleanup_error(c) == NULL, "a validation that refused nothing reports no cleanup failure");

    /* A denial with the same failing cleanup returns the DENIAL, and the
     * cleanup failure is reported beside it. */
    *mode = DENIED;
    char *reason = NULL;
    int rc = validate(c, src, sizeof src, &reason);
    check(rc == SAWABONA_SDK_ERR_INVALID, "the refusal is not replaced");
    check(reason && strcmp(reason, "license_revoked") == 0, "its reason is preserved");
    check(sawabona_cache_cleanup_error(c) != NULL, "the cleanup failure is reported beside the refusal");
    check(!sawabona_has_feature(c, "pro") && !sawabona_check_quota(c, "api_call", 1),
          "a denied licence grants nothing");
    free(reason);

    sawabona_client_free(c);
    engine_stop();
    free(valid);
    reset_cache_dir();
}

/* An outage with nothing to fall back on ends the licence in memory too.
 *
 * A validation that failed because the server was unreachable AND no cache
 * could be served returned an error — and left has_feature() answering with
 * what the previous success had granted. Three ways to have nothing to serve:
 * the entry is gone, it cannot be read, or it is older than
 * offline_grace_hours. None is a refusal, so buffered usage survives; and
 * until a validation succeeds again, usage is kept locally rather than sent. */
static void an_outage_with_no_usable_cache(const char *state) {
    printf("an outage with the cache %s drops the features:\n", state);
    reset_cache_dir();
    grace_hours = 1;
    long long now = (long long)time(NULL);
    char *valid = envelope_json(now - 60, now + 3600);
    int port = engine_start(valid);
    sawabona_client *c = port > 0 ? client_for(port) : NULL;
    if (!c) { check(0, "engine and client started"); engine_stop(); free(valid); grace_hours = 0; return; }
    char src[32];
    sawabona_usage u;
    char *err = NULL;

    check(validate(c, src, sizeof src, NULL) == SAWABONA_SDK_OK && strcmp(src, "online") == 0,
          "online validation");
    check(sawabona_has_feature(c, "pro"), "the online validation granted pro");

    /* Usage recorded during the outage must survive the failed validation. */
    *mode = UNAVAILABLE;
    check(sawabona_track_usage(c, "api_call", 3, NULL, &u, &err) == SAWABONA_SDK_ERR_USAGE,
          "usage during the outage is buffered");
    sawabona_usage_free(&u); sawabona_free_string(err); err = NULL;

    char *entry = entry_path(".json");
    if (strcmp(state, "over_age") == 0) {
        cache_envelope_at(valid, (double)(now - 2 * 3600)); /* older than the grace */
    } else {
        remove(entry);
        /* A directory where the entry belongs: unreadable for root too. */
        if (strcmp(state, "unreadable") == 0) mkdir(entry, 0700);
    }

    check(validate(c, src, sizeof src, NULL) != SAWABONA_SDK_OK, "nothing to serve: validation fails");
    check(!sawabona_has_feature(c, "pro"), "the features a previous success granted are dropped");

    /* The server is back, but this client has not validated again. */
    *mode = ONLINE;
    check(sawabona_track_usage(c, "api_call", 2, NULL, &u, &err) == SAWABONA_SDK_ERR_USAGE &&
          u.status && strcmp(u.status, "offline") == 0,
          "usage while awaiting revalidation is kept locally");
    sawabona_usage_free(&u); sawabona_free_string(err); err = NULL;
    check(seen->requests == 0, "no usage request went out before revalidation");

    if (strcmp(state, "unreadable") == 0) rmdir(entry);
    check(validate(c, src, sizeof src, NULL) == SAWABONA_SDK_OK && strcmp(src, "online") == 0 &&
          sawabona_has_feature(c, "pro"), "recovery restores the licence");
    check(sawabona_track_usage(c, "api_call", 1, NULL, &u, &err) == SAWABONA_SDK_OK,
          "usage is sent again");
    sawabona_usage_free(&u); sawabona_free_string(err); err = NULL;
    check(seen->requests == 3 && seen->units == 6,
          "the kept events (3 and 2) are replayed with the live one (1)");
    check(seen->without_bearer == 0, "every usage request carried a token");

    free(entry);
    sawabona_client_free(c);
    engine_stop();
    free(valid);
    grace_hours = 0;
    reset_cache_dir();
}

/* An accepted cache fallback ends the wait; a refusal ends it too. */
static void the_wait_ends(void) {
    printf("an accepted fallback, or a refusal, ends the wait for revalidation:\n");
    reset_cache_dir();
    long long now = (long long)time(NULL);
    char *valid = envelope_json(now - 60, now + 3600);
    int port = engine_start(valid);
    sawabona_client *c = port > 0 ? client_for(port) : NULL;
    if (!c) { check(0, "engine and client started"); engine_stop(); free(valid); return; }
    char src[32];
    sawabona_usage u;
    char *err = NULL;
    char *entry = entry_path(".json");
    char aside[700]; snprintf(aside, sizeof aside, "%s.aside", entry);

    validate(c, src, sizeof src, NULL);
    rename(entry, aside);
    *mode = UNAVAILABLE;
    check(validate(c, src, sizeof src, NULL) != SAWABONA_SDK_OK, "nothing to serve: validation fails");
    rename(aside, entry);
    check(validate(c, src, sizeof src, NULL) == SAWABONA_SDK_OK && strcmp(src, "cache_fallback") == 0 &&
          sawabona_has_feature(c, "pro"), "the cache is back: the fallback serves it");
    *mode = ONLINE;
    check(sawabona_track_usage(c, "api_call", 2, NULL, &u, &err) == SAWABONA_SDK_OK && seen->requests == 1,
          "usage goes to the server again after the fallback");
    sawabona_usage_free(&u); sawabona_free_string(err); err = NULL;

    /* Wait again, then a denial. */
    remove(entry);
    *mode = UNAVAILABLE;
    validate(c, src, sizeof src, NULL);
    *mode = DENIED;
    check(validate(c, src, sizeof src, NULL) == SAWABONA_SDK_ERR_INVALID && !sawabona_has_feature(c, "pro"),
          "a denial is returned and grants nothing");
    check(sawabona_track_usage(c, "api_call", 1, NULL, &u, &err) == SAWABONA_SDK_ERR,
          "after a refusal usage is sent (and refused), not kept");
    sawabona_usage_free(&u); sawabona_free_string(err);

    free(entry);
    sawabona_client_free(c);
    engine_stop();
    free(valid);
    reset_cache_dir();
}

int main(void) {
    if (sodium_init() < 0) { fprintf(stderr, "sodium_init failed\n"); return 1; }
    unsigned char pk[crypto_sign_PUBLICKEYBYTES];
    crypto_sign_keypair(pk, SK);
    sodium_bin2base64(PUBKEY_B64, sizeof PUBKEY_B64, pk, sizeof pk, sodium_base64_VARIANT_ORIGINAL);

    a_refused_fallback_stays_refused();
    a_cache_that_cannot_be_removed();
    an_outage_with_no_usable_cache("missing");
    an_outage_with_no_usable_cache("unreadable");
    an_outage_with_no_usable_cache("over_age");
    the_wait_ends();
    if (fails) { printf("FAILED (%d)\n", fails); return 1; }
    printf("all passed\n");
    return 0;
}
