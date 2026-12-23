/* strdup(3) and kill(2): the Makefile compiles to a strict standard, where
 * neither is declared without this. */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "conformance_mock.h"
#include "transplant_mock.h"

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
#include <sys/wait.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define CM_SUBMITTED_MAX 8192
/* The longest scripted run of /validate answers: the binding scenario needs an
 * outage first and the envelope second. */
#define CM_SCRIPT_MAX 2

/* Shared with the forked engine (MAP_SHARED), so the parent reads what it saw:
 * the last /validate body, then how many /validate requests arrived. */
static char *cm_submitted;
static int *cm_validate_count;
static pid_t cm_server = -1;
static char *cm_challenge;
/* The /validate answers in order; the last one repeats. */
static char *cm_validate[CM_SCRIPT_MAX];
static int cm_status[CM_SCRIPT_MAX];
static int cm_script_len;

char *sawabona_conformance_vectors(char **where) {
    const char *env = getenv("SAWABONA_VECTORS");
    static char path[4096];
    if (env && *env) {
        snprintf(path, sizeof path, "%s", env);
    } else {
        snprintf(path, sizeof path,
                 "../sawabona/tests/conformance/sawabona-sdk/vectors.json");
    }
    if (where) *where = path;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long n = ftell(f);
    if (n <= 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    char *buf = (char *)malloc((size_t)n + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, (size_t)n, f);
    fclose(f);
    buf[got] = '\0';
    return buf;
}

/* Answer one connection: the challenge, or the queued validate response. */
static void cm_handle(int cfd) {
    char req[CM_SUBMITTED_MAX];
    ssize_t n = recv(cfd, req, sizeof req - 1, 0);
    if (n <= 0) return;
    req[n] = '\0';

    int is_challenge = strstr(req, "/geometric-proof/challenge") != NULL;
    int step = 0;
    if (!is_challenge && cm_submitted) {
        /* The body follows the blank line. */
        char *body = strstr(req, "\r\n\r\n");
        snprintf(cm_submitted, CM_SUBMITTED_MAX, "%s", body ? body + 4 : "");
        step = *cm_validate_count < cm_script_len ? *cm_validate_count : cm_script_len - 1;
        (*cm_validate_count)++;
    }

    const char *payload = is_challenge ? cm_challenge : cm_validate[step];
    int status = is_challenge ? 200 : cm_status[step];
    char head[256];
    int hn = snprintf(head, sizeof head,
                      "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\n"
                      "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                      status, status == 200 ? "OK" : "Error", strlen(payload));
    (void)!write(cfd, head, (size_t)hn);
    (void)!write(cfd, payload, strlen(payload));
}

/* Fork the engine with a script of /validate answers. */
static int cm_start_script(const char *challenge_json, int n, const int *statuses,
                           const char *const *bodies) {
    sawabona_conformance_stop();
    if (n < 1 || n > CM_SCRIPT_MAX) return -1;

    cm_submitted = (char *)mmap(NULL, CM_SUBMITTED_MAX + sizeof(int),
                                PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (cm_submitted == MAP_FAILED) { cm_submitted = NULL; return -1; }
    cm_submitted[0] = '\0';
    cm_validate_count = (int *)(void *)(cm_submitted + CM_SUBMITTED_MAX);
    *cm_validate_count = 0;
    cm_challenge = strdup(challenge_json);
    if (!cm_challenge) return -1;
    for (int i = 0; i < n; i++) {
        cm_validate[i] = strdup(bodies[i]);
        cm_status[i] = statuses[i];
        if (!cm_validate[i]) return -1;
    }
    cm_script_len = n;

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return -1;
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    socklen_t al = sizeof a;
    if (bind(lfd, (struct sockaddr *)&a, sizeof a) != 0 || listen(lfd, 16) != 0 ||
        getsockname(lfd, (struct sockaddr *)&a, &al) != 0) {
        close(lfd);
        return -1;
    }

    cm_server = fork();
    if (cm_server < 0) { close(lfd); return -1; }
    if (cm_server == 0) {
        signal(SIGPIPE, SIG_IGN);
        for (;;) {
            int cfd = accept(lfd, NULL, NULL);
            if (cfd < 0) { if (errno == EINTR) continue; break; }
            cm_handle(cfd);
            close(cfd);
        }
        _exit(0);
    }
    close(lfd);
    return ntohs(a.sin_port);
}

int sawabona_conformance_start(const char *challenge_json, int validate_status,
                               const char *validate_json) {
    return cm_start_script(challenge_json, 1, &validate_status, &validate_json);
}

const char *sawabona_conformance_submitted(void) {
    return cm_submitted ? cm_submitted : "";
}

void sawabona_conformance_stop(void) {
    if (cm_server > 0) {
        kill(cm_server, SIGTERM);
        waitpid(cm_server, NULL, 0);
        cm_server = -1;
    }
    free(cm_challenge); cm_challenge = NULL;
    for (int i = 0; i < CM_SCRIPT_MAX; i++) { free(cm_validate[i]); cm_validate[i] = NULL; }
    cm_script_len = 0;
    if (cm_submitted) {
        munmap(cm_submitted, CM_SUBMITTED_MAX + sizeof(int));
        cm_submitted = NULL;
        cm_validate_count = NULL;
    }
}

int sawabona_conformance_check(int cond, const char *msg) {
    printf(cond ? "  ok: %s\n" : "  FAIL: %s\n", msg);
    fflush(stdout);
    return cond ? 0 : 1;
}

/* ---- the licence-key binding, driven by the vectors ---------------------- */

/* The challenge the binding scenario serves. Version 1 with no ops, so the
 * kernel computes a proof and the exchange reaches /validate; its id is the
 * nonce the engine would sign, and so the one the envelope below carries. */
#define CM_BINDING_CHALLENGE_ID "44444444-4444-4444-4444-444444444444"
#define CM_BINDING_CHALLENGE                                                  \
    "{\"challenge_id\":\"" CM_BINDING_CHALLENGE_ID "\",\"seed\":1,\"ops\":[],"  \
    "\"proof_version\":1,\"expires_at\":\"2099-01-01T00:00:00Z\"}"

/* What one call to the suite's validate did. */
typedef struct {
    int seen;
    int valid;
    int refused;
    char source[64];
    char features[256];
} cm_outcome;

static struct {
    char case_name[128];
    char license_key[256];
    char product[128];
    char kid[128];
    char pubkey[128];
    char features[256];     /* the case's expected features, comma-joined */
    int expect_refused;
    int setup_failures;
    int observed;
    cm_outcome outcome[2];
} cb;

/* Sort every object's keys, all the way down: the vectors' canonical form is
 * json.dumps(sort_keys=True, separators=(",", ":")), and cJSON prints keys in
 * insertion order. Byte order is code-point order for the ASCII claims here. */
static int cm_key_cmp(const void *a, const void *b) {
    const cJSON *x = *(const cJSON *const *)a, *y = *(const cJSON *const *)b;
    return strcmp(x->string, y->string);
}

static int cm_sort_keys(cJSON *item) {
    if (!cJSON_IsObject(item) && !cJSON_IsArray(item)) return 0;
    int n = 0;
    for (cJSON *c = item->child; c; c = c->next) {
        if (cm_sort_keys(c) != 0) return -1;
        n++;
    }
    if (!cJSON_IsObject(item) || n < 2) return 0;
    cJSON **kids = (cJSON **)malloc((size_t)n * sizeof *kids);
    if (!kids) return -1;
    int i = 0;
    for (cJSON *c = item->child; c; c = c->next) kids[i++] = c;
    qsort(kids, (size_t)n, sizeof *kids, cm_key_cmp);
    /* cJSON's list: `next` ends in NULL, and the head's `prev` is the tail. */
    for (i = 0; i < n; i++) {
        kids[i]->next = i + 1 < n ? kids[i + 1] : NULL;
        kids[i]->prev = i > 0 ? kids[i - 1] : kids[n - 1];
    }
    item->child = kids[0];
    free(kids);
    return 0;
}

static char *cm_b64(const unsigned char *bin, size_t len) {
    size_t cap = sodium_base64_ENCODED_LEN(len, sodium_base64_VARIANT_ORIGINAL);
    char *out = (char *)malloc(cap);
    if (out) sodium_bin2base64(out, cap, bin, len, sodium_base64_VARIANT_ORIGINAL);
    return out;
}

/* The Python reference's seal(): Ed25519 over the canonical claims, wrapped in
 * the envelope. `claims` is consumed (its keys are sorted in place). */
static cJSON *cm_seal(cJSON *claims, const unsigned char *sk) {
    if (cm_sort_keys(claims) != 0) return NULL;
    char *payload = cJSON_PrintUnformatted(claims);
    if (!payload) return NULL;
    size_t plen = strlen(payload);
    unsigned char sig[crypto_sign_BYTES];
    crypto_sign_detached(sig, NULL, (const unsigned char *)payload, plen, sk);
    char *pb64 = cm_b64((const unsigned char *)payload, plen);
    char *sb64 = cm_b64(sig, sizeof sig);
    free(payload);
    cJSON *env = NULL;
    if (pb64 && sb64) {
        cJSON *sv = cJSON_GetObjectItemCaseSensitive(claims, "schema_version");
        cJSON *kid = cJSON_GetObjectItemCaseSensitive(claims, "kid");
        env = cJSON_CreateObject();
        cJSON_AddNumberToObject(env, "schema_version", cJSON_IsNumber(sv) ? sv->valuedouble : 1);
        cJSON_AddStringToObject(env, "kid", cJSON_IsString(kid) ? kid->valuestring : "");
        cJSON_AddStringToObject(env, "payload_b64", pb64);
        cJSON_AddStringToObject(env, "signature", sb64);
    }
    free(pb64);
    free(sb64);
    return env;
}

/* The same claims, for THIS machine and THIS exchange.
 *
 * The template names neither, on purpose: a device hash is machine-specific,
 * and a challenge nonce belongs to one exchange. The client checks both, and
 * both before the key binding — so an envelope sealed without them is refused
 * by the device or the nonce check first, and the refused case would pass for
 * a reason that has nothing to do with the key.
 *
 * The validity window is the third such thing. The template's is written
 * against the vectors' `now`, which a unit test can hand its verifier; a
 * public validate reads the real clock, and against today's `nbf` may still be
 * in the future. Left alone, "not yet valid" refuses first — the same false
 * pass, and a control that cannot succeed — so a window that has not opened
 * yet is opened a minute ago. `exp` is left as the vectors wrote it. */
static cJSON *cm_seal_here(cJSON *template_claims, const unsigned char *sk,
                           const char *device_hash, const char *nonce) {
    cJSON *claims = cJSON_Duplicate(template_claims, 1);
    if (!claims) return NULL;
    cJSON_AddStringToObject(claims, "device_hash", device_hash);
    if (nonce) cJSON_AddStringToObject(claims, "challenge_nonce", nonce);
    long long now = (long long)time(NULL);
    cJSON *nbf = cJSON_GetObjectItemCaseSensitive(claims, "nbf");
    if (cJSON_IsNumber(nbf) && (long long)nbf->valuedouble > now) {
        cJSON_ReplaceItemInObjectCaseSensitive(claims, "nbf", cJSON_CreateNumber((double)(now - 60)));
        cJSON_ReplaceItemInObjectCaseSensitive(claims, "iat", cJSON_CreateNumber((double)(now - 60)));
    }
    cJSON *env = cm_seal(claims, sk);
    cJSON_Delete(claims);
    return env;
}

/* The license_key_digest a vectors envelope carries, or NULL. */
static char *cm_envelope_digest(const cJSON *env) {
    cJSON *pl = cJSON_GetObjectItemCaseSensitive(env, "payload_b64");
    if (!cJSON_IsString(pl)) return NULL;
    size_t cap = strlen(pl->valuestring), len = 0;
    char *raw = (char *)malloc(cap + 1);
    if (!raw) return NULL;
    if (sodium_base642bin((unsigned char *)raw, cap, pl->valuestring, cap, NULL, &len,
                          NULL, sodium_base64_VARIANT_ORIGINAL) != 0) {
        free(raw);
        return NULL;
    }
    raw[len] = '\0';
    cJSON *claims = cJSON_Parse(raw);
    free(raw);
    cJSON *kd = cJSON_GetObjectItemCaseSensitive(claims, "license_key_digest");
    char *out = cJSON_IsString(kd) ? strdup(kd->valuestring) : NULL;
    cJSON_Delete(claims);
    return out;
}

static void cm_setup_check(int cond, const char *msg) {
    cb.setup_failures += sawabona_conformance_check(cond, msg);
}

/* Join a cJSON array of strings with commas, into `out`. */
static void cm_join(const cJSON *arr, char *out, size_t cap) {
    out[0] = '\0';
    const cJSON *it = NULL;
    size_t used = 0;
    cJSON_ArrayForEach(it, arr) {
        if (!cJSON_IsString(it)) continue;
        int w = snprintf(out + used, cap - used, "%s%s", used ? "," : "", it->valuestring);
        if (w < 0 || (size_t)w >= cap - used) break;
        used += (size_t)w;
    }
}

int sawabona_conformance_binding_start(const char *case_name, const char *cache_dir) {
    memset(&cb, 0, sizeof cb);
    snprintf(cb.case_name, sizeof cb.case_name, "%s", case_name);
    int port = -1;
    cJSON *vectors = NULL, *ours = NULL, *theirs = NULL;
    char *digest = NULL, *dh = NULL;
    unsigned char pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES];

    char *raw = sawabona_conformance_vectors(NULL);
    vectors = raw ? cJSON_Parse(raw) : NULL;
    free(raw);
    cJSON *vcase = cJSON_GetObjectItemCaseSensitive(
        cJSON_GetObjectItemCaseSensitive(vectors, "cases"), case_name);
    cJSON *key = cJSON_GetObjectItemCaseSensitive(vcase, "configured_license_key");
    cJSON *envelope = cJSON_GetObjectItemCaseSensitive(vcase, "envelope");
    cJSON *expect = cJSON_GetObjectItemCaseSensitive(vcase, "expect");
    cJSON *refused = cJSON_GetObjectItemCaseSensitive(expect, "refused");
    cJSON *templates = cJSON_GetObjectItemCaseSensitive(vectors, "claims_template");
    cJSON *seed_hex = cJSON_GetObjectItemCaseSensitive(vectors, "signing_seed_hex");
    cJSON *kid = cJSON_GetObjectItemCaseSensitive(vectors, "kid");
    cJSON *pinned = cJSON_GetObjectItemCaseSensitive(
        cJSON_GetObjectItemCaseSensitive(vectors, "trusted_keys"),
        cJSON_IsString(kid) ? kid->valuestring : "");
    ours = cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(templates, "our_key"), 1);
    theirs = cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(templates, "their_key"), 1);

    char msg[512];
    snprintf(msg, sizeof msg, "the vectors carry the case %s, its key, envelope and verdict",
             case_name);
    if (!vcase || !cJSON_IsString(key) || !cJSON_IsObject(envelope) || !cJSON_IsBool(refused)
        || !cJSON_IsObject(ours) || !cJSON_IsObject(theirs) || !cJSON_IsString(seed_hex)
        || !cJSON_IsString(kid) || !cJSON_IsString(pinned)) {
        cm_setup_check(0, msg);
        goto done;
    }
    cm_setup_check(1, msg);
    snprintf(cb.license_key, sizeof cb.license_key, "%s", key->valuestring);
    snprintf(cb.kid, sizeof cb.kid, "%s", kid->valuestring);
    snprintf(cb.pubkey, sizeof cb.pubkey, "%s", pinned->valuestring);
    cb.expect_refused = cJSON_IsTrue(refused);
    cm_join(cJSON_GetObjectItemCaseSensitive(expect, "features"), cb.features, sizeof cb.features);
    cJSON *slug = cJSON_GetObjectItemCaseSensitive(ours, "product_slug");
    snprintf(cb.product, sizeof cb.product, "%s", cJSON_IsString(slug) ? slug->valuestring : "");

    /* The vectors' key, from the vectors' seed — and the public half has to be
     * the one they pin, or everything below is signed by a stranger. */
    unsigned char seed[crypto_sign_SEEDBYTES];
    size_t seed_len = 0;
    if (sodium_init() < 0
        || sodium_hex2bin(seed, sizeof seed, seed_hex->valuestring, strlen(seed_hex->valuestring),
                          NULL, &seed_len, NULL) != 0
        || seed_len != sizeof seed) {
        cm_setup_check(0, "the vectors' signing seed is 32 bytes of hex");
        goto done;
    }
    crypto_sign_seed_keypair(pk, sk, seed);
    char *derived = cm_b64(pk, sizeof pk);
    cm_setup_check(derived && strcmp(derived, cb.pubkey) == 0,
                   "the signing seed's public key is the one the vectors pin");
    free(derived);

    /* The envelope this case is about, named by the key it binds. */
    digest = cm_envelope_digest(envelope);
    cJSON *ours_kd = cJSON_GetObjectItemCaseSensitive(ours, "license_key_digest");
    cJSON *theirs_kd = cJSON_GetObjectItemCaseSensitive(theirs, "license_key_digest");
    cJSON *which = NULL;
    if (digest && cJSON_IsString(ours_kd) && strcmp(digest, ours_kd->valuestring) == 0) which = ours;
    if (digest && cJSON_IsString(theirs_kd) && strcmp(digest, theirs_kd->valuestring) == 0) which = theirs;
    cm_setup_check(which != NULL, "the case's envelope is sealed from one of the claims templates");
    if (!which) goto done;

    /* This mock seals exactly as the vectors did: the template as it stands
     * reproduces the case's envelope byte for byte. Only then are the
     * additions below the ONLY difference from what every other SDK runs. */
    {
        cJSON *as_is = cJSON_Duplicate(which, 1);
        cJSON *again = as_is ? cm_seal(as_is, sk) : NULL;
        cJSON_Delete(as_is);
        cJSON *a_pl = cJSON_GetObjectItemCaseSensitive(again, "payload_b64");
        cJSON *a_sig = cJSON_GetObjectItemCaseSensitive(again, "signature");
        cJSON *v_pl = cJSON_GetObjectItemCaseSensitive(envelope, "payload_b64");
        cJSON *v_sig = cJSON_GetObjectItemCaseSensitive(envelope, "signature");
        cm_setup_check(cJSON_IsString(a_pl) && cJSON_IsString(v_pl) && cJSON_IsString(a_sig)
                           && cJSON_IsString(v_sig)
                           && strcmp(a_pl->valuestring, v_pl->valuestring) == 0
                           && strcmp(a_sig->valuestring, v_sig->valuestring) == 0,
                       "sealing the template reproduces the case's envelope byte for byte");
        cJSON_Delete(again);
    }

    dh = sawabona_test_device_hash(cb.product);
    if (!dh) { cm_setup_check(0, "this machine's device hash"); goto done; }

    /* A cache that WOULD answer: our own key's envelope, for this machine,
     * stamped now. Without it a refusal proves nothing about falling back —
     * a client with nothing cached refuses whatever it does with a cache. */
    {
        cJSON *cached_env = cm_seal_here(ours, sk, dh, NULL);
        cJSON *inner = cJSON_CreateObject();
        cJSON *lid = cJSON_GetObjectItemCaseSensitive(ours, "license_id");
        cJSON_AddStringToObject(inner, "token", "cached");
        cJSON_AddItemToObject(inner, "features",
                              cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(ours, "features"), 1));
        cJSON_AddStringToObject(inner, "expires_at", "");
        cJSON_AddObjectToObject(inner, "usage_deltas");
        cJSON_AddStringToObject(inner, "license_id", cJSON_IsString(lid) ? lid->valuestring : "");
        if (cached_env) cJSON_AddItemToObject(inner, "signed_entitlement", cached_env);
        cJSON_AddNumberToObject(inner, "cached_at", (double)time(NULL));
        char *data = cached_env ? cJSON_PrintUnformatted(inner) : NULL;
        cJSON_Delete(inner);
        int primed = data && sawabona_test_write_cache(cache_dir, cb.license_key, cb.product, data) == 0;
        free(data);
        cm_setup_check(primed, "a cache entry for the configured key was written");
        if (!primed) goto done;
    }

    /* The engine: down for the first /validate, so the suite can show the
     * cache answers; then the case's envelope, sealed for this machine and
     * this exchange. */
    {
        cJSON *live = cm_seal_here(which, sk, dh, CM_BINDING_CHALLENGE_ID);
        cJSON *resp = cJSON_CreateObject();
        cJSON_AddBoolToObject(resp, "valid", 1);
        cJSON_AddStringToObject(resp, "token", "fresh");
        cJSON_AddItemToObject(resp, "features",
                              cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(which, "features"), 1));
        cJSON_AddStringToObject(resp, "expires_at", "");
        if (live) cJSON_AddItemToObject(resp, "signed_entitlement", live);
        char *body = live ? cJSON_PrintUnformatted(resp) : NULL;
        cJSON_Delete(resp);
        if (!body) { cm_setup_check(0, "the engine's answer could be sealed"); goto done; }
        const int statuses[2] = {503, 200};
        const char *const bodies[2] = {"{\"message\":\"engine unavailable\"}", body};
        port = cm_start_script(CM_BINDING_CHALLENGE, 2, statuses, bodies);
        free(body);
        if (port < 0) cm_setup_check(0, "the mock engine started");
    }

done:
    sodium_memzero(sk, sizeof sk);
    free(digest);
    free(dh);
    cJSON_Delete(ours);
    cJSON_Delete(theirs);
    cJSON_Delete(vectors);
    return port;
}

const char *sawabona_conformance_binding_license_key(void) { return cb.license_key; }
const char *sawabona_conformance_binding_product(void) { return cb.product; }
const char *sawabona_conformance_binding_kid(void) { return cb.kid; }
const char *sawabona_conformance_binding_pubkey(void) { return cb.pubkey; }

void sawabona_conformance_binding_observe(int valid, int refused, const char *source,
                                          const char *features) {
    if (cb.observed >= 2) { cb.observed++; return; }
    cm_outcome *o = &cb.outcome[cb.observed++];
    o->seen = 1;
    o->valid = valid;
    o->refused = refused;
    snprintf(o->source, sizeof o->source, "%s", source ? source : "");
    snprintf(o->features, sizeof o->features, "%s", features ? features : "");
}

int sawabona_conformance_binding_finish(void) {
    int f = cb.setup_failures;
    char msg[1024];
    f += sawabona_conformance_check(cb.observed == 2, "the suite called validate twice");

    /* 1. The engine is down: the primed cache answers. */
    const cm_outcome *down = &cb.outcome[0];
    snprintf(msg, sizeof msg,
             "while the engine is down, the primed cache answers (source %s)",
             down->seen ? (down->source[0] ? down->source : "none") : "not called");
    f += sawabona_conformance_check(down->valid && strcmp(down->source, "cache_fallback") == 0, msg);

    /* 2. The engine answers with the case's envelope. */
    const cm_outcome *live = &cb.outcome[1];
    int reached = cm_validate_count && *cm_validate_count >= 2;
    f += sawabona_conformance_check(reached, "the engine's answer carrying the envelope was delivered");
    if (cb.expect_refused) {
        f += sawabona_conformance_check(live->refused,
                                        "an entitlement for another key is refused as an invalid licence");
        snprintf(msg, sizeof msg,
                 "nothing is served in its place, neither the envelope nor the good "
                 "cache (valid %d, source %s)",
                 live->valid, live->source[0] ? live->source : "none");
        f += sawabona_conformance_check(!live->valid && strcmp(live->source, "cache_fallback") != 0,
                                        msg);
    } else {
        snprintf(msg, sizeof msg, "our own key's entitlement is accepted online (source %s)",
                 live->source[0] ? live->source : "none");
        f += sawabona_conformance_check(live->valid && !live->refused
                                            && strcmp(live->source, "online") == 0, msg);
        snprintf(msg, sizeof msg, "with the signed features [%s] (got [%s])", cb.features,
                 live->features);
        f += sawabona_conformance_check(strcmp(live->features, cb.features) == 0, msg);
    }
    sawabona_conformance_stop();
    return f;
}

/* ---- The proof-version and refusal-code cases, read from the vectors ---- */

#define CM_REFUSALS_MAX 16

static struct {
    int loaded;
    char *proof_challenge;
    int proof_version_used;
    char *refusal_challenge;
    int refusal_count;
    int refusal_status[CM_REFUSALS_MAX];
    char *refusal_body[CM_REFUSALS_MAX];
    char *refusal_reason[CM_REFUSALS_MAX]; /* NULL: the engine sent none */
} cc;

void sawabona_conformance_cases_unload(void) {
    free(cc.proof_challenge);
    free(cc.refusal_challenge);
    for (int i = 0; i < cc.refusal_count; i++) {
        free(cc.refusal_body[i]);
        free(cc.refusal_reason[i]);
    }
    memset(&cc, 0, sizeof cc);
}

/* A FAIL line naming what the vectors lack, then -1. A case read from a file
 * that does not carry it must not quietly become a case with nothing in it. */
static int cm_cases_fail(cJSON *vectors, const char *what) {
    char msg[512];
    snprintf(msg, sizeof msg, "the vectors carry %s", what);
    sawabona_conformance_check(0, msg);
    cJSON_Delete(vectors);
    sawabona_conformance_cases_unload();
    return -1;
}

int sawabona_conformance_cases_load(void) {
    sawabona_conformance_cases_unload();
    char *where = NULL;
    char *raw = sawabona_conformance_vectors(&where);
    cJSON *vectors = raw ? cJSON_Parse(raw) : NULL;
    free(raw);
    if (!vectors) {
        char msg[4200];
        snprintf(msg, sizeof msg, "the shared vectors are readable JSON at %s",
                 where ? where : "?");
        sawabona_conformance_check(0, msg);
        return -1;
    }
    const cJSON *cases = cJSON_GetObjectItemCaseSensitive(vectors, "cases");

    const cJSON *proof =
        cJSON_GetObjectItemCaseSensitive(cases, SAWABONA_CONFORMANCE_PROOF_VERSION);
    const cJSON *challenge = cJSON_GetObjectItemCaseSensitive(proof, "challenge");
    const cJSON *used = cJSON_GetObjectItemCaseSensitive(
        cJSON_GetObjectItemCaseSensitive(proof, "expect"), "proof_version_used");
    if (!cJSON_IsObject(challenge) || !cJSON_IsNumber(used))
        return cm_cases_fail(vectors, SAWABONA_CONFORMANCE_PROOF_VERSION
                             " with its challenge and expect.proof_version_used");
    cc.proof_challenge = cJSON_PrintUnformatted(challenge);
    cc.proof_version_used = used->valueint;

    const cJSON *refusal =
        cJSON_GetObjectItemCaseSensitive(cases, SAWABONA_CONFORMANCE_REFUSAL_CODE);
    const cJSON *opening = cJSON_GetObjectItemCaseSensitive(refusal, "challenge");
    const cJSON *responses = cJSON_GetObjectItemCaseSensitive(refusal, "responses");
    if (!cJSON_IsObject(opening) || !cJSON_IsArray(responses)
        || cJSON_GetArraySize(responses) == 0)
        return cm_cases_fail(vectors, SAWABONA_CONFORMANCE_REFUSAL_CODE
                             " with its challenge and at least one response");
    if (cJSON_GetArraySize(responses) > CM_REFUSALS_MAX)
        return cm_cases_fail(vectors, "no more refusal responses than the mock holds");
    cc.refusal_challenge = cJSON_PrintUnformatted(opening);

    const cJSON *r;
    cJSON_ArrayForEach(r, responses) {
        const cJSON *status = cJSON_GetObjectItemCaseSensitive(r, "status");
        const cJSON *body = cJSON_GetObjectItemCaseSensitive(r, "body");
        const cJSON *expect = cJSON_GetObjectItemCaseSensitive(r, "expect");
        const cJSON *reason = cJSON_GetObjectItemCaseSensitive(expect, "reason");
        /* `reason` must be PRESENT: a string, or null for "the engine sent none".
         * A response with no verdict at all is a malformed vector. */
        if (!cJSON_IsNumber(status) || !cJSON_IsObject(body)
            || !(cJSON_IsString(reason) || cJSON_IsNull(reason)))
            return cm_cases_fail(vectors, "a status, a body and an expected reason "
                                 "(string or null) for every refusal response");
        int i = cc.refusal_count++;
        cc.refusal_status[i] = status->valueint;
        cc.refusal_body[i] = cJSON_PrintUnformatted(body);
        cc.refusal_reason[i] = cJSON_IsString(reason) ? strdup(reason->valuestring) : NULL;
    }

    cJSON_Delete(vectors);
    cc.loaded = 1;
    return 0;
}

const char *sawabona_conformance_proof_challenge(void) {
    return cc.proof_challenge ? cc.proof_challenge : "";
}

int sawabona_conformance_proof_version_used(void) { return cc.proof_version_used; }

const char *sawabona_conformance_refusal_challenge(void) {
    return cc.refusal_challenge ? cc.refusal_challenge : "";
}

int sawabona_conformance_refusal_count(void) { return cc.loaded ? cc.refusal_count : 0; }

int sawabona_conformance_refusal_status(int i) {
    return i >= 0 && i < cc.refusal_count ? cc.refusal_status[i] : 0;
}

const char *sawabona_conformance_refusal_body(int i) {
    return i >= 0 && i < cc.refusal_count ? cc.refusal_body[i] : "";
}

const char *sawabona_conformance_refusal_reason(int i) {
    return i >= 0 && i < cc.refusal_count ? cc.refusal_reason[i] : NULL;
}
