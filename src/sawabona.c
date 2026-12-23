/* C SDK implementation. See include/sawabona.h for the contract. */
#define _POSIX_C_SOURCE 200809L
#include "sawabona.h"
#include "sawabona_proof.h"

#include <cjson/cJSON.h>
#include <curl/curl.h>
#include <sodium.h>

#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <arpa/inet.h>
#include <netinet/in.h>

/* ---- small utilities ---------------------------------------------------- */

static char *xstrdup(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

static void set_err(char **err, const char *msg) {
    if (err) *err = xstrdup(msg);
}

static void set_errf(char **err, const char *fmt, ...) {
    if (!err) return;
    char buf[512];
    va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    *err = xstrdup(buf);
}

void sawabona_free_string(char *s) { free(s); }

/* Generate a random 128-bit idempotency key as 32 lowercase-hex chars + NUL
 * (buf must hold >= 33 bytes). Uses libsodium's CSPRNG (randombytes_buf) — the
 * lib is already linked and sodium_init() ran in sawabona_client_new, so no new
 * dependency is introduced. A stable key lets the server dedupe a retried usage
 * POST whose original response was lost after a server-side commit.
 * The value fits the wire contract's idempotency_key (string, 1..255). */
static void gen_idempotency_key(char *buf) {
    unsigned char raw[16];
    randombytes_buf(raw, sizeof raw);
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 16; i++) {
        buf[i * 2]     = hex[(raw[i] >> 4) & 0xf];
        buf[i * 2 + 1] = hex[raw[i] & 0xf];
    }
    buf[32] = '\0';
}

/* Growable byte buffer for curl responses. */
typedef struct { char *data; size_t len; } buf_t;

static size_t buf_write(void *ptr, size_t size, size_t nmemb, void *userdata) {
    size_t add = size * nmemb;
    buf_t *b = (buf_t *)userdata;
    char *p = realloc(b->data, b->len + add + 1);
    if (!p) return 0;
    b->data = p;
    memcpy(b->data + b->len, ptr, add);
    b->len += add;
    b->data[b->len] = '\0';
    return add;
}

/* ---- client ------------------------------------------------------------- */

struct sawabona_client {
    char *server_url;
    char *license_key;
    char *product_slug;
    char *cache_dir;
    char *device_hash;
    /* Compared against the envelope's signed license_key_digest. */
    char *license_key_digest;
    int   offline_grace_hours;
    int   retry_attempts;
    int   timeout_seconds;
    /* pinned Ed25519 trust anchors (owned deep copy) */
    char **trusted_kids; char **trusted_pubkeys; size_t trusted_keys_count;
    int   allow_unsigned_fallback;
    /* dev-only: serve an unsigned (non-verified) offline cache. Refused in
     * production; NEVER implied by allow_unsigned_fallback. */
    int   allow_insecure_offline_cache;
    /* production posture, resolved once at construction from
     * SAWABONA_ENVIRONMENT (see detect_production). */
    int   is_production;
    /* The accepted server_url is plain http on a loopback address — the
     * development mode. Every request then goes DIRECT: see http_post. */
    int   direct_only;
    /* last-validation state for has_feature() */
    char **features; size_t features_len;
    /* Set when this client refused its licence: a server denial, a cached
     * entitlement it would not serve, or sawabona_invalidate_cache(). While
     * set, the offline cache is not read at all — not by the validate
     * fallback, not by check_quota — so a file that could not be removed, or
     * one another process wrote after the refusal, cannot bring the licence
     * back. Only a successful online validation clears it. */
    int   cache_rejected;
    /* Set when a validation found neither the server nor a cache this client
     * would serve, and so dropped the features. Usage tracked in that state is
     * kept locally instead of being sent: the cached token is not this
     * client's to use until a validation succeeds again. Cleared by an online
     * success, an accepted cache fallback, and a refusal. */
    int   awaiting_revalidation;
    /* Why the cache files of the last refusal were not removed; NULL when
     * they were. Owned; see sawabona_cache_cleanup_error(). */
    char *cache_cleanup_error;
    /* The bearer token the last accepted validation returned — an online
     * success or a verified cache fallback. Owned. Usage and replay send
     * THIS, not whatever the token file holds: a validation the engine
     * granted is authenticated whether or not the cache could be written,
     * and a token file removed or rewritten underneath does not change what
     * this client was granted. Cleared with the features on a refusal. */
    char *bearer;
    /* Buffered events the engine refused for good during a replay
     * (reason "quota_exhausted"), as a JSON array; NULL when none.
     * sawabona_take_dropped_usage() hands them over. */
    cJSON *dropped_usage;
    /* resets_at of the last quota refusal track_usage returned; NULL when
     * none or the engine sent none. Owned; see sawabona_quota_resets_at(). */
    char *quota_resets_at;
};

/* Domain separator for license_key_digest_for(). A separator, and not a bare
 * sha256(key), so the value compared here is not the same string as the
 * key_hash the engine stores: the digest sits in an artifact the licence holder
 * keeps on disk and must not double as the stored credential hash. */
#define SAWABONA_LICENSE_KEY_BINDING_DOMAIN "sawabona-entitlement-key-binding:v1:"

/* The digest binding a signed entitlement to the licence key presented.
 *
 * Every other identity claim names something the holder can also read off
 * somebody else's envelope. The license_id a cached envelope was compared
 * against came out of the cache file beside it, and that file is written
 * locally — so an envelope lifted from another licence's cache, copied with its
 * license_id line, verified perfectly and was served. This digest is derived
 * from the key the client is CONFIGURED with, so a transplanted envelope names
 * a key the client does not hold.
 *
 * Every SDK computes the same string: lowercase hex SHA-256 over the domain
 * separator concatenated with the licence key. Caller owns the result (libc
 * free); NULL on failure. */
static char *license_key_digest_for(const char *license_key) {
    size_t dlen = strlen(SAWABONA_LICENSE_KEY_BINDING_DOMAIN);
    size_t klen = strlen(license_key);
    char *input = malloc(dlen + klen + 1);
    if (!input) return NULL;
    memcpy(input, SAWABONA_LICENSE_KEY_BINDING_DOMAIN, dlen);
    memcpy(input + dlen, license_key, klen + 1);
    char *hex = NULL, *e = NULL;
    int rc = sawabona_sha256_hex((const unsigned char *)input, dlen + klen, &hex, &e);
    free(input);
    if (rc != SAWABONA_OK) { sawabona_string_free(e); return NULL; }
    char *owned = xstrdup(hex);
    sawabona_string_free(hex);
    return owned;
}

static char *device_hash_for(const char *product_slug) {
    char host[256] = {0};
    if (gethostname(host, sizeof host - 1) != 0) strcpy(host, "unknown");
    char input[512];
    snprintf(input, sizeof input, "%s:%s", product_slug, host);
    char *hex = NULL, *e = NULL;
    if (sawabona_sha256_hex((const unsigned char *)input, strlen(input), &hex, &e) != SAWABONA_OK) {
        sawabona_string_free(e);
        return NULL;
    }
    /* hex is kernel-allocated (CString::into_raw). Copy into a C-SDK-owned
     * buffer so it can later be released with libc free; release the kernel
     * original with the kernel's own free fn to avoid cross-allocator UB. */
    char *owned = xstrdup(hex);
    sawabona_string_free(hex);
    return owned; /* caller owns; freed by libc free */
}

/* Production detection: SAWABONA_ENVIRONMENT, trimmed and matched
 * case-insensitively against production / prod / staging; empty or unset is
 * not production. The one variable read, and the one reading of it: every
 * development opt-in is refused when it says production. Returns 1 for
 * production, 0 otherwise. */
static int detect_production(void) {
    const char *env = getenv("SAWABONA_ENVIRONMENT");
    if (!env) return 0;
    while (*env == ' ' || *env == '\t' || *env == '\n' || *env == '\r') env++;
    size_t n = strlen(env);
    while (n && (env[n - 1] == ' ' || env[n - 1] == '\t' ||
                 env[n - 1] == '\n' || env[n - 1] == '\r')) n--;
    static const char *const names[] = { "production", "prod", "staging" };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        if (strlen(names[i]) == n && strncasecmp(env, names[i], n) == 0) return 1;
    }
    return 0;
}

/* The hosted engine's embedded trust anchors (sawabona.h). */
static const char *const HOSTED_KIDS[] = { SAWABONA_HOSTED_KID };
static const char *const HOSTED_PUBKEYS[] = { SAWABONA_HOSTED_PUBLIC_KEY_B64 };
#define HOSTED_KEYS_COUNT (sizeof HOSTED_KIDS / sizeof HOSTED_KIDS[0])

/* ---- libcurl global initialisation --------------------------------------
 *
 * libcurl requires curl_global_init() before ANY other libcurl call, and it is
 * not thread-safe, so it runs exactly once under pthread_once — concurrent
 * first callers would otherwise race (the implicit lazy init inside
 * curl_easy_init is undefined behaviour under concurrency).
 *
 * It lives HERE, above check_server_url, because that function calls curl_url()
 * — and it runs during sawabona_client_new, before any request. The guard used
 * to sit beside http_post, so the first libcurl call a program made was a URL
 * parse on an uninitialised library. Two threads constructing their first
 * client at the same moment were outside the contract with nothing to say so.
 *
 * The result is kept rather than discarded: initialisation can fail (out of
 * memory, a backend that will not start), and a caller told nothing then meets
 * it later as an unexplained transport error. */
static pthread_once_t curl_once = PTHREAD_ONCE_INIT;
static CURLcode curl_init_result = CURLE_OK;
static void curl_global_init_once(void) {
    curl_init_result = curl_global_init(CURL_GLOBAL_DEFAULT);
}

/* Run the initialisation once and report it. 0 on success, -1 with *err set. */
static int ensure_curl_ready(char **err) {
    pthread_once(&curl_once, curl_global_init_once);
    if (curl_init_result != CURLE_OK) {
        set_errf(err, "libcurl could not be initialised: %s",
                 curl_easy_strerror(curl_init_result));
        return -1;
    }
    return 0;
}

/* True for the machine itself: the literal name "localhost", the whole 127/8
 * block, and ::1.
 *
 * `host` is what libcurl's own URL parser produced; an IPv6 literal arrives
 * WITH its brackets, which inet_pton does not accept, so they come off first.
 * A NAME is loopback only when it is "localhost": looking a name up would make
 * the policy depend on what a resolver answers, which the owner of the zone
 * chooses and can change between this check and the connection. */
static int is_loopback_host(const char *host) {
    if (!host || !host[0]) return 0;

    char bare[256];
    size_t len = strlen(host);
    if (len >= 2 && host[0] == '[' && host[len - 1] == ']') {
        if (len - 2 >= sizeof bare) return 0;
        memcpy(bare, host + 1, len - 2);
        bare[len - 2] = '\0';
        host = bare;
    }

    if (strcasecmp(host, "localhost") == 0) return 1;

    struct in6_addr v6;
    if (inet_pton(AF_INET6, host, &v6) == 1)
        return IN6_IS_ADDR_LOOPBACK(&v6) ? 1 : 0;

    struct in_addr v4;
    if (inet_pton(AF_INET, host, &v4) == 1)
        return (ntohl(v4.s_addr) >> 24) == 127 ? 1 : 0;

    return 0;  /* a name that is not "localhost" */
}

/* Refuse a server URL the licence key must not be sent to.
 *
 * The key travels in the body of every challenge and validate, so the transport
 * is what keeps it secret — and http:// keeps nothing. It was accepted silently,
 * which also meant a client could be pointed at a plain HTTP proxy and never
 * notice it had stopped verifying anything.
 *
 * https:// is the only scheme accepted. allow_insecure_http is a
 * development-only opt-in, it reaches loopback addresses only, and it is
 * refused whenever the environment says production or staging.
 *
 * **The URL is parsed by libcurl, which is what will fetch it.** It used to be
 * split on "://", then on "/?#", then on ':' — and what that finds is not always
 * what libcurl connects to. `http://evil.example@127.0.0.1/` and
 * `http://127.0.0.1@evil.example/` differ by one character and by which host
 * receives the licence key; a hand-written split reads the wrong half of at
 * least one of them. Asking the parser removes the question.
 *
 * **A URL carrying user information is refused outright**, whatever its scheme:
 * it is the shape above, and credentials in a URL reach logs and proxies
 * besides. Nothing here needs them — the licence key is the credential and it
 * travels in the body.
 *
 * On success *out is set to a newly allocated canonical URL with any trailing
 * '/' removed (caller owns it, libc free), and *hosted to 1 when the parser's
 * host is SAWABONA_HOSTED_HOST (exact, case-insensitive). Returns 0, or -1
 * with *err set. */
static int check_server_url(const char *raw, int allow_insecure_http,
                            int is_production, char **out, int *hosted, char **err) {
    *out = NULL;
    *hosted = 0;
    if (!raw || !raw[0]) {
        set_err(err, "server_url is required");
        return -1;
    }

    /* Before the first libcurl call of the process — curl_url() below is one,
     * and on this path it is usually the first one made. */
    if (ensure_curl_ready(err) != 0) return -1;

    CURLU *u = curl_url();
    if (!u) { set_err(err, "out of memory"); return -1; }

    char *scheme = NULL, *host = NULL, *user = NULL, *password = NULL, *full = NULL;
    int rc = -1;

    /* No CURLU_DEFAULT_SCHEME: a bare host must be refused, not guessed at. */
    if (curl_url_set(u, CURLUPART_URL, raw, 0) != CURLUE_OK) {
        set_errf(err, "server_url must be an absolute URL with a scheme and a host, got %s", raw);
        goto done;
    }
    if (curl_url_get(u, CURLUPART_SCHEME, &scheme, 0) != CURLUE_OK || !scheme ||
        curl_url_get(u, CURLUPART_HOST, &host, 0) != CURLUE_OK || !host || !host[0]) {
        set_errf(err, "server_url must be an absolute URL with a scheme and a host, got %s", raw);
        goto done;
    }

    if (curl_url_get(u, CURLUPART_USER, &user, 0) == CURLUE_OK ||
        curl_url_get(u, CURLUPART_PASSWORD, &password, 0) == CURLUE_OK) {
        set_errf(err,
                 "server_url must not carry user information, and %s does. The part "
                 "before '@' is the host to a reader and credentials to a parser, so a "
                 "URL written that way reaches a different engine than it appears to — "
                 "and credentials in a URL travel into logs and proxies besides.", raw);
        goto done;
    }

    if (curl_url_get(u, CURLUPART_URL, &full, 0) != CURLUE_OK || !full) {
        set_err(err, "out of memory");
        goto done;
    }

    if (strcasecmp(scheme, "https") != 0) {
        if (strcasecmp(scheme, "http") != 0) {
            set_errf(err, "server_url scheme must be https, got %s — the licence key "
                          "travels in the request body and only TLS keeps it secret", scheme);
            goto done;
        }
        if (!allow_insecure_http) {
            set_errf(err, "server_url must use https, got %s. The licence key travels in "
                          "the request body, so plain HTTP hands it to anyone on the path. "
                          "For a local engine during development set allow_insecure_http=1",
                     full);
            goto done;
        }
        if (is_production) {
            set_err(err, "allow_insecure_http is a development-only option and is refused "
                         "when SAWABONA_ENVIRONMENT is production, prod or staging");
            goto done;
        }
        if (!is_loopback_host(host)) {
            set_errf(err, "allow_insecure_http reaches loopback addresses only, not %s — "
                          "anywhere else the licence key crosses a network in the clear. A "
                          "name other than `localhost` is refused whatever it resolves to: "
                          "the policy must not depend on an answer somebody else controls.",
                     host);
            goto done;
        }
    }

    *out = xstrdup(full);
    if (!*out) { set_err(err, "out of memory"); goto done; }
    *hosted = strcasecmp(host, SAWABONA_HOSTED_HOST) == 0 ? 1 : 0;
    size_t n = strlen(*out);
    while (n && (*out)[n - 1] == '/') { (*out)[n - 1] = '\0'; n--; }
    rc = 0;

done:
    curl_free(scheme); curl_free(host); curl_free(user);
    curl_free(password); curl_free(full);
    curl_url_cleanup(u);
    return rc;
}

sawabona_client *sawabona_client_new(const sawabona_config *cfg, char **err) {
    if (!cfg ||
        !cfg->server_url   || !cfg->server_url[0] ||
        !cfg->license_key  || !cfg->license_key[0] ||
        !cfg->product_slug || !cfg->product_slug[0]) {
        set_err(err, "server_url, license_key and product_slug are required");
        return NULL;
    }
    if (sodium_init() < 0) { set_err(err, "libsodium init failed"); return NULL; }
    sawabona_client *c = calloc(1, sizeof *c);
    if (!c) { set_err(err, "out of memory"); return NULL; }

    /* strip a single trailing '/' from server_url */
    c->server_url = xstrdup(cfg->server_url);
    c->license_key = xstrdup(cfg->license_key);
    c->product_slug = xstrdup(cfg->product_slug);
    if (!c->server_url || !c->license_key || !c->product_slug) {
        set_err(err, "out of memory");
        sawabona_client_free(c);
        return NULL;
    }
    /* Checked BEFORE anything else is derived: the licence key must not belong
     * to a client that would send it over a transport that does not protect it.
     * What is kept is libcurl's own canonical URL, so the address requests are
     * built on is the one the parser accepted — not the string as typed. */
    c->is_production = detect_production();
    char *checked_url = NULL;
    int hosted = 0;
    if (check_server_url(c->server_url, cfg->allow_insecure_http ? 1 : 0,
                         c->is_production, &checked_url, &hosted, err) != 0) {
        sawabona_client_free(c);
        return NULL;
    }
    free(c->server_url);
    c->server_url = checked_url;
    /* The insecure mode is "this machine only", and a system proxy quietly
     * undoes that. Recorded here, from the URL the parser accepted, so
     * http_post does not have to re-read it. */
    c->direct_only = strncasecmp(c->server_url, "http://", 7) == 0 ? 1 : 0;
    c->offline_grace_hours = cfg->offline_grace_hours > 0 ? cfg->offline_grace_hours : 72;
    c->retry_attempts = cfg->retry_attempts > 0 ? cfg->retry_attempts : 3;
    c->timeout_seconds = cfg->timeout_seconds > 0 ? cfg->timeout_seconds : 10;

    if (cfg->cache_dir) {
        c->cache_dir = xstrdup(cfg->cache_dir);
    } else {
        const char *home = getenv("HOME");
        char path[1024];
        snprintf(path, sizeof path, "%s/.sawabona_license_cache", home ? home : ".");
        c->cache_dir = xstrdup(path);
    }
    if (!c->cache_dir) { set_err(err, "out of memory"); sawabona_client_free(c); return NULL; }

    c->device_hash = device_hash_for(c->product_slug);
    if (!c->device_hash) { set_err(err, "device hash derivation failed"); sawabona_client_free(c); return NULL; }

    c->license_key_digest = license_key_digest_for(c->license_key);
    if (!c->license_key_digest) {
        set_err(err, "licence-key digest derivation failed");
        sawabona_client_free(c);
        return NULL;
    }

    /* Development opt-ins. require_signed = -1 is the older spelling of
     * allow_unsigned_fallback and means the same thing. Each is refused in
     * production: an unsigned answer, or an unsigned offline cache, is what a
     * user intercepting their own machine's traffic can write. */
    c->allow_unsigned_fallback = (cfg->allow_unsigned_fallback || cfg->require_signed < 0) ? 1 : 0;
    c->allow_insecure_offline_cache = cfg->allow_insecure_offline_cache ? 1 : 0;
    if (c->allow_unsigned_fallback && c->is_production) {
        set_err(err,
                "allow_unsigned_fallback (or require_signed = -1) is a development-only "
                "option and is refused when SAWABONA_ENVIRONMENT is production, prod or "
                "staging.");
        sawabona_client_free(c);
        return NULL;
    }
    if (c->allow_insecure_offline_cache && c->is_production) {
        set_err(err,
                "allow_insecure_offline_cache is a development-only option and is "
                "refused when SAWABONA_ENVIRONMENT is production, prod or staging — an "
                "unsigned offline cache is forgeable. Pin an Ed25519 key so offline "
                "tokens are signature-verified.");
        sawabona_client_free(c);
        return NULL;
    }

    /* Trust anchors: the caller's pins, deep-copied so the caller's arrays need
     * not outlive the client, then the hosted engine's embedded keys when the
     * host is the hosted engine. Pins come first: verify_entitlement takes the
     * first key under a kid, so a pin under the hosted kid is the one used. */
    size_t pinned = (cfg->trusted_kids && cfg->trusted_pubkeys_b64) ? cfg->trusted_keys_count : 0;
    size_t total = pinned + (hosted ? HOSTED_KEYS_COUNT : 0);
    if (total > 0) {
        c->trusted_kids = calloc(total, sizeof(char *));
        c->trusted_pubkeys = calloc(total, sizeof(char *));
        if (!c->trusted_kids || !c->trusted_pubkeys) { set_err(err, "out of memory"); sawabona_client_free(c); return NULL; }
        c->trusted_keys_count = total;
        for (size_t i = 0; i < pinned; i++) {
            c->trusted_kids[i] = xstrdup(cfg->trusted_kids[i]);
            c->trusted_pubkeys[i] = xstrdup(cfg->trusted_pubkeys_b64[i]);
        }
        for (size_t i = pinned; i < total; i++) {
            c->trusted_kids[i] = xstrdup(HOSTED_KIDS[i - pinned]);
            c->trusted_pubkeys[i] = xstrdup(HOSTED_PUBKEYS[i - pinned]);
        }
        for (size_t i = 0; i < total; i++) {
            if (!c->trusted_kids[i] || !c->trusted_pubkeys[i]) {
                set_err(err, "out of memory"); sawabona_client_free(c); return NULL;
            }
        }
    }

    /* Strict by default, everywhere: without a trust anchor not one answer
     * could be verified, and an unsigned answer is refused. Building such a
     * client would only defer the refusal to the first validation. */
    if (c->trusted_keys_count == 0 && !c->allow_unsigned_fallback) {
        set_errf(err,
                 "no trust anchor for %s: the client could not verify a single answer, "
                 "and unsigned answers are refused. Pin the engine's Ed25519 public key "
                 "(trusted_kids / trusted_pubkeys_b64 / trusted_keys_count) — a "
                 "self-hosted engine publishes it at GET /api/v1/catalog/public-key; "
                 "embed it in the build, never fetch it at run time — or, during "
                 "development only, set allow_unsigned_fallback = 1.",
                 c->server_url);
        sawabona_client_free(c);
        return NULL;
    }
    return c;
}

static void free_features(char **f, size_t n) {
    for (size_t i = 0; i < n; i++) free(f[i]);
    free(f);
}

int sawabona_client_trusts_kid(const sawabona_client *c, const char *kid) {
    if (!c || !kid) return 0;
    for (size_t i = 0; i < c->trusted_keys_count; i++) {
        if (c->trusted_kids[i] && strcmp(c->trusted_kids[i], kid) == 0) return 1;
    }
    return 0;
}

void sawabona_client_free(sawabona_client *c) {
    if (!c) return;
    free(c->server_url); free(c->license_key); free(c->product_slug);
    free(c->cache_dir); free(c->device_hash);
    free(c->license_key_digest);
    free_features(c->trusted_kids, c->trusted_keys_count);
    free_features(c->trusted_pubkeys, c->trusted_keys_count);
    free_features(c->features, c->features_len);
    free(c->cache_cleanup_error);
    free(c->bearer);
    cJSON_Delete(c->dropped_usage);
    free(c->quota_resets_at);
    free(c);
}

/* ---- HTTP --------------------------------------------------------------- */

/* POST `body` (may be NULL) to `url`. On success returns SAWABONA_SDK_OK and
 * sets *status (HTTP code) + *resp (malloc'd body, caller frees). A transport
 * failure (could-not-reach) returns SAWABONA_SDK_ERR with *status == 0. */
static int http_post(sawabona_client *c, const char *url, const char *body,
                     const char *bearer, long *status, char **resp, char **err) {
    /* Kept even though sawabona_client_new has already done it: pthread_once
     * makes a second call free, and it is the guarantee for any path that
     * reaches a request without having gone through construction. */
    if (ensure_curl_ready(err) != 0) return SAWABONA_SDK_ERR;
    CURL *h = curl_easy_init();
    if (!h) { set_err(err, "curl init failed"); return SAWABONA_SDK_ERR; }

    buf_t b = {0};
    struct curl_slist *hdrs = NULL;
    hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
    if (bearer) {
        /* JWTs can exceed any fixed buffer; size the header from the token. */
        size_t alen = strlen("Authorization: Bearer ") + strlen(bearer) + 1;
        char *auth = malloc(alen);
        if (!auth) {
            set_err(err, "out of memory");
            curl_slist_free_all(hdrs);
            curl_easy_cleanup(h);
            return SAWABONA_SDK_ERR;
        }
        snprintf(auth, alen, "Authorization: Bearer %s", bearer);
        hdrs = curl_slist_append(hdrs, auth);
        free(auth);
    }

    curl_easy_setopt(h, CURLOPT_URL, url);
    curl_easy_setopt(h, CURLOPT_POST, 1L);
    curl_easy_setopt(h, CURLOPT_POSTFIELDS, body ? body : "");
    curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, buf_write);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, &b);
    curl_easy_setopt(h, CURLOPT_TIMEOUT, (long)c->timeout_seconds);
    curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
    /* Said rather than relied on. libcurl does not follow redirects unless
     * asked, and this must never start: every request here carries the licence
     * key — in the body of the challenge and the validate, in the Authorization
     * header of the usage call — and 307/308 re-send the body to wherever they
     * point. Following one would hand the key to a host that passed none of the
     * checks in check_server_url, a plain-HTTP one included. */
    curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 0L);
    /* No proxy in the development loopback mode.
     *
     * The mode says "this machine only" and a system proxy quietly undoes it:
     * with http_proxy set, libcurl sends `GET http://127.0.0.1:9/x` to the
     * proxy — measured, not assumed — so the licence key leaves for whatever
     * host the proxy runs on. The address being local says nothing about the
     * route taken to it, and libcurl has no automatic loopback bypass.
     *
     * CURLOPT_NOPROXY with "*" rather than CURLOPT_PROXY with "": it is the
     * documented way to say "never proxy", and it also overrides the
     * environment, which CURLOPT_PROXY alone does not for every scheme.
     *
     * Only the insecure path is affected. An https deployment behind a
     * corporate proxy is a normal thing to be, and TLS is what protects the key
     * there; taking the proxy away would break it for no gain. */
    if (c->direct_only) {
        curl_easy_setopt(h, CURLOPT_NOPROXY, "*");
    }

    CURLcode rc = curl_easy_perform(h);
    int ret = SAWABONA_SDK_OK;
    if (rc != CURLE_OK) {
        *status = 0;
        set_errf(err, "transport error: %s", curl_easy_strerror(rc));
        ret = SAWABONA_SDK_ERR;
        free(b.data);
    } else {
        curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, status);
        *resp = b.data ? b.data : xstrdup("");
    }
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(h);
    return ret;
}

/* ---- base64url / JWT ---------------------------------------------------- */

/* The alphabet a wire field is written in. The engine writes an envelope's
 * payload and signature, and a pinned public key, in standard Base64 with
 * padding; a JWT's segments are URL-safe without padding. */
typedef enum { B64_STANDARD, B64_URL_NOPAD } b64_variant;

/* Decode one field, strictly: a character outside the alphabet, padding
 * anywhere but the end, a truncated group or trailing bytes refuse the whole
 * input. libsodium does the checking. The hand-rolled loop this replaces
 * shifted a signed int left for every character and never discarded the bits
 * it had consumed, which overflowed on the seventh character — undefined
 * behaviour, inside signature verification — and silently skipped any byte it
 * did not recognise. Returns a malloc'd buffer (caller frees) or NULL. */
static unsigned char *b64_decode(const char *in, size_t len, b64_variant variant, size_t *out_len) {
    size_t cap = len / 4 * 3 + 3;
    unsigned char *out = malloc(cap);
    if (!out) return NULL;
    size_t got = 0; const char *end = NULL;
    int sodium_variant = variant == B64_STANDARD ? sodium_base64_VARIANT_ORIGINAL
                                                 : sodium_base64_VARIANT_URLSAFE_NO_PADDING;
    if (sodium_base642bin(out, cap, in, len, NULL, &got, &end, sodium_variant) != 0 ||
        end != in + len) {
        free(out);
        return NULL;
    }
    *out_len = got;
    return out;
}

/* Decode the JWT payload (no signature check; server already signed) and pull
 * features[], plan, plan_name. Caller frees the returned cJSON. */
static cJSON *jwt_payload(const char *token) {
    const char *d1 = strchr(token, '.');
    if (!d1) return NULL;
    const char *d2 = strchr(d1 + 1, '.');
    if (!d2) return NULL;
    size_t plen = (size_t)(d2 - (d1 + 1));
    size_t outn = 0;
    unsigned char *raw = b64_decode(d1 + 1, plen, B64_URL_NOPAD, &outn);
    if (!raw) return NULL;
    char *json = malloc(outn + 1);
    if (!json) { free(raw); return NULL; }
    memcpy(json, raw, outn); json[outn] = '\0'; free(raw);
    cJSON *claims = cJSON_Parse(json);
    free(json);
    return claims;
}

/* Clock skew tolerated on an unsigned cached JWT's own exp/nbf. */
#define JWT_CLOCK_LEEWAY_SECONDS 60

/* Is the cached JWT usable now by its OWN exp/nbf claims? Defence in depth for
 * the dev-only unsigned offline cache, where no signature was checked: an exp
 * past (beyond leeway) or an nbf in the future (beyond leeway) fails, an absent
 * claim passes. FAILS CLOSED on a token whose payload is not a JSON object.
 * Mirrors sawabona-sdk-go jwtCacheTemporallyValid. */
static int jwt_temporally_valid(const char *token, long long now) {
    cJSON *claims = jwt_payload(token);
    if (!cJSON_IsObject(claims)) { cJSON_Delete(claims); return 0; }
    int ok = 1;
    cJSON *exp = cJSON_GetObjectItemCaseSensitive(claims, "exp");
    cJSON *nbf = cJSON_GetObjectItemCaseSensitive(claims, "nbf");
    if (cJSON_IsNumber(exp) && (double)now > exp->valuedouble + JWT_CLOCK_LEEWAY_SECONDS) ok = 0;
    if (cJSON_IsNumber(nbf) && (double)now + JWT_CLOCK_LEEWAY_SECONDS < nbf->valuedouble) ok = 0;
    cJSON_Delete(claims);
    return ok;
}

/* ---- signed entitlement (Ed25519 verify via libsodium) ------------------ */

/* Verify a signed-entitlement envelope (cJSON object) against pinned keys.
 * Returns the verified claims cJSON (caller frees) or NULL on ANY failure
 * (err set). Mirrors the engine reference verifier: signature over the exact
 * payload bytes, then the signed kid/schema/token_type must match the
 * envelope, then the nbf/exp window is enforced. The pinned public key the
 * client cannot substitute is the trust anchor — TLS is not enough when the
 * adversary is the client operator. */
static cJSON *verify_entitlement(cJSON *env, char *const *kids,
                                 char *const *pubkeys_b64, size_t nkeys,
                                 long long now_unix, char **err) {
    if (!cJSON_IsObject(env)) { set_err(err, "entitlement envelope is not an object"); return NULL; }
    cJSON *jsv = cJSON_GetObjectItemCaseSensitive(env, "schema_version");
    if (!cJSON_IsNumber(jsv) || (int)jsv->valuedouble != 1) {
        set_err(err, "unsupported entitlement schema_version"); return NULL;
    }
    cJSON *jkid = cJSON_GetObjectItemCaseSensitive(env, "kid");
    if (!cJSON_IsString(jkid)) { set_err(err, "entitlement missing kid"); return NULL; }
    const char *kid = jkid->valuestring;

    const char *pubkey_b64 = NULL;
    for (size_t i = 0; i < nkeys; i++) {
        if (kids[i] && strcmp(kids[i], kid) == 0) { pubkey_b64 = pubkeys_b64[i]; break; }
    }
    if (!pubkey_b64) { set_errf(err, "no pinned public key for kid %s", kid); return NULL; }

    cJSON *jpl = cJSON_GetObjectItemCaseSensitive(env, "payload_b64");
    cJSON *jsig = cJSON_GetObjectItemCaseSensitive(env, "signature");
    if (!cJSON_IsString(jpl) || !cJSON_IsString(jsig)) { set_err(err, "malformed entitlement envelope"); return NULL; }

    size_t pk_len = 0, pl_len = 0, sig_len = 0;
    unsigned char *pk = b64_decode(pubkey_b64, strlen(pubkey_b64), B64_STANDARD, &pk_len);
    unsigned char *pl = b64_decode(jpl->valuestring, strlen(jpl->valuestring), B64_STANDARD, &pl_len);
    unsigned char *sig = b64_decode(jsig->valuestring, strlen(jsig->valuestring), B64_STANDARD, &sig_len);
    cJSON *claims = NULL;

    if (!pk || !pl || !sig || pk_len != crypto_sign_ed25519_PUBLICKEYBYTES || sig_len != crypto_sign_BYTES) {
        set_err(err, "malformed entitlement envelope bytes");
        goto done;
    }
    if (crypto_sign_verify_detached(sig, pl, pl_len, pk) != 0) {
        set_err(err, "entitlement signature verification failed");
        goto done;
    }

    char *pljson = malloc(pl_len + 1);
    if (!pljson) { set_err(err, "out of memory"); goto done; }
    memcpy(pljson, pl, pl_len); pljson[pl_len] = '\0';
    cJSON *p = cJSON_Parse(pljson); free(pljson);
    if (!cJSON_IsObject(p)) { set_err(err, "entitlement payload is not an object"); cJSON_Delete(p); goto done; }

    /* signed copies are authoritative — reject a swapped envelope */
    cJSON *psv = cJSON_GetObjectItemCaseSensitive(p, "schema_version");
    cJSON *pkid = cJSON_GetObjectItemCaseSensitive(p, "kid");
    cJSON *ptt = cJSON_GetObjectItemCaseSensitive(p, "token_type");
    if (!cJSON_IsNumber(psv) || (int)psv->valuedouble != 1) { set_err(err, "entitlement schema_version mismatch"); cJSON_Delete(p); goto done; }
    if (!cJSON_IsString(pkid) || strcmp(pkid->valuestring, kid) != 0) { set_err(err, "entitlement kid mismatch"); cJSON_Delete(p); goto done; }
    if (!cJSON_IsString(ptt) || strcmp(ptt->valuestring, "entitlement_v1") != 0) { set_err(err, "unexpected entitlement token_type"); cJSON_Delete(p); goto done; }

    cJSON *jnbf = cJSON_GetObjectItemCaseSensitive(p, "nbf");
    cJSON *jexp = cJSON_GetObjectItemCaseSensitive(p, "exp");
    long long nbf = cJSON_IsNumber(jnbf) ? (long long)jnbf->valuedouble : 0;
    long long exp = cJSON_IsNumber(jexp) ? (long long)jexp->valuedouble : 0;
    if (now_unix < nbf) { set_err(err, "entitlement not yet valid"); cJSON_Delete(p); goto done; }
    if (now_unix >= exp) { set_err(err, "entitlement expired"); cJSON_Delete(p); goto done; }

    claims = p; /* success — caller owns */
done:
    free(pk); free(pl); free(sig);
    return claims;
}

int sawabona_verify_entitlement(const char *envelope_json, const char *const *kids,
                                const char *const *pubkeys_b64, size_t nkeys,
                                long long now_unix, char **out_claims_json, char **err) {
    if (out_claims_json) *out_claims_json = NULL;
    if (sodium_init() < 0) { set_err(err, "libsodium init failed"); return SAWABONA_SDK_ERR; }
    cJSON *env = cJSON_Parse(envelope_json);
    if (!env) { set_err(err, "invalid entitlement envelope JSON"); return SAWABONA_SDK_ERR_INVALID; }
    cJSON *claims = verify_entitlement(env, (char *const *)kids, (char *const *)pubkeys_b64,
                                       nkeys, now_unix, err);
    cJSON_Delete(env);
    if (!claims) return SAWABONA_SDK_ERR_INVALID;
    if (out_claims_json) {
        char *s = cJSON_PrintUnformatted(claims); /* malloc'd; free with sawabona_free_string */
        *out_claims_json = s;
    }
    cJSON_Delete(claims);
    return SAWABONA_SDK_OK;
}

/* ---- offline licence token (no network, no client) ---------------------- */

/* The same checks, in the same order and with the same seven codes, as the
 * Rust SDK's verify_offline_token and the Python SDK's; all three are held to
 * sawabona/docs/security/offline_token_kat.json.
 *
 * The envelope and the signed payload are read by a strict RFC 8259 parser of
 * their own rather than by cJSON, which cannot give the same answers: it
 * accepts "01" and "+1", keeps no difference between 1 and 1.0, cuts a string
 * at an escaped NUL, does not check UTF-8, fails a whole document on one lone
 * surrogate, and keeps both copies of a repeated key. The parser validates the
 * whole document and keeps only the top-level members, each string decoded
 * with its length.
 *
 * Anywhere in either document, at any depth, a key written twice in one
 * object and an escaped lone surrogate are unreadable: a parser that keeps
 * the last copy, or replaces the surrogate, would read a different token from
 * the one another SDK reads. */

#define OFFLINE_MAX_DEPTH 128

enum { OJ_STR, OJ_INT, OJ_NUM, OJ_BOOL, OJ_NULL, OJ_OBJ, OJ_ARR };

/* A decoded string. It may hold NUL bytes. */
typedef struct { char *s; size_t n; } offline_str;

typedef struct {
    offline_str key;
    int kind;
    offline_str str;                 /* OJ_STR */
    int is_one, nonneg;              /* OJ_INT */
    long long ival;                  /* OJ_INT: its value, when ival_fits */
    int ival_fits;
    const unsigned char *raw;        /* the value's text, for messages */
    size_t raw_len;
    offline_str *items;              /* OJ_ARR / OJ_OBJ: the string values, decoded */
    offline_str *keys;               /* OJ_OBJ: the key of each item */
    size_t nitems;
    int items_all_str;
} offline_member;

typedef struct {
    int is_object;
    offline_member *m;
    size_t n, cap;
} offline_doc;

typedef struct {
    const unsigned char *p, *end;
    int depth;
    const char *why;                 /* first defect found, static text */
} offline_scan;

static int offline_fail(offline_scan *s, const char *why) {
    if (!s->why) s->why = why;
    return -1;
}

static void offline_ws(offline_scan *s) {
    while (s->p < s->end && (*s->p == ' ' || *s->p == '\t' || *s->p == '\n' || *s->p == '\r')) s->p++;
}

static int offline_hexval(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Four hex digits at p (already known to be there and valid). */
static unsigned offline_hex4(const unsigned char *p) {
    unsigned v = 0;
    for (int i = 0; i < 4; i++) v = (v << 4) | (unsigned)offline_hexval(p[i]);
    return v;
}

/* One UTF-8 sequence starting at s->p (whose first byte is >= 0x80):
 * shortest form, no surrogate, nothing above U+10FFFF. */
static int offline_utf8(offline_scan *s) {
    const unsigned char *p = s->p;
    size_t left = (size_t)(s->end - p);
    unsigned char c = p[0];
    size_t n; unsigned cp, min;
    if (c >= 0xC2 && c <= 0xDF) { n = 2; cp = c & 0x1Fu; min = 0x80; }
    else if (c >= 0xE0 && c <= 0xEF) { n = 3; cp = c & 0x0Fu; min = 0x800; }
    else if (c >= 0xF0 && c <= 0xF4) { n = 4; cp = c & 0x07u; min = 0x10000; }
    else return offline_fail(s, "the text is not UTF-8");
    if (left < n) return offline_fail(s, "the text is not UTF-8");
    for (size_t i = 1; i < n; i++) {
        if ((p[i] & 0xC0u) != 0x80u) return offline_fail(s, "the text is not UTF-8");
        cp = (cp << 6) | (p[i] & 0x3Fu);
    }
    if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
        return offline_fail(s, "the text is not UTF-8");
    s->p += n;
    return 0;
}

/* Validate a string whose opening quote is at s->p. On success s->p is past
 * the closing quote and [*a, *b) is the text between the quotes. */
static int offline_scan_string(offline_scan *s, const unsigned char **a, const unsigned char **b) {
    s->p++;
    *a = s->p;
    while (s->p < s->end) {
        unsigned char c = *s->p;
        if (c == '"') { *b = s->p; s->p++; return 0; }
        if (c < 0x20) return offline_fail(s, "a string holds a control character");
        if (c >= 0x80) { if (offline_utf8(s) != 0) return -1; continue; }
        s->p++;
        if (c != '\\') continue;
        if (s->p >= s->end) break;
        c = *s->p++;
        if (c == 'u') {
            if (s->end - s->p < 4) return offline_fail(s, "a \\u escape is truncated");
            for (int i = 0; i < 4; i++)
                if (offline_hexval(s->p[i]) < 0) return offline_fail(s, "a \\u escape is not hexadecimal");
            unsigned cp = offline_hex4(s->p);
            s->p += 4;
            /* A surrogate escape must be a high one followed at once by an
             * escaped low one. */
            if (cp >= 0xDC00 && cp <= 0xDFFF) return offline_fail(s, "a string holds a lone surrogate");
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                if (s->end - s->p < 6 || s->p[0] != '\\' || s->p[1] != 'u')
                    return offline_fail(s, "a string holds a lone surrogate");
                for (int i = 2; i < 6; i++)
                    if (offline_hexval(s->p[i]) < 0) return offline_fail(s, "a \\u escape is not hexadecimal");
                unsigned lo = offline_hex4(s->p + 2);
                if (lo < 0xDC00 || lo > 0xDFFF) return offline_fail(s, "a string holds a lone surrogate");
                s->p += 6;
            }
        } else if (!c || !strchr("\"\\/bfnrt", c)) {
            return offline_fail(s, "a string holds an invalid escape");
        }
    }
    return offline_fail(s, "a string is not terminated");
}

static void offline_put_utf8(char *o, size_t *n, unsigned cp) {
    if (cp < 0x80) { o[(*n)++] = (char)cp; }
    else if (cp < 0x800) { o[(*n)++] = (char)(0xC0 | (cp >> 6)); o[(*n)++] = (char)(0x80 | (cp & 0x3F)); }
    else if (cp < 0x10000) {
        o[(*n)++] = (char)(0xE0 | (cp >> 12)); o[(*n)++] = (char)(0x80 | ((cp >> 6) & 0x3F));
        o[(*n)++] = (char)(0x80 | (cp & 0x3F));
    } else {
        o[(*n)++] = (char)(0xF0 | (cp >> 18)); o[(*n)++] = (char)(0x80 | ((cp >> 12) & 0x3F));
        o[(*n)++] = (char)(0x80 | ((cp >> 6) & 0x3F)); o[(*n)++] = (char)(0x80 | (cp & 0x3F));
    }
}

/* Decode the validated text [a, b) of a string. A decoded string is never
 * longer than its escaped text. */
static int offline_decode(const unsigned char *a, const unsigned char *b, offline_str *out) {
    out->n = 0;
    out->s = malloc((size_t)(b - a) + 1);
    if (!out->s) return -1;
    static const char from[] = "\"\\/bfnrt", to[] = "\"\\/\b\f\n\r\t";
    while (a < b) {
        if (*a != '\\') { out->s[out->n++] = (char)*a++; continue; }
        a++;
        if (*a != 'u') { out->s[out->n++] = to[strchr(from, *a) - from]; a++; continue; }
        unsigned cp = offline_hex4(a + 1);
        a += 5;
        if (cp >= 0xD800 && cp <= 0xDBFF) {  /* the scanner checked the pair */
            unsigned lo = offline_hex4(a + 2);
            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            a += 6;
        }
        offline_put_utf8(out->s, &out->n, cp);
    }
    out->s[out->n] = '\0';
    return 0;
}

static int offline_digits(offline_scan *s) {
    if (s->p >= s->end || *s->p < '0' || *s->p > '9') return offline_fail(s, "a number is malformed");
    while (s->p < s->end && *s->p >= '0' && *s->p <= '9') s->p++;
    return 0;
}

/* A number at s->p. When m is non-NULL, records whether it is an integer
 * literal, whether that integer is exactly 1, and whether it is not below 0. */
static int offline_scan_number(offline_scan *s, offline_member *m) {
    const unsigned char *start = s->p;
    int neg = 0, zero = 0, is_int = 1;
    if (*s->p == '-') { neg = 1; s->p++; }
    if (s->p < s->end && *s->p == '0') { zero = 1; s->p++; }
    else if (offline_digits(s) != 0) return -1;
    if (s->p < s->end && *s->p == '.') { s->p++; is_int = 0; if (offline_digits(s) != 0) return -1; }
    if (s->p < s->end && (*s->p == 'e' || *s->p == 'E')) {
        s->p++; is_int = 0;
        if (s->p < s->end && (*s->p == '+' || *s->p == '-')) s->p++;
        if (offline_digits(s) != 0) return -1;
    }
    if (m) {
        m->ival = 0; m->ival_fits = is_int;
        for (const unsigned char *d = start + neg; is_int && d < s->p; d++) {
            if (m->ival > (LLONG_MAX - 9) / 10) { m->ival_fits = 0; break; }
            m->ival = m->ival * 10 + (*d - '0');
        }
        if (neg) m->ival = -m->ival;
        m->kind = is_int ? OJ_INT : OJ_NUM;
        m->is_one = is_int && s->p - start == 1 && *start == '1';
        m->nonneg = is_int && (!neg || zero);
    }
    return 0;
}

static int offline_scan_value(offline_scan *s, offline_member *m);

static int offline_key_cmp(const void *x, const void *y) {
    const offline_str *a = x, *b = y;
    int c = memcmp(a->s, b->s, a->n < b->n ? a->n : b->n);
    return c ? c : (a->n > b->n) - (a->n < b->n);
}

/* 1 when no two of the n decoded keys are equal. Sorts a copy. */
static int offline_keys_unique(const offline_str *keys, size_t n, int *oom) {
    if (n < 2) return 1;
    offline_str *sorted = malloc(n * sizeof *sorted);
    if (!sorted) { *oom = 1; return 0; }
    memcpy(sorted, keys, n * sizeof *sorted);
    qsort(sorted, n, sizeof *sorted, offline_key_cmp);
    int unique = 1;
    for (size_t i = 1; i < n && unique; i++)
        unique = offline_key_cmp(&sorted[i - 1], &sorted[i]) != 0;
    free(sorted);
    return unique;
}

/* The decoded keys of one object, kept until it closes. */
typedef struct { offline_str *k; size_t n, cap; } offline_keys;

static int offline_keys_add(offline_keys *ks, const unsigned char *a, const unsigned char *b) {
    if (ks->n == ks->cap) {
        size_t cap = ks->cap ? ks->cap * 2 : 8;
        offline_str *k = realloc(ks->k, cap * sizeof *k);
        if (!k) return -1;
        ks->k = k; ks->cap = cap;
    }
    if (offline_decode(a, b, &ks->k[ks->n]) != 0) return -1;
    ks->n++;
    return 0;
}

static void offline_keys_free(offline_keys *ks) {
    for (size_t i = 0; i < ks->n; i++) free(ks->k[i].s);
    free(ks->k);
}

static int offline_scan_container_body(offline_scan *s, int object, offline_member *m,
                                       offline_keys *ks);

/* An object or an array at s->p, nested inside the top-level value. When m
 * is non-NULL (a top-level member's value), its string items are decoded into
 * m->items, and for an object each item's key into m->keys. An object whose
 * keys are not all different is refused. */
static int offline_scan_container(offline_scan *s, int object, offline_member *m) {
    offline_keys ks = {0};
    int rc = offline_scan_container_body(s, object, m, &ks);
    if (rc == 0 && object) {
        int oom = 0;
        if (!offline_keys_unique(ks.k, ks.n, &oom))
            rc = offline_fail(s, oom ? "out of memory" : "a key is written twice in one object");
    }
    offline_keys_free(&ks);
    return rc;
}

static int offline_scan_container_body(offline_scan *s, int object, offline_member *m,
                                       offline_keys *ks) {
    if (++s->depth > OFFLINE_MAX_DEPTH) return offline_fail(s, "nested too deeply");
    unsigned char close = object ? '}' : ']';
    s->p++;
    offline_ws(s);
    if (s->p < s->end && *s->p == close) { s->p++; s->depth--; return 0; }
    for (;;) {
        const unsigned char *a, *b, *ka = NULL, *kb = NULL;
        if (object) {
            if (s->p >= s->end || *s->p != '"') return offline_fail(s, "an object key is not a string");
            if (offline_scan_string(s, &a, &b) != 0) return -1;
            ka = a; kb = b;
            if (offline_keys_add(ks, a, b) != 0) return offline_fail(s, "out of memory");
            offline_ws(s);
            if (s->p >= s->end || *s->p != ':') return offline_fail(s, "a ':' is missing");
            s->p++;
            offline_ws(s);
        }
        if (m && s->p < s->end && *s->p == '"') {
            if (offline_scan_string(s, &a, &b) != 0) return -1;
            offline_str *items = realloc(m->items, (m->nitems + 1) * sizeof *items);
            if (!items) return offline_fail(s, "out of memory");
            m->items = items;
            memset(&m->items[m->nitems], 0, sizeof *items);
            if (object) {
                offline_str *keys = realloc(m->keys, (m->nitems + 1) * sizeof *keys);
                if (!keys) return offline_fail(s, "out of memory");
                m->keys = keys;
                memset(&m->keys[m->nitems], 0, sizeof *keys);
            }
            m->nitems++;
            if (offline_decode(a, b, &m->items[m->nitems - 1]) != 0 ||
                (object && offline_decode(ka, kb, &m->keys[m->nitems - 1]) != 0))
                return offline_fail(s, "out of memory");
        } else {
            if (m) m->items_all_str = 0;
            if (offline_scan_value(s, NULL) != 0) return -1;
        }
        offline_ws(s);
        if (s->p < s->end && *s->p == ',') { s->p++; offline_ws(s); continue; }
        if (s->p < s->end && *s->p == close) { s->p++; s->depth--; return 0; }
        return offline_fail(s, object ? "a ',' or '}' is missing" : "a ',' or ']' is missing");
    }
}

/* Any value at s->p. When m is non-NULL the value is a top-level member's,
 * and its kind, its text and (for a string or an array) its content are
 * recorded there. */
static int offline_scan_value(offline_scan *s, offline_member *m) {
    if (s->p >= s->end) return offline_fail(s, "a value is missing");
    const unsigned char *start = s->p;
    unsigned char c = *s->p;
    int rc;
    if (c == '{') {
        if (m) { m->kind = OJ_OBJ; m->items_all_str = 1; }
        rc = offline_scan_container(s, 1, m);
    }
    else if (c == '[') {
        if (m) { m->kind = OJ_ARR; m->items_all_str = 1; }
        rc = offline_scan_container(s, 0, m);
    } else if (c == '"') {
        const unsigned char *a, *b;
        rc = offline_scan_string(s, &a, &b);
        if (rc == 0 && m) {
            m->kind = OJ_STR;
            if (offline_decode(a, b, &m->str) != 0) rc = offline_fail(s, "out of memory");
        }
    } else if (c == '-' || (c >= '0' && c <= '9')) {
        rc = offline_scan_number(s, m);
    } else {
        static const char *const words[] = {"true", "false", "null"};
        size_t i = 0, n = 0;
        for (; i < 3; i++) {
            n = strlen(words[i]);
            if ((size_t)(s->end - s->p) >= n && memcmp(s->p, words[i], n) == 0) break;
        }
        if (i == 3) return offline_fail(s, "not JSON");
        s->p += n;
        if (m) m->kind = i < 2 ? OJ_BOOL : OJ_NULL;
        rc = 0;
    }
    if (m) { m->raw = start; m->raw_len = (size_t)(s->p - start); }
    return rc;
}

static void offline_doc_free(offline_doc *d) {
    for (size_t i = 0; i < d->n; i++) {
        offline_member *m = &d->m[i];
        free(m->key.s); free(m->str.s);
        for (size_t j = 0; j < m->nitems; j++) {
            free(m->items[j].s);
            if (m->keys) free(m->keys[j].s);
        }
        free(m->items); free(m->keys);
    }
    free(d->m);
    memset(d, 0, sizeof *d);
}

/* Parse `len` bytes as one strict JSON document, keeping the members of a
 * top-level object. Returns 0, or -1 with *why set (and nothing to free). */
static int offline_parse(const unsigned char *buf, size_t len, offline_doc *d, const char **why) {
    offline_scan s = {buf, buf + len, 0, NULL};
    memset(d, 0, sizeof *d);
    offline_ws(&s);
    if (s.p < s.end && *s.p == '{') {
        d->is_object = 1;
        s.depth = 1;
        s.p++;
        offline_ws(&s);
        if (s.p < s.end && *s.p == '}') s.p++;
        else for (;;) {
            const unsigned char *a, *b;
            if (s.p >= s.end || *s.p != '"') { offline_fail(&s, "an object key is not a string"); break; }
            if (offline_scan_string(&s, &a, &b) != 0) break;
            if (d->n == d->cap) {
                size_t cap = d->cap ? d->cap * 2 : 16;
                offline_member *m = realloc(d->m, cap * sizeof *m);
                if (!m) { offline_fail(&s, "out of memory"); break; }
                d->m = m; d->cap = cap;
            }
            offline_member *m = &d->m[d->n++];
            memset(m, 0, sizeof *m);
            if (offline_decode(a, b, &m->key) != 0) { offline_fail(&s, "out of memory"); break; }
            offline_ws(&s);
            if (s.p >= s.end || *s.p != ':') { offline_fail(&s, "a ':' is missing"); break; }
            s.p++;
            offline_ws(&s);
            if (offline_scan_value(&s, m) != 0) break;
            offline_ws(&s);
            if (s.p < s.end && *s.p == ',') { s.p++; offline_ws(&s); continue; }
            if (s.p < s.end && *s.p == '}') { s.p++; break; }
            offline_fail(&s, "a ',' or '}' is missing");
            break;
        }
        if (!s.why && d->n > 1) {
            offline_str *keys = malloc(d->n * sizeof *keys);
            int oom = !keys;
            for (size_t i = 0; keys && i < d->n; i++) keys[i] = d->m[i].key;
            if (oom || !offline_keys_unique(keys, d->n, &oom))
                offline_fail(&s, oom ? "out of memory" : "a key is written twice in one object");
            free(keys);
        }
    } else {
        offline_scan_value(&s, NULL);
    }
    if (!s.why) {
        offline_ws(&s);
        if (s.p != s.end) offline_fail(&s, "trailing characters after the JSON value");
    }
    if (s.why) { offline_doc_free(d); *why = s.why; return -1; }
    return 0;
}

/* The one member named `name`: 1 found, 0 absent, -1 given more than once. */
static int offline_find(const offline_doc *d, const char *name, const offline_member **out) {
    size_t n = strlen(name);
    int found = 0;
    *out = NULL;
    for (size_t i = 0; i < d->n; i++) {
        const offline_str *k = &d->m[i].key;
        if (k->n != n || memcmp(k->s, name, n) != 0) continue;
        if (found) return -1;
        found = 1;
        *out = &d->m[i];
    }
    return found;
}

/* A string the verifier reads: present, and a string. */
static const offline_str *offline_string(const offline_doc *d, const char *name) {
    const offline_member *m;
    if (offline_find(d, name, &m) != 1 || m->kind != OJ_STR) return NULL;
    return &m->str;
}

static int offline_str_is(const offline_str *s, const char *c) {
    size_t n = strlen(c);
    return s->n == n && memcmp(s->s, c, n) == 0;
}

/* YYYY-MM-DDTHH:MM:SSZ, the one form the engine writes, to unix seconds.
 * Returns 0 on success. Years 0001 to 9999, as the Rust SDK's parse_utc. */
static int offline_parse_utc(const offline_str *str, long long *out) {
    const unsigned char *b = (const unsigned char *)str->s;
    if (str->n != 20 || b[4] != '-' || b[7] != '-' || b[10] != 'T' ||
        b[13] != ':' || b[16] != ':' || b[19] != 'Z') return -1;
    long long f[6];
    static const int at[6][2] = {{0, 4}, {5, 7}, {8, 10}, {11, 13}, {14, 16}, {17, 19}};
    for (int k = 0; k < 6; k++) {
        long long v = 0;
        for (int i = at[k][0]; i < at[k][1]; i++) {
            if (b[i] < '0' || b[i] > '9') return -1;
            v = v * 10 + (b[i] - '0');
        }
        f[k] = v;
    }
    long long y = f[0], m = f[1], d = f[2], hh = f[3], mm = f[4], ss = f[5];
    int leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    static const int month_days[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (y < 1 || m < 1 || m > 12) return -1;
    if (d < 1 || d > month_days[m - 1] + (m == 2 && leap) || hh > 23 || mm > 59 || ss > 59) return -1;
    /* Days from the civil date (Howard Hinnant's algorithm). */
    if (m <= 2) { y -= 1; m += 9; } else { m -= 3; }
    long long era = (y >= 0 ? y : y - 399) / 400;
    long long yoe = y - era * 400;
    long long doy = (153 * m + 2) / 5 + d - 1;
    long long doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    long long days = era * 146097 + doe - 719468;
    *out = days * 86400 + hh * 3600 + mm * 60 + ss;
    return 0;
}

/* A growing output buffer for the licence JSON. */
typedef struct { char *b; size_t n, cap; int oom; } offline_out;

static void offline_put(offline_out *o, const char *s, size_t n) {
    if (o->oom) return;
    if (o->n + n + 1 > o->cap) {
        size_t cap = o->cap ? o->cap : 256;
        while (o->n + n + 1 > cap) cap *= 2;
        char *b = realloc(o->b, cap);
        if (!b) { o->oom = 1; return; }
        o->b = b; o->cap = cap;
    }
    memcpy(o->b + o->n, s, n);
    o->n += n;
    o->b[o->n] = '\0';
}

static void offline_put_cstr(offline_out *o, const char *s) { offline_put(o, s, strlen(s)); }

/* A JSON string: quotes, backslashes and control bytes (NUL among them)
 * escaped, UTF-8 kept as it is (the parser checked it). */
static void offline_put_json(offline_out *o, const offline_str *s) {
    offline_put(o, "\"", 1);
    for (size_t i = 0; i < s->n; i++) {
        unsigned char c = (unsigned char)s->s[i];
        char esc[8];
        if (c == '"' || c == '\\') { esc[0] = '\\'; esc[1] = (char)c; offline_put(o, esc, 2); }
        else if (c < 0x20) { snprintf(esc, sizeof esc, "\\u%04x", c); offline_put(o, esc, 6); }
        else offline_put(o, (const char *)&c, 1);
    }
    offline_put(o, "\"", 1);
}

static int offline_refuse(char **out_reason, char **err, const char *reason,
                          const char *fmt, ...) {
    if (out_reason) *out_reason = xstrdup(reason);
    if (err) {
        char buf[512];
        va_list ap; va_start(ap, fmt);
        vsnprintf(buf, sizeof buf, fmt, ap);
        va_end(ap);
        *err = xstrdup(buf);
    }
    return SAWABONA_SDK_ERR_INVALID;
}

static const char *const OFFLINE_PAYLOAD_STRINGS[] = {
    "license_id", "license_key_hash", "tenant_id", "product_slug",
    "plan_slug", "tier", "issued_at", "expires_at",
};
#define OFFLINE_NPAYLOAD_STRINGS (sizeof OFFLINE_PAYLOAD_STRINGS / sizeof *OFFLINE_PAYLOAD_STRINGS)

/* A value's text for a message, at most 40 bytes of it. */
#define OFFLINE_SHOWN(m) (int)((m)->raw_len > 40 ? 40 : (m)->raw_len), (const char *)(m)->raw

int sawabona_verify_offline_token(const char *envelope, size_t envelope_len,
                                  const char *const *kids, const char *const *pubkeys_b64,
                                  size_t nkeys, const char *product_slug, long long now_unix,
                                  char **out_licence_json, char **out_reason, char **err) {
    if (out_licence_json) *out_licence_json = NULL;
    if (out_reason) *out_reason = NULL;
    if (err) *err = NULL;
    if ((!envelope && envelope_len) || !product_slug || (nkeys && (!kids || !pubkeys_b64))) {
        set_err(err, "envelope, product_slug and the key arrays are required");
        return SAWABONA_SDK_ERR;
    }
    if (sodium_init() < 0) { set_err(err, "libsodium init failed"); return SAWABONA_SDK_ERR; }

    /* The pinned keys are the caller's code, so a malformed one is the
     * caller's error, reported before any token is read, as the Rust and
     * Python TrustedKeys refuse it when it is added. */
    for (size_t i = 0; i < nkeys; i++) {
        size_t n = 0;
        unsigned char *k = (kids[i] && pubkeys_b64[i])
            ? b64_decode(pubkeys_b64[i], strlen(pubkeys_b64[i]), B64_STANDARD, &n) : NULL;
        free(k);
        if (!k || n != crypto_sign_ed25519_PUBLICKEYBYTES) {
            set_errf(err, "pinned key %zu is not a kid with a base64 32-byte Ed25519 key", i);
            return SAWABONA_SDK_ERR;
        }
    }

    const char *U = SAWABONA_OFFLINE_TOKEN_UNREADABLE;
    int rc = SAWABONA_SDK_ERR_INVALID;
    const char *why = NULL;
    offline_doc env = {0}, payload = {0};
    unsigned char *pl = NULL, *sig = NULL, *pk = NULL;
    size_t pl_len = 0, sig_len = 0, pk_len = 0;
    offline_out out = {0};

    if (envelope_len > SAWABONA_OFFLINE_TOKEN_MAX_BYTES) {
        rc = offline_refuse(out_reason, err, U, "the token is %zu bytes, over the %d read",
                            envelope_len, SAWABONA_OFFLINE_TOKEN_MAX_BYTES);
        goto done;
    }
    if (offline_parse((const unsigned char *)(envelope ? envelope : ""), envelope_len, &env, &why) != 0) {
        rc = offline_refuse(out_reason, err, U, "not an offline-token envelope: %s", why);
        goto done;
    }

    const offline_member *jsv;
    const offline_str *jpl = offline_string(&env, "payload_b64");
    const offline_str *jsig = offline_string(&env, "signature");
    const offline_str *kid = offline_string(&env, "kid");
    if (!env.is_object || offline_find(&env, "schema_version", &jsv) != 1 ||
        jsv->kind != OJ_INT || !jsv->nonneg || !jpl || !jsig || !kid) {
        rc = offline_refuse(out_reason, err, U,
                            "not an offline-token envelope: schema_version, payload_b64, "
                            "signature and kid are required, once each");
        goto done;
    }

    pl = b64_decode(jpl->s, jpl->n, B64_STANDARD, &pl_len);
    if (!pl) { rc = offline_refuse(out_reason, err, U, "payload_b64 is not base64"); goto done; }
    sig = b64_decode(jsig->s, jsig->n, B64_STANDARD, &sig_len);
    if (!sig || sig_len != crypto_sign_BYTES) {
        rc = offline_refuse(out_reason, err, U, "signature is not 64 bytes of base64");
        goto done;
    }

    /* The last key pinned under a kid wins, as a later insert does in the
     * Rust and Python maps. */
    const char *pubkey_b64 = NULL;
    for (size_t i = 0; i < nkeys; i++)
        if (offline_str_is(kid, kids[i])) pubkey_b64 = pubkeys_b64[i];
    if (!pubkey_b64) {
        rc = offline_refuse(out_reason, err, SAWABONA_OFFLINE_TOKEN_UNKNOWN_KEY,
                            "no pinned key for kid '%s'", kid->s);
        goto done;
    }
    pk = b64_decode(pubkey_b64, strlen(pubkey_b64), B64_STANDARD, &pk_len);
    if (!pk || crypto_sign_verify_detached(sig, pl, pl_len, pk) != 0) {
        rc = offline_refuse(out_reason, err, SAWABONA_OFFLINE_TOKEN_SIGNATURE_INVALID,
                            "the signature does not verify with key '%s'", kid->s);
        goto done;
    }

    if (offline_parse(pl, pl_len, &payload, &why) != 0) {
        rc = offline_refuse(out_reason, err, U, "the signed payload is not a token: %s", why);
        goto done;
    }
    const offline_member *psv, *ptt;
    if (!payload.is_object || offline_find(&payload, "schema_version", &psv) != 1 ||
        offline_find(&payload, "token_type", &ptt) != 1) {
        rc = offline_refuse(out_reason, err, U, "the signed payload is not a token");
        goto done;
    }
    if (!jsv->is_one || psv->kind != OJ_INT || !psv->is_one) {
        rc = offline_refuse(out_reason, err, SAWABONA_OFFLINE_TOKEN_UNSUPPORTED,
                            "schema_version %.*s / %.*s (this SDK reads %d)", OFFLINE_SHOWN(jsv),
                            OFFLINE_SHOWN(psv), SAWABONA_OFFLINE_TOKEN_SCHEMA_VERSION);
        goto done;
    }
    if (ptt->kind != OJ_STR || !offline_str_is(&ptt->str, SAWABONA_OFFLINE_TOKEN_TYPE)) {
        rc = offline_refuse(out_reason, err, SAWABONA_OFFLINE_TOKEN_UNSUPPORTED,
                            "token_type %.*s is not %s", OFFLINE_SHOWN(ptt), SAWABONA_OFFLINE_TOKEN_TYPE);
        goto done;
    }

    const offline_str *field[OFFLINE_NPAYLOAD_STRINGS];
    char missing[256] = "";
    for (size_t i = 0; i < OFFLINE_NPAYLOAD_STRINGS; i++) {
        field[i] = offline_string(&payload, OFFLINE_PAYLOAD_STRINGS[i]);
        if (field[i]) continue;
        if (missing[0]) strcat(missing, ", ");
        strcat(missing, OFFLINE_PAYLOAD_STRINGS[i]);
    }
    const offline_member *scope;
    int scope_found = offline_find(&payload, "scope", &scope);
    int scope_ok = scope_found == 0 || (scope_found == 1 && scope->kind == OJ_NULL);
    if (scope_found == 1 && scope->kind == OJ_ARR && scope->items_all_str) scope_ok = 1;
    if (!scope_ok) {
        if (missing[0]) strcat(missing, ", ");
        strcat(missing, "scope");
    }
    /* metadata: absent or null is no entry; else an object of strings. */
    const offline_member *meta;
    int meta_found = offline_find(&payload, "metadata", &meta);
    int meta_ok = meta_found == 0 || (meta_found == 1 && meta->kind == OJ_NULL);
    if (meta_found == 1 && meta->kind == OJ_OBJ && meta->items_all_str) meta_ok = 1;
    if (!meta_ok) {
        if (missing[0]) strcat(missing, ", ");
        strcat(missing, "metadata");
    }
    /* quantity: absent or null is none; else a whole number, 1 to INT32_MAX. */
    const offline_member *qty;
    int qty_found = offline_find(&payload, "quantity", &qty);
    int has_qty = qty_found == 1 && qty->kind != OJ_NULL;
    int qty_ok = qty_found == 0 || (qty_found == 1 && qty->kind == OJ_NULL) ||
                 (has_qty && qty->kind == OJ_INT && qty->ival_fits &&
                  qty->ival >= 1 && qty->ival <= 2147483647LL);
    if (!qty_ok) {
        if (missing[0]) strcat(missing, ", ");
        strcat(missing, "quantity");
    }
    /* max_activations, the machine ceiling: the same rule as quantity. */
    const offline_member *acts;
    int acts_found = offline_find(&payload, "max_activations", &acts);
    int has_acts = acts_found == 1 && acts->kind != OJ_NULL;
    int acts_ok = acts_found == 0 || (acts_found == 1 && acts->kind == OJ_NULL) ||
                  (has_acts && acts->kind == OJ_INT && acts->ival_fits &&
                   acts->ival >= 1 && acts->ival <= 2147483647LL);
    if (!acts_ok) {
        if (missing[0]) strcat(missing, ", ");
        strcat(missing, "max_activations");
    }
    if (missing[0]) {
        rc = offline_refuse(out_reason, err, U, "the signed payload is incomplete: %s", missing);
        goto done;
    }
    const offline_str *issued_s = field[6], *expires_s = field[7];
    long long issued_at, expires_at;
    if (offline_parse_utc(issued_s, &issued_at) != 0) {
        rc = offline_refuse(out_reason, err, U, "issued_at '%s' is not YYYY-MM-DDTHH:MM:SSZ", issued_s->s);
        goto done;
    }
    if (offline_parse_utc(expires_s, &expires_at) != 0) {
        rc = offline_refuse(out_reason, err, U, "expires_at '%s' is not YYYY-MM-DDTHH:MM:SSZ", expires_s->s);
        goto done;
    }

    if (!offline_str_is(field[3], product_slug)) {
        rc = offline_refuse(out_reason, err, SAWABONA_OFFLINE_TOKEN_WRONG_PRODUCT,
                            "the token is for '%s', this is '%s'", field[3]->s, product_slug);
        goto done;
    }
    if (now_unix < issued_at - SAWABONA_OFFLINE_CLOCK_SKEW_SECONDS) {
        rc = offline_refuse(out_reason, err, SAWABONA_OFFLINE_TOKEN_NOT_YET_VALID,
                            "the token is valid from %s; check this machine's clock", issued_s->s);
        goto done;
    }
    if (now_unix >= expires_at) {
        rc = offline_refuse(out_reason, err, SAWABONA_OFFLINE_TOKEN_EXPIRED,
                            "the token expired at %s", expires_s->s);
        goto done;
    }

    if (out_licence_json) {
        char num[48];
        offline_put_cstr(&out, "{\"kid\":");
        offline_put_json(&out, kid);
        for (size_t i = 0; i < 6; i++) {
            offline_put_cstr(&out, ",\"");
            offline_put_cstr(&out, OFFLINE_PAYLOAD_STRINGS[i]);
            offline_put_cstr(&out, "\":");
            offline_put_json(&out, field[i]);
        }
        snprintf(num, sizeof num, ",\"issued_at\":%lld", issued_at);
        offline_put_cstr(&out, num);
        snprintf(num, sizeof num, ",\"expires_at\":%lld", expires_at);
        offline_put_cstr(&out, num);
        offline_put_cstr(&out, ",\"scope\":");
        if (scope_found == 1 && scope->kind == OJ_ARR) {
            offline_put_cstr(&out, "[");
            for (size_t i = 0; i < scope->nitems; i++) {
                if (i) offline_put_cstr(&out, ",");
                offline_put_json(&out, &scope->items[i]);
            }
            offline_put_cstr(&out, "]");
        } else {
            offline_put_cstr(&out, "null");
        }
        offline_put_cstr(&out, ",\"metadata\":{");
        for (size_t i = 0; meta_found == 1 && meta->kind == OJ_OBJ && i < meta->nitems; i++) {
            if (i) offline_put_cstr(&out, ",");
            offline_put_json(&out, &meta->keys[i]);
            offline_put_cstr(&out, ":");
            offline_put_json(&out, &meta->items[i]);
        }
        offline_put_cstr(&out, "}");
        if (has_qty) {
            snprintf(num, sizeof num, ",\"quantity\":%lld", qty->ival);
            offline_put_cstr(&out, num);
        } else {
            offline_put_cstr(&out, ",\"quantity\":null");
        }
        /* Only when the token states one: a C++ or Ada facade built before
         * the key reads any key it does not know as a string, and a token
         * without a ceiling must stay readable to it. */
        if (has_acts) {
            snprintf(num, sizeof num, ",\"max_activations\":%lld", acts->ival);
            offline_put_cstr(&out, num);
        }
        offline_put_cstr(&out, "}");
        if (out.oom) { set_err(err, "out of memory"); rc = SAWABONA_SDK_ERR; goto done; }
        *out_licence_json = out.b;
        out.b = NULL;
    }
    rc = SAWABONA_SDK_OK;

done:
    offline_doc_free(&env); offline_doc_free(&payload);
    free(pl); free(sig); free(pk); free(out.b);
    return rc;
}

/* ---- cache (HMAC-sealed JSON, one file per license) --------------------- */

static char *cache_path(sawabona_client *c) {
    char *hex = NULL, *e = NULL;
    if (sawabona_sha256_hex((const unsigned char *)c->license_key, strlen(c->license_key), &hex, &e) != SAWABONA_OK) {
        sawabona_string_free(e); return NULL;
    }
    /* Use the first 16 hex chars (like the Python SDK). Copy into a local
     * buffer instead of truncating the kernel-owned CString in place — doing
     * so would make the kernel's free recompute a shorter length and free a
     * layout-mismatched allocation (UB). */
    char prefix[17];
    memcpy(prefix, hex, 16);
    prefix[16] = '\0';
    sawabona_string_free(hex); /* freed untouched, with the kernel's own fn */
    char *path = malloc(strlen(c->cache_dir) + 64);
    if (path) sprintf(path, "%s/license_%s.json", c->cache_dir, prefix);
    return path;
}

/* Where offline usage is buffered, SEPARATE from the cached token.
 *
 * It used to live inside the token entry, which meant a licence with no cached
 * token had nowhere to put an event: cache_bump_delta loaded the entry, found
 * nothing and returned, while sawabona_track_usage went on reporting "offline —
 * usage tracked locally". A usage event happens before anything has been
 * validated, which is the normal order, so its home cannot be the validation's
 * home. Mirrors _cache.py::_spool_file. */
static char *spool_path(sawabona_client *c) {
    char *p = cache_path(c);
    if (!p) return NULL;
    size_t n = strlen(p);
    /* "....json" -> "....usage.json" */
    if (n > 5 && strcmp(p + n - 5, ".json") == 0) {
        char *q = malloc(n + 8);
        if (!q) { free(p); return NULL; }
        memcpy(q, p, n - 5);
        strcpy(q + n - 5, ".usage.json");
        free(p);
        return q;
    }
    return p;
}

static char *seal_mac(sawabona_client *c, const char *serialized) {
    char keyin[600];
    snprintf(keyin, sizeof keyin, "cache:%s", c->device_hash);
    char *seal = NULL, *e = NULL;
    if (sawabona_sha256_hex((const unsigned char *)keyin, strlen(keyin), &seal, &e) != SAWABONA_OK) {
        sawabona_string_free(e); return NULL;
    }
    char *mac = NULL;
    if (sawabona_hmac_sha256((const unsigned char *)seal, strlen(seal),
                             (const unsigned char *)serialized, strlen(serialized), &mac, &e) != SAWABONA_OK) {
        sawabona_string_free(e); sawabona_string_free(seal); return NULL;
    }
    sawabona_string_free(seal);
    return mac;
}

/* ---- offline usage buckets ----------------------------------------------- */
/*
 * `usage_deltas` maps an event type to a LIST of buckets,
 * {"api_call": [{"units": 5, "idempotency_key": "..."}, ...]}. Units under
 * different idempotency keys never share a bucket: one bucket per event type
 * meant a lost replay of key A, re-buffered after new usage of the same event
 * arrived under key B, merged into B's bucket, so A was dropped or charged
 * twice. Mirrors sawabona-sdk-py _cache.py.
 */

/* Named default; env-overridable (SAWABONA_OFFLINE_USAGE_MAX_EVENTS), as in the
 * Python and TypeScript SDKs. Bounds both distinct event types and the buckets
 * one event type may hold. */
#define SAWABONA_DEFAULT_OFFLINE_USAGE_MAX_EVENTS 256

static int max_offline_usage_events(void) {
    const char *raw = getenv("SAWABONA_OFFLINE_USAGE_MAX_EVENTS");
    if (raw && *raw) {
        char *end = NULL;
        long v = strtol(raw, &end, 10);
        if (end && *end == '\0' && v > 0 && v < 1000000) return (int)v;
    }
    return SAWABONA_DEFAULT_OFFLINE_USAGE_MAX_EVENTS;
}

static cJSON *new_bucket(long units, const char *key) {
    cJSON *b = cJSON_CreateObject();
    if (!b) return NULL;
    cJSON_AddNumberToObject(b, "units", (double)units);
    cJSON_AddStringToObject(b, "idempotency_key", key);
    return b;
}

static long bucket_units(const cJSON *b) {
    cJSON *ju = cJSON_GetObjectItemCaseSensitive(b, "units");
    return cJSON_IsNumber(ju) ? (long)ju->valuedouble : 0;
}

static void set_bucket_units(cJSON *b, long units) {
    cJSON *ju = cJSON_GetObjectItemCaseSensitive(b, "units");
    if (cJSON_IsNumber(ju)) cJSON_SetNumberValue(ju, (double)units);
    else { cJSON_DeleteItemFromObjectCaseSensitive(b, "units"); cJSON_AddNumberToObject(b, "units", (double)units); }
}

static const char *bucket_key(const cJSON *b) {
    cJSON *jk = cJSON_GetObjectItemCaseSensitive(b, "idempotency_key");
    return (cJSON_IsString(jk) && jk->valuestring && jk->valuestring[0]) ? jk->valuestring : NULL;
}

/* The bucket in `list` carrying `key`, or NULL. */
static cJSON *find_bucket(const cJSON *list, const char *key) {
    cJSON *b = NULL;
    if (!key || !cJSON_IsArray(list)) return NULL;
    cJSON_ArrayForEach(b, list) {
        const char *k = bucket_key(b);
        if (k && strcmp(k, key) == 0) return b;
    }
    return NULL;
}

/* Buffered units for `event_type` across every bucket. */
static long buffered_units(const cJSON *inner, const char *event_type) {
    cJSON *deltas = cJSON_GetObjectItemCaseSensitive(inner, "usage_deltas");
    cJSON *list = deltas ? cJSON_GetObjectItemCaseSensitive(deltas, event_type) : NULL;
    long total = 0;
    cJSON *b = NULL;
    if (cJSON_IsArray(list)) {
        cJSON_ArrayForEach(b, list) total += bucket_units(b);
    }
    return total;
}

/* Bring usage_deltas to the bucket-list shape, in place. Entries written by
 * earlier versions held ONE number per event type, with its key in a parallel
 * usage_delta_keys map: each becomes a one-bucket list carrying that key, and a
 * number that had no key gets a fresh one, as the old replay did. The parallel
 * map is dropped. */
static void normalize_usage(cJSON *inner) {
    cJSON *legacy_keys = cJSON_DetachItemFromObjectCaseSensitive(inner, "usage_delta_keys");
    cJSON *deltas = cJSON_GetObjectItemCaseSensitive(inner, "usage_deltas");
    cJSON *normalized = cJSON_CreateObject();
    if (!normalized) { cJSON_Delete(legacy_keys); return; }
    cJSON *it = NULL;
    if (cJSON_IsObject(deltas)) {
        cJSON_ArrayForEach(it, deltas) {
            if (!it->string) continue;
            cJSON *list = cJSON_CreateArray();
            if (!list) continue;
            if (cJSON_IsArray(it)) {
                cJSON *b = NULL;
                cJSON_ArrayForEach(b, it) {
                    const char *k = cJSON_IsObject(b) ? bucket_key(b) : NULL;
                    if (k) cJSON_AddItemToArray(list, new_bucket(bucket_units(b), k));
                }
            } else if (cJSON_IsNumber(it) && (long)it->valuedouble != 0) {
                cJSON *jk = legacy_keys ? cJSON_GetObjectItemCaseSensitive(legacy_keys, it->string) : NULL;
                char fresh[33];
                const char *k;
                if (cJSON_IsString(jk) && jk->valuestring && jk->valuestring[0]) {
                    k = jk->valuestring;
                } else {
                    gen_idempotency_key(fresh);
                    k = fresh;
                }
                cJSON_AddItemToArray(list, new_bucket((long)it->valuedouble, k));
            }
            if (cJSON_GetArraySize(list) > 0) cJSON_AddItemToObject(normalized, it->string, list);
            else cJSON_Delete(list);
        }
    }
    cJSON_Delete(legacy_keys);
    cJSON_DeleteItemFromObjectCaseSensitive(inner, "usage_deltas");
    cJSON_AddItemToObject(inner, "usage_deltas", normalized);
}

/* Add every bucket of `src` into `dst` (both usage_deltas objects in bucket
 * shape): a bucket whose key `dst` already holds is summed into it, any other
 * is appended as its own bucket. */
static void merge_buckets_into(cJSON *dst, const cJSON *src) {
    cJSON *it = NULL;
    cJSON_ArrayForEach(it, src) {
        if (!it->string || !cJSON_IsArray(it)) continue;
        cJSON *list = cJSON_GetObjectItemCaseSensitive(dst, it->string);
        if (!cJSON_IsArray(list)) {
            cJSON_DeleteItemFromObjectCaseSensitive(dst, it->string);
            list = cJSON_AddArrayToObject(dst, it->string);
            if (!list) continue;
        }
        cJSON *b = NULL;
        cJSON_ArrayForEach(b, it) {
            const char *k = bucket_key(b);
            if (!k) continue;
            cJSON *same = find_bucket(list, k);
            if (same) set_bucket_units(same, bucket_units(same) + bucket_units(b));
            else cJSON_AddItemToArray(list, new_bucket(bucket_units(b), k));
        }
    }
}

/* Read + unseal the cache entry; returns the inner data object (caller frees)
 * or NULL on missing / tampered / stale. */
static cJSON *cache_load(sawabona_client *c) {
    char *path = cache_path(c);
    if (!path) return NULL;
    FILE *f = fopen(path, "rb");
    free(path);
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return NULL; }
    char *txt = malloc((size_t)sz + 1);
    if (!txt) { fclose(f); return NULL; }
    size_t rd = fread(txt, 1, (size_t)sz, f); fclose(f); txt[rd] = '\0';

    cJSON *outer = cJSON_Parse(txt); free(txt);
    if (!outer) return NULL;
    cJSON *data = cJSON_GetObjectItemCaseSensitive(outer, "data");
    cJSON *mac = cJSON_GetObjectItemCaseSensitive(outer, "mac");
    cJSON *inner = NULL;
    if (cJSON_IsString(data) && cJSON_IsString(mac)) {
        char *want = seal_mac(c, data->valuestring);
        if (want && strlen(want) == strlen(mac->valuestring) &&
            memcmp(want, mac->valuestring, strlen(want)) == 0) {
            inner = cJSON_Parse(data->valuestring);
        }
        sawabona_string_free(want);
    }
    cJSON_Delete(outer);
    if (!inner) return NULL;

    /* staleness: (now - cached_at)/3600 > grace */
    cJSON *ca = cJSON_GetObjectItemCaseSensitive(inner, "cached_at");
    double cached_at = cJSON_IsNumber(ca) ? ca->valuedouble : 0;
    double age_h = ((double)time(NULL) - cached_at) / 3600.0;
    if (age_h > (double)c->offline_grace_hours) { cJSON_Delete(inner); return NULL; }
    normalize_usage(inner); /* an entry written by an earlier version reads as buckets */
    return inner;
}

static void mkdirs(const char *dir) { mkdir(dir, 0700); }

/* ---- inter-process per-entry lock ---------------------------------- */
/*
 * Every read-modify-write on a cache entry (token save/replace, usage-delta
 * bump, invalidate) serializes on an EXCLUSIVE advisory lock held on a
 * ``.lock`` file ADJACENT to the entry — never on the entry itself, because
 * the entry is atomically ``rename``d over, which would swap the locked inode
 * out from under a waiting process. The lock is created once and NEVER
 * unlinked (unlinking a lock file is itself racy). Mirrors the Python SDK's
 * ``TokenCache._entry_lock``. On lock/open failure the caller fails SAFE and
 * skips the mutation rather than writing an unsynchronized value.
 */

/* Derive the ``.lock`` sibling of the cache entry (``license_<hash>.lock``). */
static char *lock_path(sawabona_client *c) {
    char *cp = cache_path(c);
    if (!cp) return NULL;
    size_t n = strlen(cp);
    char *lp = malloc(n + 6);            /* room for a ".lock" append fallback */
    if (!lp) { free(cp); return NULL; }
    memcpy(lp, cp, n + 1);
    free(cp);
    if (n >= 5 && strcmp(lp + n - 5, ".json") == 0)
        memcpy(lp + n - 5, ".lock", 5);  /* replace suffix (same length) */
    else
        memcpy(lp + n, ".lock", 6);      /* defensive: append (unreachable today) */
    return lp;
}

/* Acquire the exclusive per-entry lock (blocking). Returns an fd >= 0 that
 * must be released with cache_lock_release(), or -1 on failure (caller must
 * then skip the mutation). */
/* The buffered deltas, or a fresh empty object. An absent or tampered spool
 * reads as empty, never as a reason to drop the event: it is STARTED on the
 * next write. Caller holds the entry lock. */
static cJSON *spool_load_doc(sawabona_client *c) {
    char *path = spool_path(c);
    cJSON *deltas = NULL;
    if (path) {
        FILE *f = fopen(path, "rb");
        free(path);
        if (f) {
            fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
            if (sz > 0) {
                char *txt = malloc((size_t)sz + 1);
                if (txt) {
                    size_t rd = fread(txt, 1, (size_t)sz, f); txt[rd] = '\0';
                    cJSON *outer = cJSON_Parse(txt);
                    free(txt);
                    if (outer) {
                        cJSON *data = cJSON_GetObjectItemCaseSensitive(outer, "data");
                        cJSON *mac = cJSON_GetObjectItemCaseSensitive(outer, "mac");
                        if (cJSON_IsString(data) && cJSON_IsString(mac)) {
                            char *want = seal_mac(c, data->valuestring);
                            if (want && strcmp(want, mac->valuestring) == 0) {
                                /* The spool carries `usage_deltas`, the same
                                 * shape the Python and TypeScript spools have.
                                 * One family with two shapes is how the next
                                 * reader gets it wrong. */
                                deltas = cJSON_Parse(data->valuestring);
                            }
                            /* seal_mac returns a KERNEL-allocated string. Freeing
                             * it with libc free() crosses the allocator boundary:
                             * it happens to work while both sides share glibc and
                             * stops working the moment they do not. */
                            sawabona_string_free(want);
                        }
                        cJSON_Delete(outer);
                    }
                }
            }
            fclose(f);
        }
    }
    if (!cJSON_IsObject(deltas)) { cJSON_Delete(deltas); deltas = cJSON_CreateObject(); }
    return deltas;
}

/* One named section of the spool document, detached (caller frees). Absent
 * reads as an empty object, never as an error: a file written before the
 * section existed must still load. */
static cJSON *spool_section(sawabona_client *c, const char *name) {
    cJSON *doc = spool_load_doc(c);
    cJSON *sec = doc ? cJSON_DetachItemFromObjectCaseSensitive(doc, name) : NULL;
    cJSON_Delete(doc);
    if (!cJSON_IsObject(sec)) { cJSON_Delete(sec); sec = cJSON_CreateObject(); }
    return sec;
}

/* The buffered (not yet claimed) buckets. */
static cJSON *spool_load(sawabona_client *c) {
    return spool_section(c, "usage_deltas");
}

/* Seal and atomically replace the spool. Returns 1 only when it landed —
 * every failure used to be silent while the caller was told the event was
 * recorded. Caller holds the entry lock. */
static int spool_save_doc(sawabona_client *c, cJSON *doc);

/* Replace only the buffered section, carrying the in-flight one over: it
 * belongs to the replay, not to the caller changing the buffer. */
static int spool_save(sawabona_client *c, cJSON *deltas) {
    cJSON *doc = spool_load_doc(c);
    if (!doc) return 0;
    cJSON_DeleteItemFromObjectCaseSensitive(doc, "usage_deltas");
    /* A reference: `doc` is freed below, the caller keeps `deltas`. */
    cJSON_AddItemReferenceToObject(doc, "usage_deltas", deltas);
    int ok = spool_save_doc(c, doc);
    cJSON_Delete(doc);
    return ok;
}

static int spool_save_doc(sawabona_client *c, cJSON *doc) {
    mkdirs(c->cache_dir);
    char *serialized = cJSON_PrintUnformatted(doc);
    if (!serialized) return 0;
    char *mac = seal_mac(c, serialized);
    char *path = spool_path(c);
    int ok = 0;
    if (mac && path) {
        cJSON *outer = cJSON_CreateObject();
        cJSON_AddStringToObject(outer, "data", serialized);
        cJSON_AddStringToObject(outer, "mac", mac);
        char *txt = cJSON_PrintUnformatted(outer);
        cJSON_Delete(outer);
        if (txt) {
            char tmp[1200];
            snprintf(tmp, sizeof tmp, "%s.tmp", path);
            FILE *f = fopen(tmp, "wb");
            if (f) {
                size_t len = strlen(txt);
                int wrote = fwrite(txt, 1, len, f) == len;
                if (fclose(f) != 0) wrote = 0;
                if (wrote) {
                    chmod(tmp, 0600);
                    ok = rename(tmp, path) == 0;
                }
                if (!ok) remove(tmp);
            }
            free(txt);
        }
    }
    /* `mac` is kernel-allocated (seal_mac); `serialized` and `path` are ours. */
    free(serialized); sawabona_string_free(mac); free(path);
    return ok;
}

static int cache_lock_acquire(sawabona_client *c) {
    mkdirs(c->cache_dir);
    char *lp = lock_path(c);
    if (!lp) return -1;
    int fd = open(lp, O_RDWR | O_CREAT, 0600);
    free(lp);
    if (fd < 0) return -1;
    if (flock(fd, LOCK_EX) != 0) { close(fd); return -1; }
    return fd;
}

static void cache_lock_release(int fd) {
    if (fd < 0) return;
    flock(fd, LOCK_UN);
    close(fd);
}

/* Persist `inner` (an object) sealed. Takes ownership of nothing.
 * The CALLER must already hold the per-entry lock (cache_lock_acquire) for the
 * whole read-modify-write; cache_save does not lock so a load+modify+save
 * sequence stays atomic under a single held lock. */
static void cache_save(sawabona_client *c, cJSON *inner) {
    mkdirs(c->cache_dir);
    char *serialized = cJSON_PrintUnformatted(inner);
    if (!serialized) return;
    char *mac = seal_mac(c, serialized);
    if (mac) {
        cJSON *outer = cJSON_CreateObject();
        cJSON_AddStringToObject(outer, "data", serialized);
        cJSON_AddStringToObject(outer, "mac", mac);
        char *path = cache_path(c);
        char *txt = cJSON_PrintUnformatted(outer);
        if (path && txt) {
            /* Atomic replace: write to a UNIQUE temp file in the cache dir,
             * fsync it, then rename(2) over the target. A fixed temp name would
             * collide between concurrent writers; mkstemp gives each its own
             * inode. The cache holds the JWT + plan: keep it owner-only (0600). */
            char tmpl[1100];
            snprintf(tmpl, sizeof tmpl, "%s/.license_XXXXXX", c->cache_dir);
            int fd = mkstemp(tmpl);
            if (fd >= 0) {
                (void)fchmod(fd, 0600);  /* mkstemp is 0600, but be explicit */
                FILE *f = fdopen(fd, "wb");
                int ok = 0;
                size_t tlen = strlen(txt);
                if (f) {
                    if (fwrite(txt, 1, tlen, f) == tlen &&
                        fflush(f) == 0 && fsync(fileno(f)) == 0)
                        ok = 1;
                    fclose(f);           /* also closes fd */
                } else {
                    close(fd);
                }
                if (!(ok && rename(tmpl, path) == 0))
                    remove(tmpl);        /* fail safe: leave the old entry intact */
            }
        }
        free(path); free(txt); cJSON_Delete(outer); sawabona_string_free(mac);
    }
    free(serialized);
}

/* Delete the cached token and the usage spool, under the per-entry lock so a
 * concurrent save in another process is not half-observed / clobbered (mirrors
 * Python invalidate). Returns NULL when nothing is left on disk, else a
 * malloc'd sentence saying what is. A missing file is not a failure; one still
 * there is. Both removals are attempted. A lock that cannot be taken skips the
 * unlink (fail safe) and is a failure only when there is something to remove. */
static char *cache_remove_files(sawabona_client *c) {
    char *paths[2] = { cache_path(c), spool_path(c) };
    char *failure = NULL;
    int lfd = cache_lock_acquire(c);
    if (lfd >= 0) {
        for (int i = 0; i < 2; i++) {
            /* The spool goes too: the licence is refused, so usage buffered for
             * it is owed to nobody and must not be replayed under a later token. */
            if (paths[i] && remove(paths[i]) != 0 && errno != ENOENT && !failure) {
                int e = errno;
                size_t n = strlen(paths[i]) + strlen(strerror(e)) + 64;
                failure = malloc(n);
                if (failure)
                    snprintf(failure, n, "the licence cache file %s could not be removed: %s",
                             paths[i], strerror(e));
            }
        }
        cache_lock_release(lfd);
    } else {
        for (int i = 0; i < 2 && !failure; i++) {
            struct stat st;
            if (paths[i] && lstat(paths[i], &st) == 0) {
                size_t n = strlen(paths[i]) + 96;
                failure = malloc(n);
                if (failure)
                    snprintf(failure, n, "the licence cache lock could not be taken, so %s "
                             "was left on disk", paths[i]);
            }
        }
    }
    free(paths[0]); free(paths[1]);
    return failure;
}

/* The one way this client drops its licence.
 *
 * Memory is cleared FIRST, before any file is touched: while the files are
 * being removed — which waits on the entry lock — or if removing them fails,
 * sawabona_has_feature() must already answer no. The cache is then marked
 * refused, so whatever the removal leaves behind is never served by this
 * client. The removal failure is kept for sawabona_cache_cleanup_error(); it
 * never replaces the refusal being returned. Returns 0, or -1 when files were
 * left behind. */
static int revoke(sawabona_client *c) {
    free_features(c->features, c->features_len);
    c->features = NULL; c->features_len = 0;
    free(c->bearer); c->bearer = NULL;
    c->cache_rejected = 1;
    c->awaiting_revalidation = 0;
    free(c->cache_cleanup_error);
    c->cache_cleanup_error = cache_remove_files(c);
    return c->cache_cleanup_error ? -1 : 0;
}

int sawabona_invalidate_cache(sawabona_client *c) {
    if (!c) return SAWABONA_SDK_ERR;
    return revoke(c) == 0 ? SAWABONA_SDK_OK : SAWABONA_SDK_ERR;
}

const char *sawabona_cache_cleanup_error(const sawabona_client *c) {
    return c ? c->cache_cleanup_error : NULL;
}

const char *sawabona_quota_resets_at(const sawabona_client *c) {
    return c ? c->quota_resets_at : NULL;
}

int sawabona_take_dropped_usage(sawabona_client *c, char **out_json, char **err) {
    if (out_json) *out_json = NULL;
    if (!c || !out_json) { set_err(err, "null argument"); return SAWABONA_SDK_ERR; }
    char *s = c->dropped_usage ? cJSON_PrintUnformatted(c->dropped_usage) : xstrdup("[]");
    if (!s) { set_err(err, "out of memory"); return SAWABONA_SDK_ERR; }
    /* Handed over once: forget them only after the JSON exists. */
    cJSON_Delete(c->dropped_usage);
    c->dropped_usage = NULL;
    *out_json = s;
    return SAWABONA_SDK_OK;
}

/* ---- helpers to extract fields ----------------------------------------- */

/* u64-safe seed extraction: cJSON numbers are doubles, so scan the raw JSON for
 * the seed value and parse with strtoull to keep full 64-bit fidelity. */
static unsigned long long extract_seed(const char *json) {
    const char *k = strstr(json, "\"seed\"");
    if (!k) return 0;
    k += 6;
    /* skip the colon and any whitespace (incl. newline/CR for pretty-printed JSON) */
    while (*k && (*k == ':' || *k == ' ' || *k == '\t' || *k == '\n' || *k == '\r')) k++;
    return strtoull(k, NULL, 10);
}

static char **json_str_array(cJSON *arr, size_t *out_n) {
    *out_n = 0;
    if (!cJSON_IsArray(arr)) return NULL;
    int n = cJSON_GetArraySize(arr);
    char **v = calloc((size_t)n + 1, sizeof(char *));
    if (!v) return NULL;
    size_t k = 0;
    for (int i = 0; i < n; i++) {
        cJSON *it = cJSON_GetArrayItem(arr, i);
        if (cJSON_IsString(it)) v[k++] = xstrdup(it->valuestring);
    }
    *out_n = k;
    return v;
}

/* ---- validate ----------------------------------------------------------- */

/* A valid signature is not an answer to "is this MY entitlement".
 *
 * It says the engine issued the envelope — not that it issued it to this
 * licence, for this product, to this machine, in answer to the exchange
 * happening now. Only `device_hash` was compared, and only when present, so an
 * envelope signed without one was usable on every machine at once, and one
 * lifted from another licence's cache file verified perfectly and was served.
 *
 * `challenge_nonce` is the challenge in flight (online only); `expect_license_id`
 * binds a CACHED envelope to the licence its entry was written for. A claim that
 * is missing is a denial: skipping a comparison that cannot be made accepts
 * exactly the envelope an attacker can supply.
 *
 * Returns 0 when the entitlement is ours, -1 otherwise (with *err set).
 */
static int assert_entitlement_is_ours(sawabona_client *c, cJSON *claims,
                                      const char *challenge_nonce,
                                      const char *expect_license_id,
                                      int require_key_binding, char **err) {
    static const char *identity[] = {"license_id", "tenant_id", "product_slug", "jti"};
    for (size_t i = 0; i < sizeof identity / sizeof identity[0]; i++) {
        cJSON *v = cJSON_GetObjectItemCaseSensitive(claims, identity[i]);
        if (!cJSON_IsString(v) || !v->valuestring[0]) {
            set_errf(err, "entitlement carries no %s — refusing an entitlement whose "
                          "identity cannot be checked", identity[i]);
            return -1;
        }
    }
    cJSON *slug = cJSON_GetObjectItemCaseSensitive(claims, "product_slug");
    if (strcmp(slug->valuestring, c->product_slug) != 0) {
        set_errf(err, "entitlement is for another product (%s, not %s)",
                 slug->valuestring, c->product_slug);
        return -1;
    }
    cJSON *dh = cJSON_GetObjectItemCaseSensitive(claims, "device_hash");
    if (!cJSON_IsString(dh) || !dh->valuestring[0]) {
        set_err(err, "entitlement is not bound to a device");
        return -1;
    }
    if (strcmp(dh->valuestring, c->device_hash) != 0) {
        set_err(err, "entitlement is bound to a different device");
        return -1;
    }
    if (challenge_nonce && challenge_nonce[0]) {
        /* Anti-replay: the engine signs the challenge it consumed, so an
         * entitlement from an earlier exchange cannot answer this one. */
        cJSON *n = cJSON_GetObjectItemCaseSensitive(claims, "challenge_nonce");
        if (!cJSON_IsString(n) || !n->valuestring[0]) {
            set_err(err, "entitlement is not bound to a challenge");
            return -1;
        }
        if (strcmp(n->valuestring, challenge_nonce) != 0) {
            set_err(err, "entitlement answers a different challenge");
            return -1;
        }
    }
    /* Anti-transplant: the entitlement names the licence KEY it was issued for,
     * and the comparison is made every time the claim is there — online and
     * offline alike. Everything above compares the envelope against something
     * the holder can also copy; this compares it against the key THIS client is
     * configured with, which a transplanted envelope cannot name. */
    cJSON *kd = cJSON_GetObjectItemCaseSensitive(claims, "license_key_digest");
    if (cJSON_IsString(kd) && kd->valuestring[0]) {
        if (strcmp(kd->valuestring, c->license_key_digest) != 0) {
            set_err(err, "entitlement was issued for another licence key");
            return -1;
        }
    } else if (require_key_binding) {
        /* Refused OFFLINE, where the only other anchor is the cache document —
         * written locally, and transplantable whole. Online the engine answered
         * the key we just sent it, so an envelope from an engine that does not
         * sign the field yet is still tolerated there. */
        set_err(err, "cached entitlement carries no licence-key binding — refusing an "
                     "offline envelope that cannot be tied to the configured key");
        return -1;
    }
    /* Kept as defence in depth, never as the sole identity: this value comes out
     * of the cache document beside the envelope, and that document is local. */
    if (expect_license_id && expect_license_id[0]) {
        cJSON *lid = cJSON_GetObjectItemCaseSensitive(claims, "license_id");
        if (strcmp(lid->valuestring, expect_license_id) != 0) {
            set_err(err, "cached entitlement belongs to another licence");
            return -1;
        }
    }
    return 0;
}

/* WHICH refusal, beside the sentence. Four of the engine's five licence
 * refusals answer 400, so the status alone cannot tell a caller whether to
 * renew, to wait, or to acknowledge a replacement key. A body that is not the
 * engine's envelope leaves the code NULL: absent is honest, and a fabricated
 * one would be branched on. Shared by the challenge and validate stages. */
static void record_refusal(sawabona_validation *out, long status, const char *resp) {
    if (!out) return;
    out->refusal_status = status;
    cJSON *env = resp ? cJSON_Parse(resp) : NULL;
    if (!env) return;
    cJSON *jr = cJSON_GetObjectItemCaseSensitive(env, "reason");
    if (cJSON_IsString(jr) && jr->valuestring) {
        free(out->refusal_reason);
        out->refusal_reason = xstrdup(jr->valuestring);
    }
    cJSON_Delete(env);
}

static int validate_online(sawabona_client *c, sawabona_validation *out, char **err, int *invalid) {
    *invalid = 0;
    /* 1. challenge */
    char url[1200];
    snprintf(url, sizeof url, "%s/api/v1/geometric-proof/challenge", c->server_url);
    cJSON *creq = cJSON_CreateObject();
    cJSON_AddStringToObject(creq, "license_key", c->license_key);
    cJSON_AddStringToObject(creq, "product_slug", c->product_slug);
    cJSON_AddStringToObject(creq, "device_hash", c->device_hash);
    char *creq_s = cJSON_PrintUnformatted(creq); cJSON_Delete(creq);

    long status = 0; char *resp = NULL;
    int rc = http_post(c, url, creq_s, NULL, &status, &resp, err);
    free(creq_s);
    if (rc != SAWABONA_SDK_OK) return SAWABONA_SDK_ERR; /* transport — retryable */
    /* The challenge answers the same authoritative denials as validate: an
     * unknown, revoked or wrong-product licence is refused HERE, before any
     * proof. Treating it as an outage meant retrying and then serving the cached
     * entitlement of a licence the engine had just refused. */
    if (status == 400 || status == 401 || status == 403 || status == 404) {
        set_errf(err, "license invalid at challenge (HTTP %ld): %s", status, resp ? resp : "");
        record_refusal(out, status, resp);
        free(resp); *invalid = 1; return SAWABONA_SDK_ERR_INVALID;
    }
    if (status < 200 || status >= 300) {
        set_errf(err, "challenge request failed: %ld", status);
        free(resp); return SAWABONA_SDK_ERR;
    }
    cJSON *ch = cJSON_Parse(resp);
    if (!ch) { set_err(err, "invalid challenge JSON"); free(resp); return SAWABONA_SDK_ERR; }

    cJSON *jcid = cJSON_GetObjectItemCaseSensitive(ch, "challenge_id");
    cJSON *jops = cJSON_GetObjectItemCaseSensitive(ch, "ops");
    if (!cJSON_IsString(jcid) || !cJSON_IsArray(jops)) {
        set_err(err, "challenge missing required fields");
        cJSON_Delete(ch); free(resp); return SAWABONA_SDK_ERR;
    }
    unsigned long long seed = extract_seed(resp);
    cJSON *jpv = cJSON_GetObjectItemCaseSensitive(ch, "proof_version");
    cJSON *jrg = cJSON_GetObjectItemCaseSensitive(ch, "require_gpv");
    int proof_version = cJSON_IsNumber(jpv) ? (int)jpv->valuedouble : 1;
    /* No target_set: the challenge no longer announces the figure family, and
     * reading it here defaulted to "greek" — right one time in three, because
     * the kernel derives it from the bootstrap secret and there are three
     * families. The kernel derives it on this side too. */
    int require_gpv = cJSON_IsBool(jrg) ? cJSON_IsTrue(jrg) : 0;
    char *challenge_id = xstrdup(jcid->valuestring);
    char *ops_json = cJSON_PrintUnformatted(jops);
    free(resp);

    /* 2. proof via the kernel C ABI */
    char *proof_b64 = NULL, *gpv_b64 = NULL, *perr = NULL;
    int pc = sawabona_compute_proof_v2(c->license_key, c->device_hash, challenge_id, (unsigned long long)seed,
                                       ops_json, (unsigned char)proof_version, require_gpv,
                                       &proof_b64, &gpv_b64, &perr);
    free(ops_json);
    if (pc != SAWABONA_OK) {
        /* A version the kernel does not implement is permanent: retrying cannot
         * make this build newer, and the cache fallback below would hide the one
         * action an operator can take. Everything else here is transient. */
        int upgrade = perr && (strstr(perr, "proof protocol version") != NULL
                               || strstr(perr, "upgrade") != NULL);
        set_errf(err, "proof computation failed: %s", perr ? perr : "?");
        sawabona_string_free(perr); free(challenge_id); cJSON_Delete(ch);
        return upgrade ? SAWABONA_SDK_ERR_UPGRADE : SAWABONA_SDK_ERR;
    }

    /* 3. submit proof: body.proof is the {challenge_id, proof, gpv_proof?} object */
    cJSON *proof_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(proof_obj, "challenge_id", challenge_id);
    cJSON_AddStringToObject(proof_obj, "proof", proof_b64);
    if (gpv_b64) cJSON_AddStringToObject(proof_obj, "gpv_proof", gpv_b64);
    cJSON *sreq = cJSON_CreateObject();
    cJSON_AddStringToObject(sreq, "license_key", c->license_key);
    cJSON_AddStringToObject(sreq, "product_slug", c->product_slug);
    cJSON_AddStringToObject(sreq, "client_id", c->device_hash);
    /* The server binds the challenge to the device hash sent at challenge time
     * and rejects a validate without the matching fingerprint (anti-replay
     * across devices). */
    cJSON_AddStringToObject(sreq, "device_fingerprint", c->device_hash);
    cJSON_AddItemToObject(sreq, "proof", proof_obj);
    char *sreq_s = cJSON_PrintUnformatted(sreq); cJSON_Delete(sreq);
    sawabona_string_free(proof_b64); sawabona_string_free(gpv_b64);
    /* The nonce outlives the request: the engine signs the challenge id it
     * consumed, and the entitlement below is compared against it. */
    char *nonce = xstrdup(challenge_id);
    free(challenge_id); cJSON_Delete(ch);

    snprintf(url, sizeof url, "%s/api/v1/licenses/validate", c->server_url);
    status = 0; resp = NULL;
    rc = http_post(c, url, sreq_s, NULL, &status, &resp, err);
    free(sreq_s);

    /* ONE way out, from here down.
     *
     * `nonce` outlives this request: the engine signs the challenge id it
     * consumed, and the entitlement below is compared against it. It used to be
     * released on two of the nine exits, and the other seven walked straight
     * past it — a transport failure, each refused HTTP class, malformed JSON, a
     * missing token, a bad signature and an absent entitlement each lost it,
     * once per attempt. A client retrying against a sick engine therefore bled
     * memory for as long as it kept trying.
     *
     * Nothing returns directly any more: set `result` and `goto done`. That is
     * the point of the single block — a branch added later cannot reintroduce
     * the leak by forgetting a free. */
    int result;
    cJSON *vr = NULL;
    cJSON *sclaims = NULL;
    cJSON *envelope = NULL;
    cJSON *jtok = NULL;
    char **features = NULL; size_t flen = 0;
    char *plan = NULL, *tier = NULL, *plan_name = NULL;
    char signed_claims_license_id[64] = {0};
    int have_signed = 0;

    if (rc != SAWABONA_SDK_OK) { result = SAWABONA_SDK_ERR; goto done; }
    /* 404 included: an unknown licence answers 404 on validate — the engine's own e2e suite asserts it. Classifying it as retryable meant the SDK retried, gave up, and then SERVED THE CACHE: a licence deleted at the engine kept working for the whole offline grace period. The challenge stage now classifies the same four statuses. */
    if (status == 400 || status == 401 || status == 403 || status == 404) {
        set_errf(err, "license invalid (HTTP %ld): %s", status, resp ? resp : "");
        record_refusal(out, status, resp);
        *invalid = 1; result = SAWABONA_SDK_ERR_INVALID; goto done;
    }
    if (status < 200 || status >= 300) {
        set_errf(err, "server returned status %ld", status);
        result = SAWABONA_SDK_ERR; goto done;
    }
    vr = cJSON_Parse(resp);
    if (!vr) { set_err(err, "invalid validation JSON"); result = SAWABONA_SDK_ERR; goto done; }
    jtok = cJSON_GetObjectItemCaseSensitive(vr, "token");
    if (!cJSON_IsString(jtok)) {
        set_err(err, "validation response missing token");
        result = SAWABONA_SDK_ERR; goto done;
    }

    /* Authoritative features/plan: the Ed25519-signed entitlement (the only
     * artifact this client can cryptographically verify, against a trust
     * anchor). It supersedes the HS256 JWT and the unsigned body. JWT-decoded
     * claims are read only with the development opt-in
     * allow_unsigned_fallback. */
    envelope = cJSON_GetObjectItemCaseSensitive(vr, "signed_entitlement");
    if (cJSON_IsObject(envelope) && c->trusted_keys_count > 0) {
        sclaims = verify_entitlement(envelope, c->trusted_kids, c->trusted_pubkeys,
                                     c->trusted_keys_count, (long long)time(NULL), err);
        if (!sclaims) { *invalid = 1; result = SAWABONA_SDK_ERR_INVALID; goto done; }
        if (assert_entitlement_is_ours(c, sclaims, nonce, NULL, 0, err) != 0) {
            *invalid = 1; result = SAWABONA_SDK_ERR_INVALID; goto done;
        }
        cJSON *jlid = cJSON_GetObjectItemCaseSensitive(sclaims, "license_id");
        if (cJSON_IsString(jlid))
            snprintf(signed_claims_license_id, sizeof signed_claims_license_id, "%s", jlid->valuestring);
        features = json_str_array(cJSON_GetObjectItemCaseSensitive(sclaims, "features"), &flen);
        cJSON *jp = cJSON_GetObjectItemCaseSensitive(sclaims, "plan");
        cJSON *jt = cJSON_GetObjectItemCaseSensitive(sclaims, "tier");
        cJSON *jpn = cJSON_GetObjectItemCaseSensitive(sclaims, "plan_name");
        if (cJSON_IsString(jp)) plan = xstrdup(jp->valuestring);
        if (cJSON_IsString(jt)) tier = xstrdup(jt->valuestring);
        if (cJSON_IsString(jpn)) plan_name = xstrdup(jpn->valuestring);
        cJSON_Delete(sclaims); sclaims = NULL;
        have_signed = 1;
    } else if (!c->allow_unsigned_fallback) {
        /* No signed entitlement (or no anchor to verify one with): a downgrade
         * attempt, or an engine that does not sign. Refused unless the
         * development opt-in is set. */
        set_err(err, "server returned no signed entitlement — refusing to downgrade to "
                     "an unsigned answer (allow_unsigned_fallback is a development-only "
                     "opt-in)");
        *invalid = 1; result = SAWABONA_SDK_ERR_INVALID; goto done;
    }
    if (!have_signed) {
        cJSON *claims = jwt_payload(jtok->valuestring);
        if (claims) {
            features = json_str_array(cJSON_GetObjectItemCaseSensitive(claims, "features"), &flen);
            cJSON *jp = cJSON_GetObjectItemCaseSensitive(claims, "plan");
            cJSON *jt = cJSON_GetObjectItemCaseSensitive(claims, "tier");
            cJSON *jpn = cJSON_GetObjectItemCaseSensitive(claims, "plan_name");
            if (cJSON_IsString(jp)) plan = xstrdup(jp->valuestring);
            if (cJSON_IsString(jt)) tier = xstrdup(jt->valuestring);
            if (cJSON_IsString(jpn)) plan_name = xstrdup(jpn->valuestring);
            cJSON_Delete(claims);
        }
    }

    cJSON *jdc = cJSON_GetObjectItemCaseSensitive(vr, "device_count");
    cJSON *jdl = cJSON_GetObjectItemCaseSensitive(vr, "device_limit");
    cJSON *jexp = cJSON_GetObjectItemCaseSensitive(vr, "expires_at");
    cJSON *jpermit = cJSON_GetObjectItemCaseSensitive(vr, "permit");
    cJSON *jquota = cJSON_GetObjectItemCaseSensitive(vr, "quota");

    /* populate result */
    out->valid = 1;
    out->status = xstrdup("success");
    out->token = xstrdup(jtok->valuestring);
    out->features = features; out->features_len = flen;
    out->source = xstrdup("online");
    out->plan = plan; out->tier = tier; out->plan_name = plan_name;
    out->device_count = cJSON_IsNumber(jdc) ? (long)jdc->valuedouble : -1;
    out->device_limit = cJSON_IsNumber(jdl) ? (long)jdl->valuedouble : -1;

    /* update client feature state (copy) */
    /* The server has just answered yes: a cache refused earlier is usable again. */
    c->cache_rejected = 0;
    c->awaiting_revalidation = 0;
    free(c->bearer); c->bearer = xstrdup(jtok->valuestring);
    free_features(c->features, c->features_len);
    c->features = calloc(flen + 1, sizeof(char *));
    for (size_t i = 0; i < flen && c->features; i++) c->features[i] = xstrdup(features[i]);
    c->features_len = c->features ? flen : 0;

    /* cache the token */
    const char *signed_license_id = NULL;
    if (have_signed && signed_claims_license_id[0]) signed_license_id = signed_claims_license_id;
    cJSON *inner = cJSON_CreateObject();
    cJSON_AddStringToObject(inner, "token", jtok->valuestring);
    cJSON *cf = cJSON_AddArrayToObject(inner, "features");
    for (size_t i = 0; i < flen; i++) cJSON_AddItemToArray(cf, cJSON_CreateString(features[i]));
    cJSON_AddStringToObject(inner, "expires_at", cJSON_IsString(jexp) ? jexp->valuestring : "");
    if (cJSON_IsString(jpermit)) cJSON_AddStringToObject(inner, "permit", jpermit->valuestring);
    if (cJSON_IsNumber(jquota)) cJSON_AddNumberToObject(inner, "quota", jquota->valuedouble);
    if (plan) cJSON_AddStringToObject(inner, "plan", plan);
    if (tier) cJSON_AddStringToObject(inner, "tier", tier);
    if (plan_name) cJSON_AddStringToObject(inner, "plan_name", plan_name);
    cJSON_AddObjectToObject(inner, "usage_deltas");
    /* The licence this entry was written for, so a cached envelope can only be
     * served back for it (see validate_from_cache). */
    if (signed_license_id) cJSON_AddStringToObject(inner, "license_id", signed_license_id);
    cJSON_AddNumberToObject(inner, "cached_at", (double)time(NULL));
    /* Persist the signed envelope so it can be re-verified on cache load. */
    if (cJSON_IsObject(envelope)) cJSON_AddItemToObject(inner, "signed_entitlement", cJSON_Duplicate(envelope, 1));
    /* Write the fresh token under the per-entry inter-process lock so a
     * concurrent usage-delta RMW cannot interleave with the atomic replace.
     * Best-effort: if the lock cannot be taken, skip caching — the online
     * validation still succeeds. */
    int lfd = cache_lock_acquire(c);
    if (lfd >= 0) {
        /* Preserve buffered offline usage across a token refresh: a fresh
         * server token carries an empty usage_deltas, so writing it verbatim
         * would silently ERASE whatever cache_bump_delta accumulated. Under the
         * SAME lock, read the existing entry (cache_load returns it in bucket
         * shape) and merge its buckets in. Every bucket keeps its idempotency key
         * VERBATIM, so a later replay of a delta the server already committed
         * still dedupes. An invalid / stale / unreadable existing entry yields
         * NULL — nothing recoverable to merge. Mirrors sawabona-sdk-py
         * TokenCache.save_token. */
        cJSON *existing = cache_load(c);
        if (existing) {
            cJSON *prior = cJSON_GetObjectItemCaseSensitive(existing, "usage_deltas");
            cJSON *dst = cJSON_GetObjectItemCaseSensitive(inner, "usage_deltas");
            if (cJSON_IsObject(prior) && cJSON_IsObject(dst)) merge_buckets_into(dst, prior);
            cJSON_Delete(existing);
        }
        cache_save(c, inner);
        cache_lock_release(lfd);
    }
    cJSON_Delete(inner);

    /* features/plan/tier/plan_name now belong to `out`; the cleanup must not
     * release them a second time. */
    features = NULL; flen = 0;
    plan = NULL; tier = NULL; plan_name = NULL;
    result = SAWABONA_SDK_OK;

done:
    cJSON_Delete(sclaims);
    cJSON_Delete(vr);
    free(resp);
    if (features) free_features(features, flen);
    free(plan); free(tier); free(plan_name);
    free(nonce);
    return result;
}

static void sleep_backoff(int attempt) {
    /* min(0.1 * 2^(attempt-1), 30) seconds. Clamp the shift: attempt is
     * caller-controlled (retry_attempts) and 1 << n is UB for n >= 31. */
    int shift = attempt - 1;
    if (shift < 0) shift = 0;
    if (shift > 30) shift = 30; /* 0.1 * 2^30 already far exceeds the 30s cap */
    double s = 0.1 * (double)(1u << shift);
    if (s > 30.0) s = 30.0;
    struct timespec ts = { (time_t)s, (long)((s - (double)(time_t)s) * 1e9) };
    nanosleep(&ts, NULL);
}

static int validate_from_cache(sawabona_client *c, sawabona_validation *out) {
    /* A cache this client already refused stays refused until the server says
     * otherwise: the fallback is not even read. */
    if (c->cache_rejected) return 0;
    cJSON *inner = cache_load(c);
    if (!inner) return 0;
    cJSON *jtok = cJSON_GetObjectItemCaseSensitive(inner, "token");
    if (!cJSON_IsString(jtok)) { cJSON_Delete(inner); return 0; }

    /* If a signed entitlement was cached and keys are pinned, RE-VERIFY it on
     * load. A forged cache entry no longer carries a valid server signature —
     * this closes the forgeable-cache-seal gap. Also enforces nbf/exp. */
    cJSON *envelope = cJSON_GetObjectItemCaseSensitive(inner, "signed_entitlement");
    cJSON *sclaims = NULL;
    if (cJSON_IsObject(envelope) && c->trusted_keys_count > 0) {
        char *verr = NULL;
        sclaims = verify_entitlement(envelope, c->trusted_kids, c->trusted_pubkeys,
                                     c->trusted_keys_count, (long long)time(NULL), &verr);
        /* verify_entitlement is ours: its error is strdup'd here, not handed
         * out by the kernel, so it goes back to libc. Freeing it with the
         * kernel's destructor would be a cross-allocator free that only looks
         * harmless while both sides share glibc's malloc. */
        sawabona_free_string(verr);
        if (!sclaims) { cJSON_Delete(inner); revoke(c); return 0; }
        cJSON *lid = cJSON_GetObjectItemCaseSensitive(inner, "license_id");
        char *cerr = NULL;
        if (assert_entitlement_is_ours(c, sclaims,
                                       NULL,
                                       cJSON_IsString(lid) ? lid->valuestring : NULL,
                                       1, &cerr) != 0) {
            sawabona_free_string(cerr);
            cJSON_Delete(sclaims); cJSON_Delete(inner); revoke(c); return 0;
        }
    } else if (!(c->allow_insecure_offline_cache && !c->is_production)) {
        /* No verifiable signed entitlement in the cached entry. Refuse the
         * offline fallback and invalidate. This covers every case that must
         * never be served offline: a pinned-but-unsigned entry, no trust anchor
         * at all, and the online development opt-in (allow_unsigned_fallback — an
         * ONLINE flag that deliberately does NOT authorize the offline cache
         * here). Serving an unsigned offline cache is possible ONLY via the
         * distinct, non-production allow_insecure_offline_cache dev flag.
         * Mirrors sawabona-sdk-py _validate_online. */
        cJSON_Delete(inner); revoke(c); return 0;
    }
    /* else: DEV-ONLY insecure offline cache (never in production). Nothing has
     * verified this token, so its own exp/nbf are the only thing left that can
     * refuse it: an expired one is refused and the entry dropped, exactly as the
     * signed path refuses an expired envelope. Without this, a token expired
     * weeks ago was served for as long as the staleness window allowed. */
    else if (!jwt_temporally_valid(jtok->valuestring, (long long)time(NULL))) {
        cJSON_Delete(inner); revoke(c); return 0;
    }

    size_t flen = 0;
    char **features;
    cJSON *jp, *jt, *jpn;
    if (sclaims) {
        features = json_str_array(cJSON_GetObjectItemCaseSensitive(sclaims, "features"), &flen);
        jp = cJSON_GetObjectItemCaseSensitive(sclaims, "plan");
        jt = cJSON_GetObjectItemCaseSensitive(sclaims, "tier");
        jpn = cJSON_GetObjectItemCaseSensitive(sclaims, "plan_name");
    } else {
        features = json_str_array(cJSON_GetObjectItemCaseSensitive(inner, "features"), &flen);
        jp = cJSON_GetObjectItemCaseSensitive(inner, "plan");
        jt = cJSON_GetObjectItemCaseSensitive(inner, "tier");
        jpn = cJSON_GetObjectItemCaseSensitive(inner, "plan_name");
    }
    out->valid = 1;
    out->status = xstrdup("cache_fallback");
    out->token = xstrdup(jtok->valuestring);
    out->features = features; out->features_len = flen;
    out->source = xstrdup("cache_fallback");
    out->plan = cJSON_IsString(jp) ? xstrdup(jp->valuestring) : NULL;
    out->tier = cJSON_IsString(jt) ? xstrdup(jt->valuestring) : NULL;
    out->plan_name = cJSON_IsString(jpn) ? xstrdup(jpn->valuestring) : NULL;
    out->device_count = -1; out->device_limit = -1;
    if (sclaims) cJSON_Delete(sclaims);

    /* mirror the online path: update the client-held feature state (independent
     * copy) so sawabona_has_feature() works after an offline fallback too. */
    free_features(c->features, c->features_len);
    c->features = calloc(flen + 1, sizeof(char *));
    for (size_t i = 0; i < flen && c->features; i++) c->features[i] = xstrdup(features[i]);
    c->features_len = c->features ? flen : 0;
    free(c->bearer); c->bearer = xstrdup(jtok->valuestring);
    /* A token is usable again: usage goes back to the server. A refusal is not
     * lifted here — only the server may do that. */
    c->awaiting_revalidation = 0;

    cJSON_Delete(inner);
    return 1;
}

int sawabona_validate(sawabona_client *c, sawabona_validation *out, char **err) {
    /* Zero the out-struct first so a caller that frees it after a NULL-arg
     * error never frees uninitialised pointers. */
    if (out) { memset(out, 0, sizeof *out); out->device_count = -1; out->device_limit = -1; }
    if (!c || !out) { set_err(err, "null argument"); return SAWABONA_SDK_ERR; }
    /* sawabona_cache_cleanup_error() describes THIS call's refusal, if any. */
    free(c->cache_cleanup_error);
    c->cache_cleanup_error = NULL;

    for (int attempt = 1; attempt <= c->retry_attempts; attempt++) {
        char *aerr = NULL; int invalid = 0;
        int rc = validate_online(c, out, &aerr, &invalid);
        if (rc == SAWABONA_SDK_OK) { sawabona_free_string(aerr); return SAWABONA_SDK_OK; }
        if (rc == SAWABONA_SDK_ERR_INVALID) {
            revoke(c); /* the denial is what is returned, whatever the disk does */
            if (err) *err = aerr; else sawabona_free_string(aerr);
            return SAWABONA_SDK_ERR_INVALID;
        }
        if (rc == SAWABONA_SDK_ERR_UPGRADE) {
            /* Not retried, and the cache is left alone: the licence is not what
             * is wrong. The kernel's own sentence reaches the caller. */
            if (err) *err = aerr; else sawabona_free_string(aerr);
            return SAWABONA_SDK_ERR_UPGRADE;
        }
        /* retryable */
        sawabona_free_string(aerr);
        if (attempt < c->retry_attempts) { sleep_backoff(attempt); continue; }
        /* exhausted → cache fallback */
        if (validate_from_cache(c, out)) return SAWABONA_SDK_OK;
        /* Neither the server nor a cache this client accepts said yes: what a
         * previous success granted must stop answering has_feature with yes.
         * Not a refusal — the cache files and the buffered usage stay. */
        free_features(c->features, c->features_len);
        c->features = NULL; c->features_len = 0;
        c->awaiting_revalidation = 1;
        set_errf(err, "license validation failed after %d attempts", c->retry_attempts);
        return SAWABONA_SDK_ERR;
    }
    set_err(err, "license validation failed");
    return SAWABONA_SDK_ERR;
}

void sawabona_validation_free(sawabona_validation *v) {
    if (!v) return;
    free(v->status); free(v->token); free(v->source); free(v->plan); free(v->tier); free(v->plan_name);
    free(v->refusal_reason);
    free_features(v->features, v->features_len);
    memset(v, 0, sizeof *v);
}

/* ---- track_usage / check_quota ----------------------------------------- */

/* Buffer one offline usage delta and REPORT whether it landed on disk.
 *
 * It returned nothing before, and every failure was silent: no cached token, a
 * lock that could not be taken, a full buffer. The caller was told the event
 * was recorded and went on.
 *
 * `idempotency_key` is the caller's key to carry VERBATIM — a re-buffer after a
 * dropped or failed response must resend the SAME key so the server dedupes
 * instead of re-billing. Units join only a bucket carrying that key; any other
 * key is its own bucket. NULL means genuinely new usage. */
static int cache_bump_delta(sawabona_client *c, const char *event_type, long quantity,
                            const char *idempotency_key) {
    int lfd = cache_lock_acquire(c);
    if (lfd < 0) return 0;
    cJSON *deltas = spool_load(c);
    if (!deltas) { cache_lock_release(lfd); return 0; }

    int cap = max_offline_usage_events();
    cJSON *list = cJSON_GetObjectItemCaseSensitive(deltas, event_type);
    int write = 0;
    if (!cJSON_IsArray(list) && cJSON_GetArraySize(deltas) >= cap) {
        /* Bound the buffer: cap distinct event types. Dropped — and the
         * caller is told so rather than left believing it was written. */
    } else {
        if (!cJSON_IsArray(list)) list = cJSON_AddArrayToObject(deltas, event_type);
        cJSON *same = (idempotency_key && idempotency_key[0]) ? find_bucket(list, idempotency_key) : NULL;
        if (same) {
            set_bucket_units(same, bucket_units(same) + quantity);
            write = 1;
        } else if (list && cJSON_GetArraySize(list) < cap) {
            char fresh[33];
            const char *k = idempotency_key;
            if (!k || !k[0]) { gen_idempotency_key(fresh); k = fresh; }
            write = cJSON_AddItemToArray(list, new_bucket(quantity, k)) ? 1 : 0;
        }
    }
    int ok = write ? spool_save(c, deltas) : 0;
    cJSON_Delete(deltas);
    cache_lock_release(lfd);
    return ok;
}

/* Atomically READ and CLEAR the buffered offline usage buckets under the SAME
 * per-entry inter-process lock the other RMW ops use. Returns a detached
 * copy of the usage_deltas object in bucket shape (caller frees with
 * cJSON_Delete) or NULL when there is nothing buffered / on failure. Because
 * the read and the clear happen under one held lock, a concurrent bump is
 * neither lost (cleared before it was written) nor double-counted (returned
 * here AND left on disk): each buffered unit is claimed by exactly one take.
 * Mirrors the Python SDK's TokenCache.take_usage_deltas. */
/* Move every buffered bucket into the in-flight section and return it, with
 * anything a previous run left in flight (caller frees with cJSON_Delete).
 *
 * The move is on disk BEFORE anything is returned, so the units are never held
 * only in memory. The function this replaced emptied the spool and handed the only copy
 * to the caller: a process that died there — or after a POST the server
 * committed but whose response was lost — lost usage the customer had really
 * consumed, silently and unrecoverably.
 *
 * Re-sending an in-flight bucket is safe: it carries the SAME idempotency key,
 * so the server dedupes on UNIQUE(license_id, idempotency_key). */
static cJSON *cache_claim_deltas(sawabona_client *c) {
    int lfd = cache_lock_acquire(c);
    if (lfd < 0) return NULL;

    cJSON *doc = spool_load_doc(c);
    if (!doc) { cache_lock_release(lfd); return NULL; }
    cJSON *buffered = cJSON_GetObjectItemCaseSensitive(doc, "usage_deltas");
    if (!cJSON_IsObject(buffered)) {
        cJSON_DeleteItemFromObjectCaseSensitive(doc, "usage_deltas");
        buffered = cJSON_AddObjectToObject(doc, "usage_deltas");
    }
    cJSON *in_flight = cJSON_GetObjectItemCaseSensitive(doc, "in_flight");
    if (!cJSON_IsObject(in_flight)) {
        cJSON_DeleteItemFromObjectCaseSensitive(doc, "in_flight");
        in_flight = cJSON_AddObjectToObject(doc, "in_flight");
    }
    if (!buffered || !in_flight) { cJSON_Delete(doc); cache_lock_release(lfd); return NULL; }

    /* An entry written before the spool existed still carries its deltas
     * inside it. Claim those too, or an upgrade strands whatever was buffered
     * at the moment it happened. */
    cJSON *inner = cache_load(c);
    int had_legacy = 0;
    if (inner) {
        cJSON *legacy = cJSON_GetObjectItemCaseSensitive(inner, "usage_deltas");
        if (cJSON_IsObject(legacy) && legacy->child) {
            cJSON *evt = NULL;
            cJSON_ArrayForEach(evt, legacy) {
                cJSON *dst = cJSON_GetObjectItemCaseSensitive(buffered, evt->string);
                if (!cJSON_IsArray(dst)) dst = cJSON_AddArrayToObject(buffered, evt->string);
                cJSON *b = NULL;
                if (dst) cJSON_ArrayForEach(b, evt) cJSON_AddItemToArray(dst, cJSON_Duplicate(b, 1));
            }
            had_legacy = 1;
        }
    }

    if (!buffered->child && !in_flight->child) {
        cJSON_Delete(doc); cJSON_Delete(inner); cache_lock_release(lfd); return NULL;
    }

    cJSON *evt = NULL;
    cJSON_ArrayForEach(evt, buffered) {
        cJSON *dst = cJSON_GetObjectItemCaseSensitive(in_flight, evt->string);
        if (!cJSON_IsArray(dst)) dst = cJSON_AddArrayToObject(in_flight, evt->string);
        cJSON *b = NULL;
        if (dst) cJSON_ArrayForEach(b, evt) cJSON_AddItemToArray(dst, cJSON_Duplicate(b, 1));
    }
    cJSON_DeleteItemFromObjectCaseSensitive(doc, "usage_deltas");
    cJSON_AddObjectToObject(doc, "usage_deltas");

    /* Not claimed until it is written: replaying what is still buffered on
     * disk would send it twice. */
    cJSON *claimed = NULL;
    if (spool_save_doc(c, doc)) {
        claimed = cJSON_DetachItemFromObjectCaseSensitive(doc, "in_flight");
        if (had_legacy && inner) {
            cJSON_DeleteItemFromObjectCaseSensitive(inner, "usage_deltas");
            cJSON_AddObjectToObject(inner, "usage_deltas");
            cache_save(c, inner);
        }
    }
    cJSON_Delete(doc);
    cJSON_Delete(inner);
    cache_lock_release(lfd);
    return claimed;
}

/* Rewrite the in-flight section: drop `key`, and when `release` is non-zero put
 * its units back in the buffer under that same key. */
static int cache_rewrite_in_flight(sawabona_client *c, const char *event_type,
                                   const char *key, long release) {
    int lfd = cache_lock_acquire(c);
    if (lfd < 0) return 0;
    cJSON *doc = spool_load_doc(c);
    if (!doc) { cache_lock_release(lfd); return 0; }

    cJSON *in_flight = cJSON_GetObjectItemCaseSensitive(doc, "in_flight");
    if (cJSON_IsObject(in_flight)) {
        cJSON *list = cJSON_GetObjectItemCaseSensitive(in_flight, event_type);
        if (cJSON_IsArray(list)) {
            int n = cJSON_GetArraySize(list);
            for (int i = n - 1; i >= 0; i--) {
                cJSON *b = cJSON_GetArrayItem(list, i);
                const char *k = bucket_key(b);
                if (k && key && strcmp(k, key) == 0) cJSON_DeleteItemFromArray(list, i);
            }
            if (!list->child) cJSON_DeleteItemFromObjectCaseSensitive(in_flight, event_type);
        }
    }

    if (release > 0) {
        cJSON *buffered = cJSON_GetObjectItemCaseSensitive(doc, "usage_deltas");
        if (!cJSON_IsObject(buffered)) {
            cJSON_DeleteItemFromObjectCaseSensitive(doc, "usage_deltas");
            buffered = cJSON_AddObjectToObject(doc, "usage_deltas");
        }
        if (buffered) {
            cJSON *list = cJSON_GetObjectItemCaseSensitive(buffered, event_type);
            if (!cJSON_IsArray(list)) list = cJSON_AddArrayToObject(buffered, event_type);
            /* Merge ONLY into a bucket carrying the same key; a different key
             * is never merged, so replay stays strictly per-key. */
            /* SET, never add: two processes can release the same in-flight
             * bucket, and adding doubled its units on every such pass. */
            cJSON *same = find_bucket(list, key);
            if (same) set_bucket_units(same, release);
            else if (list) cJSON_AddItemToArray(list, new_bucket(release, key));
        }
    }

    int ok = spool_save_doc(c, doc);
    cJSON_Delete(doc);
    cache_lock_release(lfd);
    return ok;
}

/* The server has taken it. */
static int cache_ack_delta(sawabona_client *c, const char *event_type, const char *key) {
    return cache_rewrite_in_flight(c, event_type, key, 0);
}

/* Back to the buffer under its own key. A release that does not land is not a
 * loss: the bucket stays in flight and the next claim returns it. */
static int cache_release_delta(sawabona_client *c, const char *event_type,
                               long units, const char *key) {
    return cache_rewrite_in_flight(c, event_type, key, units);
}

/* The engine's quota refusal: 429 carrying reason "quota_exhausted". Returns 1
 * and sets *resets_at (malloc'd, NULL when absent) for that one; 0 for anything
 * else — notably a 429 without a reason, which is the request throttle and is
 * retried. */
static int quota_refusal(long status, const char *resp, char **resets_at) {
    *resets_at = NULL;
    if (status != 429 || !resp) return 0;
    cJSON *j = cJSON_Parse(resp);
    if (!j) return 0;
    cJSON *r = cJSON_GetObjectItemCaseSensitive(j, "reason");
    int hit = cJSON_IsString(r) && strcmp(r->valuestring, "quota_exhausted") == 0;
    if (hit) {
        cJSON *t = cJSON_GetObjectItemCaseSensitive(j, "resets_at");
        if (cJSON_IsString(t)) *resets_at = xstrdup(t->valuestring);
    }
    cJSON_Delete(j);
    return hit;
}

/* Record one retired bucket for sawabona_take_dropped_usage(). Best-effort: an
 * allocation failure loses the REPORT, never the decision — the event is
 * already out of the spool either way. */
static void record_dropped(sawabona_client *c, const char *event_type, long units,
                           const char *idem, const char *resets_at) {
    if (!c->dropped_usage) c->dropped_usage = cJSON_CreateArray();
    cJSON *d = cJSON_CreateObject();
    if (!c->dropped_usage || !d) { cJSON_Delete(d); return; }
    cJSON_AddStringToObject(d, "event_type", event_type);
    cJSON_AddNumberToObject(d, "units", (double)units);
    cJSON_AddStringToObject(d, "idempotency_key", idem);
    cJSON_AddStringToObject(d, "reason", "quota_exhausted");
    if (resets_at) cJSON_AddStringToObject(d, "resets_at", resets_at);
    else cJSON_AddNullToObject(d, "resets_at");
    cJSON_AddItemToArray(c->dropped_usage, d);
}

/* Replay-and-clear buffered offline usage to the keyless usage endpoint before
 * the live event. Each bucket is POSTed on its own to POST
 * /api/v1/licenses/usage with the Bearer token and body {units, event_type,
 * idempotency_key}: units buffered under different keys are never summed into
 * one request. On ANY failed bucket (transport error or non-2xx) it is
 * RE-BUFFERED under its SAME key so nothing is silently lost and a later replay
 * dedupes if the server had in fact committed it — a throttle (429 with no
 * reason) included. The one exception is 429 with reason "quota_exhausted": the
 * period's allowance cannot hold the event, so it can never be counted where it
 * belongs. The bucket is retired — removed from the spool and recorded for
 * sawabona_take_dropped_usage() — instead of being replayed forever, filling the
 * buffer and, after the reset, being charged to a period it was never part of.
 * Best-effort. Mirrors the Python SDK's _replay_offline_usage. */
static void replay_offline_usage(sawabona_client *c, const char *url, const char *bearer) {
    cJSON *deltas = cache_claim_deltas(c);
    if (!deltas) return;
    cJSON *it = NULL;
    cJSON_ArrayForEach(it, deltas) {
        if (!it->string || !cJSON_IsArray(it)) continue;
        cJSON *b = NULL;
        cJSON_ArrayForEach(b, it) {
            long qty = bucket_units(b);
            const char *idem = bucket_key(b);
            if (qty == 0 || !idem) continue;
            cJSON *body = cJSON_CreateObject();
            cJSON_AddNumberToObject(body, "units", (double)qty);
            cJSON_AddStringToObject(body, "event_type", it->string);
            cJSON_AddStringToObject(body, "idempotency_key", idem);
            char *body_s = cJSON_PrintUnformatted(body); cJSON_Delete(body);
            if (!body_s) { cache_release_delta(c, it->string, qty, idem); continue; }

            long status = 0; char *resp = NULL, *rerr = NULL;
            int rc = http_post(c, url, body_s, bearer, &status, &resp, &rerr);
            free(body_s); sawabona_free_string(rerr);
            char *resets_at = NULL;
            if (rc == SAWABONA_SDK_OK && quota_refusal(status, resp, &resets_at)) {
                free(resp);
                cache_ack_delta(c, it->string, idem);
                record_dropped(c, it->string, qty, idem, resets_at);
                free(resets_at);
                continue;
            }
            free(resp);
            if (rc != SAWABONA_SDK_OK || status < 200 || status >= 300) {
                /* Server unreachable again or rejected the replay — released
                 * back to the buffer under its SAME idempotency key, so the
                 * next replay is deduped if the server had in fact committed
                 * this POST and only the response was lost. */
                cache_release_delta(c, it->string, qty, idem);
                continue;
            }
            /* Acknowledged, and only now removed. Everything between the claim
             * and this line is recoverable: the bucket is on disk, in flight,
             * under the key the server deduped on. */
            cache_ack_delta(c, it->string, idem);
        }
    }
    cJSON_Delete(deltas);
}

int sawabona_track_usage(sawabona_client *c, const char *event_type, long quantity,
                         const char *metadata_json, sawabona_usage *out, char **err) {
    /* Zero the out-struct first so a NULL-arg error never leaves the caller
     * with uninitialised pointers to free. */
    if (out) { memset(out, 0, sizeof *out); out->current_usage = -1; out->usage_limit = -1; }
    if (!c || !event_type || !out) { set_err(err, "null argument"); return SAWABONA_SDK_ERR; }

    /* Keyless usage contract: the licence is derived server-side from the
     * validate-issued Bearer JWT the client already holds, so the plaintext
     * key never appears in the URL. Body is exactly {units, event_type}
     * (metadata is dropped); `quantity` maps to `units`. Mirrors the Python
     * SDK's keyless track_usage. */
    /* Fresh idempotency key for THIS live event: if the server
     * commits but the response is lost (curl reports a transport error), the
     * delta is re-buffered under this same key below, so the later replay dedupes
     * instead of double-billing. */
    char live_idem[33];
    gen_idempotency_key(live_idem);

    cJSON *body = cJSON_CreateObject();
    cJSON_AddNumberToObject(body, "units", (double)quantity);
    cJSON_AddStringToObject(body, "event_type", event_type);
    cJSON_AddStringToObject(body, "idempotency_key", live_idem);
    (void)metadata_json; /* no longer sent under the keyless contract */

    if (c->awaiting_revalidation) {
        /* The last validation found neither server nor usable cache: the
         * cached token is not this client's to send. Keep the event for the
         * replay after the next successful validation. */
        if (!cache_bump_delta(c, event_type, quantity, live_idem)) {
            cJSON_Delete(body);
            set_err(err, "usage could not be tracked: the licence awaits revalidation AND "
                         "the event could not be recorded locally, so it is lost "
                         "unless you retry it");
            return SAWABONA_SDK_ERR;
        }
        cJSON_Delete(body);
        out->status = xstrdup("offline");
        out->message = xstrdup("Usage tracked locally");
        return SAWABONA_SDK_ERR_USAGE;
    }
    char *body_s = cJSON_PrintUnformatted(body); cJSON_Delete(body);

    if (ensure_curl_ready(err) != 0) { free(body_s); return SAWABONA_SDK_ERR; }

    char url[1400];
    snprintf(url, sizeof url, "%s/api/v1/licenses/usage", c->server_url);
    /* Authorization: Bearer <token> — the token the last accepted validation
     * returned, held in memory. It used to be re-read from the token file on
     * every call, so a validation the engine had just granted sent its usage
     * unauthenticated whenever the cache could not be written, and a token
     * file removed underneath did the same. The file is read only by a
     * client that has not validated yet in this process (a restart tracking
     * usage before its first validation), and never by one that refused its
     * cache. */
    char *tok = c->bearer ? xstrdup(c->bearer) : NULL;
    if (!tok && !c->cache_rejected) {
        cJSON *inner = cache_load(c);
        if (inner) {
            cJSON *jt = cJSON_GetObjectItemCaseSensitive(inner, "token");
            if (cJSON_IsString(jt)) tok = xstrdup(jt->valuestring);
            cJSON_Delete(inner);
        }
    }

    /* Replay-and-clear any usage buffered while offline BEFORE the live event
     * so the server does not permanently undercount and the local buffer does
     * not grow without bound. Uses the same Bearer token / keyless
     * endpoint; failed items are re-buffered inside. */
    replay_offline_usage(c, url, tok);

    long status = 0; char *resp = NULL;
    int rc = http_post(c, url, body_s, tok, &status, &resp, err);
    free(body_s); free(tok);

    if (rc != SAWABONA_SDK_OK) {
        /* transport error → record locally under the live idempotency key so a
         * later replay dedupes if the server actually committed this POST but the
         * response was lost. */
        if (!cache_bump_delta(c, event_type, quantity, live_idem)) {
            /* "Tracked locally" was returned whatever happened, including when
             * nothing had been written. The caller then dropped an event it
             * believed was safe. */
            set_err(err, "usage could not be tracked: the server is unreachable AND "
                         "the event could not be recorded locally, so it is lost "
                         "unless you retry it");
            return SAWABONA_SDK_ERR;
        }
        out->status = xstrdup("offline");
        out->message = xstrdup("Usage tracked locally");
        if (err) { sawabona_free_string(*err); *err = NULL; }
        return SAWABONA_SDK_ERR_USAGE;
    }
    {
        char *resets_at = NULL;
        if (quota_refusal(status, resp, &resets_at)) {
            /* Nothing was counted, and the event is NOT buffered: it can never
             * be counted in this period. */
            free(resp);
            set_errf(err, "usage quota exhausted; the allowance resets at %s",
                     resets_at ? resets_at : "an unknown time");
            out->status = xstrdup("quota_exhausted");
            out->message = xstrdup(err && *err ? *err : "usage quota exhausted");
            free(c->quota_resets_at);
            c->quota_resets_at = resets_at;
            return SAWABONA_SDK_ERR_QUOTA_EXHAUSTED;
        }
    }
    if (status == 401 || status == 403) {
        set_errf(err, "usage tracking authorization failed: %ld", status);
        free(resp); return SAWABONA_SDK_ERR;
    }
    if (status < 200 || status >= 300) {
        set_errf(err, "usage tracking failed: %ld", status);
        free(resp); return SAWABONA_SDK_ERR;
    }
    cJSON *j = cJSON_Parse(resp); free(resp);
    cJSON *js = j ? cJSON_GetObjectItemCaseSensitive(j, "status") : NULL;
    cJSON *jm = j ? cJSON_GetObjectItemCaseSensitive(j, "message") : NULL;
    cJSON *jcu = j ? cJSON_GetObjectItemCaseSensitive(j, "current_usage") : NULL;
    cJSON *jul = j ? cJSON_GetObjectItemCaseSensitive(j, "usage_limit") : NULL;
    out->status = xstrdup(cJSON_IsString(js) ? js->valuestring : "ok");
    out->message = xstrdup(cJSON_IsString(jm) ? jm->valuestring : "");
    out->current_usage = cJSON_IsNumber(jcu) ? (long)jcu->valuedouble : -1;
    out->usage_limit = cJSON_IsNumber(jul) ? (long)jul->valuedouble : -1;
    cJSON_Delete(j);
    return SAWABONA_SDK_OK;
}

void sawabona_usage_free(sawabona_usage *u) {
    if (!u) return;
    free(u->status); free(u->message);
    memset(u, 0, sizeof *u);
}

/* Which SIGNED limit an event type is measured against. The engine signs
 * `entitlements.limits`; anything not named here has no signed limit. */
/* Buffered units for an event, WHEREVER they are.
 *
 * The spool holds what is buffered now; an entry written before the spool
 * existed may still carry some until the next take drains it. A quota that
 * counted only one of the two would let usage through — which is precisely
 * what moving the buffer out of the entry caused until this was added. */
static long buffered_units_all(sawabona_client *c, const cJSON *inner,
                               const char *event_type) {
    long total = buffered_units(inner, event_type);
    /* Both sections. In-flight buckets are units the customer HAS used and the
     * server has not yet acknowledged; a quota that stops seeing them for the
     * length of a replay FAILS OPEN — it lets through exactly what it exists to
     * stop. */
    const char *sections[2] = { "usage_deltas", "in_flight" };
    for (int i = 0; i < 2; i++) {
        cJSON *spooled = spool_section(c, sections[i]);
        if (spooled) {
            cJSON *list = cJSON_GetObjectItemCaseSensitive(spooled, event_type);
            cJSON *b = NULL;
            if (cJSON_IsArray(list)) cJSON_ArrayForEach(b, list) total += bucket_units(b);
            cJSON_Delete(spooled);
        }
    }
    return total;
}

/* Which signed limit each event type is counted against. One table, so the
 * limit of a spelling and the spellings of a limit cannot disagree. */
static const struct { const char *event; const char *limit; } SIGNED_LIMITS[] = {
    { "api_call", "api_calls_month" }, { "api_calls", "api_calls_month" },
    { "device", "devices" },           { "devices", "devices" },
};

static const char *signed_limit_for_event(const char *event_type) {
    for (size_t i = 0; i < sizeof SIGNED_LIMITS / sizeof SIGNED_LIMITS[0]; i++)
        if (strcmp(event_type, SIGNED_LIMITS[i].event) == 0) return SIGNED_LIMITS[i].limit;
    return NULL;
}

/* The units buffered under every spelling that shares `limit_name`: "api_call"
 * and "api_calls" are one allowance, so usage buffered under either counts
 * against it. Each bucket keeps its spelling and its key; the replay is
 * untouched. */
static long buffered_units_shared(sawabona_client *c, const cJSON *inner, const char *limit_name) {
    long total = 0;
    for (size_t i = 0; i < sizeof SIGNED_LIMITS / sizeof SIGNED_LIMITS[0]; i++)
        if (strcmp(SIGNED_LIMITS[i].limit, limit_name) == 0)
            total += buffered_units_all(c, inner, SIGNED_LIMITS[i].event);
    return total;
}

/* Optimistic local pre-check: can `quantity` more units of `event_type` fit
 * under the signed limit, as far as this client knows? Not the engine's
 * answer — see the header: it counts only what this client buffered offline,
 * and the engine's quota_exhausted refusal on track_usage is the decision.
 *
 * The allowance comes from the SIGNED entitlement, never from the cache file's
 * own `quota`: that file is sealed with a key derivable on this machine, so the
 * number deciding a limit was the limited party's to edit. The envelope is
 * re-verified exactly as an offline validation re-verifies it, and the limit is
 * read from `entitlements.limits`. Fails closed when nothing signed says what
 * this licence may do. */
int sawabona_check_quota(sawabona_client *c, const char *event_type, long quantity) {
    if (!c || !event_type) return 0;
    if (c->cache_rejected) return 0; /* refused by this client; only an online validation lifts it */
    cJSON *inner = cache_load(c);
    if (!inner) return 0;

    int allowed = 0;
    const char *limit_name = signed_limit_for_event(event_type);
    cJSON *envelope = cJSON_GetObjectItemCaseSensitive(inner, "signed_entitlement");
    if (limit_name && cJSON_IsObject(envelope) && c->trusted_keys_count > 0) {
        char *verr = NULL;
        cJSON *sclaims = verify_entitlement(envelope, c->trusted_kids, c->trusted_pubkeys,
                                            c->trusted_keys_count, (long long)time(NULL), &verr);
        sawabona_free_string(verr);
        if (sclaims) {
            cJSON *lid = cJSON_GetObjectItemCaseSensitive(inner, "license_id");
            char *cerr = NULL;
            /* A cache read, so the licence-key binding is required here for the
             * same reason it is on the offline validation path. */
            if (assert_entitlement_is_ours(c, sclaims, NULL,
                                           cJSON_IsString(lid) ? lid->valuestring : NULL,
                                           1, &cerr) == 0) {
                cJSON *ent = cJSON_GetObjectItemCaseSensitive(sclaims, "entitlements");
                cJSON *limits = ent ? cJSON_GetObjectItemCaseSensitive(ent, "limits") : NULL;
                cJSON *limit = limits ? cJSON_GetObjectItemCaseSensitive(limits, limit_name) : NULL;
                if (cJSON_IsNull(limit)) {
                    allowed = 1; /* signed as unlimited */
                } else if (cJSON_IsNumber(limit)) {
                    double current = (double)buffered_units_shared(c, inner, limit_name);
                    allowed = (current + (double)quantity <= limit->valuedouble) ? 1 : 0;
                }
            }
            sawabona_free_string(cerr);
            cJSON_Delete(sclaims);
        }
    }
    cJSON_Delete(inner);
    return allowed;
}

int sawabona_has_feature(sawabona_client *c, const char *feature) {
    if (!c || !feature) return 0;
    for (size_t i = 0; i < c->features_len; i++)
        if (c->features[i] && strcmp(c->features[i], feature) == 0) return 1;
    return 0;
}
