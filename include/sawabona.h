/*
 * sawabona.h — C SDK for the Sawabona licensing platform.
 *
 * Behaviourally identical to the other Sawabona SDKs: the geometric
 * proof is computed by the shared `sawabona-proof` kernel through its C ABI
 * (libsawabona_proof_ffi), so proofs are byte-identical by construction. This
 * SDK adds the online-first validation flow, usage tracking with offline-delta
 * fallback, a local quota check and an HMAC-sealed token cache.
 *
 * Memory: every `char *` / array returned through an out-parameter is owned by
 * the caller and released by the matching `*_free` function. Functions that can
 * fail take a `char **err`; on failure they return non-zero and (when err is
 * non-NULL) set *err to a malloc'd message the caller frees with
 * sawabona_free_string().
 */
#ifndef SAWABONA_H
#define SAWABONA_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Result codes. */
#define SAWABONA_SDK_OK            0
#define SAWABONA_SDK_ERR           1  /* generic / transport / server error (retryable) */
#define SAWABONA_SDK_ERR_INVALID   2  /* license invalid: HTTP 400/401/403/404 at challenge or validate (NOT retryable) */
#define SAWABONA_SDK_ERR_USAGE     3  /* offline: usage recorded locally only */
/* The engine speaks a version of the proof exchange this build does not
 * implement. NOT retryable, and NOT a licence refusal.
 *
 * It used to come back as SAWABONA_SDK_ERR, which `sawabona_validate` treats as
 * transient: the whole exchange was retried, the kernel's "unsupported proof
 * protocol version" was replaced by "license validation failed after N
 * attempts", and then the CACHE WAS SERVED. A client too old to speak the
 * protocol went on working, and the one action an operator could take was in a
 * string that had been thrown away.
 *
 * Appended, never inserted: a caller switching on these keeps its meaning. */
#define SAWABONA_SDK_ERR_UPGRADE   4
/* The plan's usage allowance for the current billing period is used up: the
 * engine answered 429 with reason "quota_exhausted". Returned only by
 * sawabona_track_usage. Nothing was counted and the event is NOT buffered: sent
 * again in this period it is refused again, and sent after the reset it would
 * be charged to a period it was never part of. out->status is
 * "quota_exhausted"; sawabona_quota_resets_at() gives the reset date. NOT
 * retryable until then. A 429 without a reason is the request throttle and
 * comes back as SAWABONA_SDK_ERR. Appended, like ERR_UPGRADE. */
#define SAWABONA_SDK_ERR_QUOTA_EXHAUSTED 5

/* The hosted engine's trust anchor, embedded in the binary.
 *
 * A client whose server_url host is SAWABONA_HOSTED_HOST (exact match,
 * case-insensitive) trusts this key in addition to anything pinned; for any
 * other host nothing is added. Embedded rather than fetched: a licence's
 * adversary is the machine's own user, who can install a CA and answer any
 * https request, so a key fetched at run time anchors nothing.
 *
 * Canonical source: docs/hosted-trust-anchors.json in the engine repository
 * (sawabona). Rotating: add the new key there and here, release, wait for
 * adoption, then remove the old one. */
#define SAWABONA_HOSTED_HOST            "api.sawabona.dev"
#define SAWABONA_HOSTED_KID             "ed25519-catalog-1"
#define SAWABONA_HOSTED_ALGORITHM       "Ed25519"
#define SAWABONA_HOSTED_PUBLIC_KEY_B64  "wgojmtGrKj6wPEg6f+edNf2Ughlc+gJ2hC0f0mi5PDo="

/* Opaque client handle. */
typedef struct sawabona_client sawabona_client;

/* Construction config. Zero-initialise then set fields; 0 / NULL selects the
 * documented default. server_url, license_key, product_slug are required. */
typedef struct {
    const char *server_url;      /* required; trailing '/' is stripped */
    const char *license_key;     /* required */
    const char *product_slug;    /* required */
    const char *tenant_id;       /* unused; kept so the struct layout does not change */
    const char *cache_dir;       /* default $HOME/.sawabona_license_cache */
    int offline_grace_hours;     /* default 72 */
    int retry_attempts;          /* default 3 */
    int timeout_seconds;         /* default 10 */
    int enable_telemetry;        /* unused; kept so the struct layout does not change */
    /* Pinned Ed25519 trust anchors for verifying the signed entitlement.
     * Parallel arrays of length trusted_keys_count: trusted_kids[i] maps to
     * trusted_pubkeys_b64[i] (base64, 32-byte public key). Pin current + next
     * for rotation; embed them in the build, never fetch them at run time.
     *
     * Not needed for the hosted engine: for SAWABONA_HOSTED_HOST the client
     * already trusts SAWABONA_HOSTED_KID, and pins are merged with it (a pin
     * under the same kid is the one used). A self-hosted engine publishes its
     * key at GET /api/v1/catalog/public-key.
     *
     * Signed entitlements are required by default: an answer with no signed
     * entitlement, or one that does not verify, is SAWABONA_SDK_ERR_INVALID,
     * and a client with no trust anchor at all (not the hosted engine,
     * nothing pinned) is refused by sawabona_client_new unless
     * allow_unsigned_fallback is set. */
    const char *const *trusted_kids;
    const char *const *trusted_pubkeys_b64;
    size_t trusted_keys_count;
    /* DEV-ONLY: when non-zero, an ONLINE answer with no signed entitlement is
     * accepted (its JWT claims are read, trusting TLS alone), and a client with
     * no trust anchor may be built. It never serves an unsigned offline cache
     * (see allow_insecure_offline_cache). Default 0. Refused by
     * sawabona_client_new when SAWABONA_ENVIRONMENT is production, prod or
     * staging. */
    int allow_unsigned_fallback;
    /* Signed-entitlement posture. Signed entitlements are required everywhere,
     * not only in production:
     *   0  (default) and 1 = required: no trust anchor and no development
     *        opt-in fails construction;
     *  -1  = DEV-ONLY opt-out, the same as allow_unsigned_fallback = 1, and
     *        refused like it when SAWABONA_ENVIRONMENT is production, prod or
     *        staging. */
    int require_signed;
    /* DEV-ONLY escape hatch: when non-zero, permit serving an UNSIGNED
     * (non-verified) offline cache — a signed envelope is still preferred and
     * re-verified when present, but an entry with no verifiable entitlement is
     * served instead of being refused. Nothing has verified such a token, so
     * its own exp/nbf claims still apply: a token that has expired, is not yet
     * valid, or cannot be decoded is refused and the entry dropped. This is
     * DISTINCT from
     * allow_unsigned_fallback (an ONLINE-only development knob): the online flag
     * NEVER authorizes an unsigned offline cache, and this flag NEVER relaxes
     * the online path. Default 0. Refused when SAWABONA_ENVIRONMENT is
     * production, prod or staging (sawabona_client_new returns NULL) — an
     * unsigned offline cache is
     * forgeable at rest. Pin an Ed25519 key for signature-verified offline
     * tokens instead.
     *
     * A new field is APPENDED after this one so the byte offsets of every
     * field above stay fixed for other-language mirrors (e.g. the Ada record)
     * that map this struct field-by-field. */
    int allow_insecure_offline_cache;
    /* DEV-ONLY: accept an "http://" server_url. Loopback addresses ONLY, and
     * sawabona_client_new refuses it whenever SAWABONA_ENVIRONMENT is
     * production, prod or staging. Without it an "http://" URL is refused at construction — the
     * licence key travels in the request body of every challenge and validate,
     * so plain HTTP hands it to anyone on the path, and TLS is also what makes
     * "the engine said so" mean anything.
     *
     * IMPORTANT — ABI: this field is now the LAST member of sawabona_config.
     * Any future field MUST be appended AFTER it. */
    int allow_insecure_http;
} sawabona_config;

/* Validation outcome. Free with sawabona_validation_free(). */
typedef struct {
    int valid;                   /* 1 if status is success/valid */
    char *status;                /* "success" | "cache_fallback" */
    char *token;                 /* JWT */
    char **features;             /* feature flags (from the verified signed entitlement) */
    size_t features_len;
    char *source;                /* "online" | "cache_fallback" */
    char *plan;                  /* plan SLUG ("app_pro"); may be NULL */
    /* Commercial LEVEL ("tier0".."tier3"); may be NULL. Every product's plan
     * at a given rank shares one tier, so the level alone cannot identify a
     * plan. NULL means UNKNOWN, never a level inferred from the slug. */
    char *tier;
    char *plan_name;             /* may be NULL */
    long device_count;           /* -1 if unknown */
    long device_limit;           /* -1 if unknown */
    /* Set only on SAWABONA_SDK_ERR_INVALID — WHICH refusal it was.
     *
     * The engine's five licence refusals are `license_expired`,
     * `license_revoked`, `license_suspended`, `license_pending_activation` and
     * `license_not_found`, and FOUR OF THEM ANSWER HTTP 400. A caller holding
     * only the status cannot tell "renew this licence" from "acknowledge the
     * replacement key, which is one call". The code is stable and never
     * reworded once published; the sentence in *err is free to change and is
     * for display.
     *
     * NULL / 0 means the refusal did not arrive in the engine's envelope —
     * absent, not "unknown": nobody has named that one yet, and inventing a
     * code a caller would branch on is worse than admitting it.
     *
     * On SAWABONA_SDK_OK both are NULL / 0. Freed by
     * sawabona_validation_free() like every other pointer here. */
    char *refusal_reason;
    long refusal_status;         /* 0 if unknown */
} sawabona_validation;

/* Usage-tracking outcome. Free with sawabona_usage_free(). */
typedef struct {
    char *status;                /* "ok" | "offline" | server status */
    char *message;
    long current_usage;          /* -1 if unknown */
    long usage_limit;            /* -1 if unknown */
} sawabona_usage;

/* Build a client. Returns NULL on bad config (sets *err), including:
 *   - a client with no trust anchor (not SAWABONA_HOSTED_HOST, nothing
 *     pinned) and no development opt-in;
 *   - any development opt-in (allow_unsigned_fallback, require_signed = -1,
 *     allow_insecure_offline_cache, allow_insecure_http) in production.
 * Production is SAWABONA_ENVIRONMENT, trimmed and case-insensitive, equal to
 * production, prod or staging (empty counts as unset). It is the only
 * environment variable this SDK reads for it. */
sawabona_client *sawabona_client_new(const sawabona_config *cfg, char **err);
void sawabona_client_free(sawabona_client *c);

/* 1 when the client verifies entitlements signed under `kid` — pinned, or the
 * hosted engine's embedded key for SAWABONA_HOSTED_HOST — else 0. */
int sawabona_client_trusts_kid(const sawabona_client *c, const char *kid);

/* Online-first validation with retry + cache fallback. On SAWABONA_SDK_OK,
 * *out is populated (free with sawabona_validation_free). On
 * SAWABONA_SDK_ERR_INVALID *err is set and the licence is dropped as by
 * sawabona_invalidate_cache(): features first, then the cache files. A cached
 * entitlement the SDK will not serve is dropped the same way. After either,
 * this client reads no cache (no fallback, no check_quota) until an online
 * validation succeeds. A file left on disk is reported by
 * sawabona_cache_cleanup_error(); the return code stays the refusal. */
int sawabona_validate(sawabona_client *c, sawabona_validation *out, char **err);
void sawabona_validation_free(sawabona_validation *v);

/* Track a usage event. metadata_json may be NULL. On transport failure the
 * delta is recorded locally and SAWABONA_SDK_ERR_USAGE is returned with
 * out->status == "offline". When the period's allowance is used up it returns
 * SAWABONA_SDK_ERR_QUOTA_EXHAUSTED and does not record the event.
 *
 * Before the live event, usage buffered earlier is replayed. A buffered event
 * the engine refuses with "quota_exhausted" is removed from the buffer and
 * never sent again; sawabona_take_dropped_usage() reports it. A throttle or a
 * network error keeps it for the next call, under the same key. */
int sawabona_track_usage(sawabona_client *c, const char *event_type, long quantity,
                         const char *metadata_json, sawabona_usage *out, char **err);
void sawabona_usage_free(sawabona_usage *u);

/* Optimistic local pre-check: 1 if another `quantity` units fit under the
 * signed limit as far as this client knows, else 0. NOT the engine's answer:
 * it compares the signed monthly limit with the usage this client buffered
 * offline and has not sent yet, and does not see what the engine already
 * counted this period (usage acknowledged earlier, other devices, the month
 * rolling over). It can answer 1 to an event the engine then refuses with
 * SAWABONA_SDK_ERR_QUOTA_EXHAUSTED from sawabona_track_usage, which is the
 * decision. Use it to skip work that is certainly over the limit, never to
 * prove there is room. Always 0 while this client's cache is refused (see
 * sawabona_validate). */
int sawabona_check_quota(sawabona_client *c, const char *event_type, long quantity);

/* True if the last successful validation granted `feature`. False after a
 * refusal or sawabona_invalidate_cache(), until a validation succeeds. */
int sawabona_has_feature(sawabona_client *c, const char *feature);

/* Drop the licence: the held features first, then the cached token and usage
 * spool on disk. The cache stays unusable to this client until an online
 * validation succeeds. Returns SAWABONA_SDK_OK, or SAWABONA_SDK_ERR when a file
 * could not be removed (the licence is dropped either way; the reason is on
 * sawabona_cache_cleanup_error()). */
int sawabona_invalidate_cache(sawabona_client *c);

/* Why the cached licence files of the last refusal were not removed, or NULL
 * when they were. Set by sawabona_invalidate_cache(), and by
 * sawabona_validate() when it refuses (a server denial, or a cached
 * entitlement it would not serve) — reset at the start of each validate. The
 * refusal itself is still what validate returns: this never replaces it. The
 * client already grants nothing from those files; they are worth reporting
 * because another process, or the next start, could still find them. Owned by
 * the client; valid until the next call on it. */
const char *sawabona_cache_cleanup_error(const sawabona_client *c);

/* The reset date (RFC 3339) carried by the last SAWABONA_SDK_ERR_QUOTA_EXHAUSTED
 * that sawabona_track_usage returned, or NULL when there was none or the engine
 * sent none. Owned by the client; valid until the next call on it. */
const char *sawabona_quota_resets_at(const sawabona_client *c);

/* Hand over, and forget, the buffered usage events the engine refused for good
 * ("quota_exhausted") during a replay. They are already out of the offline
 * buffer and will never be sent again. *out_json is a JSON array (free with
 * sawabona_free_string), "[]" when there are none; each element is
 * {"event_type","units","idempotency_key","reason","resets_at"} with resets_at
 * null when the engine sent none. Each event is reported once. */
int sawabona_take_dropped_usage(sawabona_client *c, char **out_json, char **err);

/* Free a message returned via a `char **err` out-parameter. */
void sawabona_free_string(char *s);

/* Verify an Ed25519 signed-entitlement envelope (JSON string) against pinned
 * public keys (parallel arrays kids[i] -> pubkeys_b64[i], base64 32-byte key).
 * On success returns SAWABONA_SDK_OK and, when out_claims_json != NULL, sets
 * *out_claims_json to the verified claims as a JSON string (free with
 * sawabona_free_string). On ANY failure returns SAWABONA_SDK_ERR_INVALID and
 * sets *err (free with sawabona_free_string). now_unix is unix seconds; the
 * call enforces the nbf/exp window. Exposed for testing and reuse; the client
 * applies it automatically with its trust anchors. */
int sawabona_verify_entitlement(const char *envelope_json,
                                const char *const *kids,
                                const char *const *pubkeys_b64,
                                size_t nkeys,
                                long long now_unix,
                                char **out_claims_json,
                                char **err);

/* ---- Offline licence token (no network) ------------------------------------
 *
 * A machine with no network gets its licence as a file: the offline token the
 * engine issues to POST /api/v1/licenses/{id}/offline-token (the vendor's
 * operator) or POST /api/v1/licenses/self/offline-token (the holder, where the
 * plan allows). It is one JSON envelope {schema_version, payload_b64,
 * signature, kid}, whose signature is Ed25519 over the decoded bytes of
 * payload_b64.
 *
 * sawabona_verify_offline_token reads it with nothing but the bytes, the
 * pinned keys and the clock. It needs no client and opens no connection.
 *
 *   envelope, envelope_len  the file's bytes (need not be NUL-terminated).
 *   kids, pubkeys_b64, nkeys
 *                           pinned keys, parallel arrays: kids[i] names
 *                           pubkeys_b64[i], a base64 32-byte Ed25519 key. Pass
 *                           them in code. Never read them from a file or the
 *                           environment the holder controls, and never fetch
 *                           them: a key the program obtains at run time is no
 *                           anchor on a machine its holder owns. When a kid is
 *                           pinned twice, the last one counts.
 *   product_slug            the product this build is.
 *   now_unix                the current time, unix seconds.
 *
 * Returns:
 *   SAWABONA_SDK_OK          the token holds. When out_licence_json is non-NULL,
 *                            *out_licence_json is a JSON object with "kid",
 *                            "license_id", "license_key_hash", "tenant_id",
 *                            "product_slug", "plan_slug", "tier", "issued_at" and
 *                            "expires_at" (unix-second integers), "scope": null
 *                            for the whole product, or an array of strings
 *                            naming what of it the licence covers, "metadata":
 *                            an object of strings ({} when the token has none),
 *                            "quantity": an integer of at least 1, or null, and
 *                            "max_activations": the machines the licence may
 *                            run on (the engine's "Max activations"), an
 *                            integer of at least 1, present only when the
 *                            token states a ceiling. A reader of this object
 *                            skips any key it does not know, whatever its
 *                            type: a later version adds keys.
 *   SAWABONA_SDK_ERR_INVALID the token is refused. *out_reason is one of the
 *                            seven SAWABONA_OFFLINE_TOKEN_* codes below and
 *                            *err a sentence for display.
 *   SAWABONA_SDK_ERR         a caller error, before any token is read: a NULL
 *                            argument, or a pinned key that is not 32 bytes of
 *                            base64. *out_reason stays NULL.
 * Every returned string is freed with sawabona_free_string. Any of the three
 * out-parameters may be NULL.
 *
 * The checks run in this order and the first failure is the refusal:
 *   1. at most 64 KiB, strict JSON in UTF-8 with no key written twice in one
 *      object and no lone surrogate escape, the four envelope fields with
 *      their types (schema_version a non-negative integer),
 *      payload_b64 and signature in canonical standard base64 with padding, a
 *      64-byte signature
 *                                                   -> offline_token_unreadable
 *   2. kid is a pinned key                          -> offline_token_unknown_key
 *   3. the signature verifies over the decoded payload
 *                                                   -> offline_token_signature_invalid
 *   4. the payload is a JSON object holding schema_version and token_type,
 *      with no key written twice in one object (at any depth, metadata
 *      included) and no lone surrogate escape
 *                                                   -> offline_token_unreadable
 *   5. schema_version 1 in the envelope and the payload, token_type
 *      "offline_license_token_v1"                   -> offline_token_unsupported
 *   6. license_id, license_key_hash, tenant_id, product_slug, plan_slug, tier,
 *      issued_at and expires_at are strings, scope absent, null or an array of
 *      strings, metadata absent, null or an object of strings, quantity and
 *      max_activations each absent, null or a whole number from 1 to
 *      2147483647, issued_at and expires_at YYYY-MM-DDTHH:MM:SSZ with a year
 *      from 0001
 *                                                   -> offline_token_unreadable
 *   7. product_slug is the product passed           -> offline_token_wrong_product
 *   8. now is not more than 300 s before issued_at  -> offline_token_not_yet_valid
 *   9. now is before expires_at                     -> offline_token_expired
 *
 * A string may hold an escaped NUL; the licence JSON writes it back escaped.
 *
 * The same checks, in the same order and with the same codes, as every other
 * Sawabona SDK; every SDK is held to the Known-Answer Test
 * sawabona/docs/security/offline_token_kat.json. */

/* The stable refusal codes, in the order the checks run. Never reworded. */
#define SAWABONA_OFFLINE_TOKEN_UNREADABLE        "offline_token_unreadable"
#define SAWABONA_OFFLINE_TOKEN_UNKNOWN_KEY       "offline_token_unknown_key"
#define SAWABONA_OFFLINE_TOKEN_SIGNATURE_INVALID "offline_token_signature_invalid"
#define SAWABONA_OFFLINE_TOKEN_UNSUPPORTED       "offline_token_unsupported"
#define SAWABONA_OFFLINE_TOKEN_WRONG_PRODUCT     "offline_token_wrong_product"
#define SAWABONA_OFFLINE_TOKEN_NOT_YET_VALID     "offline_token_not_yet_valid"
#define SAWABONA_OFFLINE_TOKEN_EXPIRED           "offline_token_expired"

/* Envelope and payload schema_version this SDK reads. */
#define SAWABONA_OFFLINE_TOKEN_SCHEMA_VERSION 1
/* The payload's token_type. */
#define SAWABONA_OFFLINE_TOKEN_TYPE "offline_license_token_v1"
/* How far now may be before issued_at and still be accepted. */
#define SAWABONA_OFFLINE_CLOCK_SKEW_SECONDS 300
/* The largest envelope read. An engine envelope is under 2 KiB. */
#define SAWABONA_OFFLINE_TOKEN_MAX_BYTES (64 * 1024)

int sawabona_verify_offline_token(const char *envelope, size_t envelope_len,
                                  const char *const *kids,
                                  const char *const *pubkeys_b64,
                                  size_t nkeys,
                                  const char *product_slug,
                                  long long now_unix,
                                  char **out_licence_json,
                                  char **out_reason,
                                  char **err);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* SAWABONA_H */
