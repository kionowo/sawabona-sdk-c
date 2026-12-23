/* The offline licence token verifier.
 *
 * 1. The shared Known-Answer Test, READ from the engine's
 *    docs/security/offline_token_kat.json (argv[1]): every accepted case
 *    yields its payload, every refused case its exact reason. The vectors are
 *    never transcribed here; a missing file fails the run.
 * 2. Edge cases the KAT does not carry, on tokens this test signs itself, each
 *    pinned to what the Rust and Python SDKs answer.
 * 3. The README (argv[2]) names, in backticks, every code the header and the
 *    source can raise. */
#define _GNU_SOURCE
#include "sawabona.h"

#include <cjson/cJSON.h>
#include <sodium.h>

#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int failures = 0;

#define FAIL(...) do { fprintf(stderr, "FAIL: " __VA_ARGS__); fputc('\n', stderr); failures++; } while (0)

static char *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)n + 1);
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) { fclose(f); free(buf); return NULL; }
    fclose(f);
    buf[n] = '\0';
    if (len) *len = (size_t)n;
    return buf;
}

/* Run the verifier; returns its rc and hands over the three strings. */
static int verify(const char *env, size_t len, const char *const *kids, const char *const *keys,
                  size_t nkeys, const char *slug, long long now,
                  char **licence, char **reason, char **err) {
    return sawabona_verify_offline_token(env, len, kids, keys, nkeys, slug, now,
                                         licence, reason, err);
}

/* Expect a refusal with `want`, or acceptance when want is NULL. Returns the
 * licence JSON on acceptance (caller frees), else NULL. */
static char *expect(const char *name, const char *env, size_t len, const char *const *kids,
                    const char *const *keys, size_t nkeys, const char *slug, long long now,
                    const char *want) {
    char *licence = NULL, *reason = NULL, *err = NULL;
    int rc = verify(env, len, kids, keys, nkeys, slug, now, &licence, &reason, &err);
    if (want) {
        if (rc != SAWABONA_SDK_ERR_INVALID || !reason || strcmp(reason, want) != 0)
            FAIL("%s: want %s, got rc=%d reason=%s err=%s", name, want, rc,
                 reason ? reason : "(null)", err ? err : "(null)");
        else if (!err || !*err)
            FAIL("%s: refused with no message", name);
        if (licence) FAIL("%s: a refusal set the licence", name);
        sawabona_free_string(licence);
        licence = NULL;
    } else if (rc != SAWABONA_SDK_OK || !licence) {
        FAIL("%s: want accepted, got rc=%d reason=%s err=%s", name, rc,
             reason ? reason : "(null)", err ? err : "(null)");
    } else if (reason || err) {
        FAIL("%s: accepted but reason/err set", name);
    }
    sawabona_free_string(reason);
    sawabona_free_string(err);
    return licence;
}

static long long utc(const char *s) {
    struct tm tm = {0};
    if (sscanf(s, "%4d-%2d-%2dT%2d:%2d:%2dZ", &tm.tm_year, &tm.tm_mon, &tm.tm_mday,
               &tm.tm_hour, &tm.tm_min, &tm.tm_sec) != 6) return -1;
    tm.tm_year -= 1900; tm.tm_mon -= 1;
    return (long long)timegm(&tm);
}

/* ---- 1. the shared KAT --------------------------------------------------- */

static void run_kat(const char *path) {
    char *text = slurp(path, NULL);
    if (!text) {
        FAIL("the offline-token KAT %s is missing. Check out kionowo/sawabona beside this "
             "repository (or set SAWABONA_FFI_DIR); this test never skips.", path);
        return;
    }
    cJSON *kat = cJSON_Parse(text);
    free(text);
    cJSON *jkid = cJSON_GetObjectItemCaseSensitive(kat, "kid");
    cJSON *jpk = cJSON_GetObjectItemCaseSensitive(kat, "pubkey_b64");
    cJSON *accepted = cJSON_GetObjectItemCaseSensitive(kat, "accepted");
    cJSON *refused = cJSON_GetObjectItemCaseSensitive(kat, "refused");
    if (!cJSON_IsString(jkid) || !cJSON_IsString(jpk) || !cJSON_IsArray(accepted) ||
        !cJSON_IsArray(refused) || !cJSON_GetArraySize(accepted) || !cJSON_GetArraySize(refused)) {
        FAIL("the KAT %s lacks kid, pubkey_b64, accepted or refused", path);
        cJSON_Delete(kat);
        return;
    }
    const char *kids[] = {jkid->valuestring};
    const char *keys[] = {jpk->valuestring};
    static const char *const codes[] = {
        SAWABONA_OFFLINE_TOKEN_UNREADABLE, SAWABONA_OFFLINE_TOKEN_UNKNOWN_KEY,
        SAWABONA_OFFLINE_TOKEN_SIGNATURE_INVALID, SAWABONA_OFFLINE_TOKEN_UNSUPPORTED,
        SAWABONA_OFFLINE_TOKEN_WRONG_PRODUCT, SAWABONA_OFFLINE_TOKEN_NOT_YET_VALID,
        SAWABONA_OFFLINE_TOKEN_EXPIRED,
    };
    int ran = 0;

    for (int pass = 0; pass < 2; pass++) {
        cJSON *cases = pass == 0 ? accepted : refused;
        cJSON *c;
        cJSON_ArrayForEach(c, cases) {
            const char *name = cJSON_GetObjectItemCaseSensitive(c, "name")->valuestring;
            /* Three forms: `envelope` (encode it as JSON), `envelope_text`
             * (the string as it is), `envelope_b64` (the decoded bytes). */
            cJSON *jtext = cJSON_GetObjectItemCaseSensitive(c, "envelope_text");
            cJSON *jb64 = cJSON_GetObjectItemCaseSensitive(c, "envelope_b64");
            char *env;
            size_t env_len;
            if (cJSON_IsString(jb64)) {
                size_t n = strlen(jb64->valuestring);
                env = malloc(n + 1);
                if (sodium_base642bin((unsigned char *)env, n, jb64->valuestring, n, NULL, &env_len,
                                      NULL, sodium_base64_VARIANT_ORIGINAL) != 0) {
                    FAIL("KAT %s: envelope_b64 is not base64", name);
                    free(env);
                    continue;
                }
            } else {
                env = cJSON_IsString(jtext)
                    ? strdup(jtext->valuestring)
                    : cJSON_PrintUnformatted(cJSON_GetObjectItemCaseSensitive(c, "envelope"));
                env_len = strlen(env);
            }
            long long now = (long long)cJSON_GetObjectItemCaseSensitive(c, "now")->valuedouble;
            const char *slug = cJSON_GetObjectItemCaseSensitive(c, "product_slug")->valuestring;
            const char *want = NULL;
            if (pass == 1) {
                want = cJSON_GetObjectItemCaseSensitive(c, "reason")->valuestring;
                int known = 0;
                for (size_t i = 0; i < sizeof codes / sizeof *codes; i++)
                    known |= strcmp(codes[i], want) == 0;
                if (!known) FAIL("KAT %s: reason %s is not one of the seven codes", name, want);
            }
            char *licence = expect(name, env, env_len, kids, keys, 1, slug, now, want);
            if (licence) {
                cJSON *got = cJSON_Parse(licence);
                cJSON *payload = cJSON_GetObjectItemCaseSensitive(c, "payload");
                static const char *const strs[] = {"license_id", "license_key_hash", "tenant_id",
                                                   "product_slug", "plan_slug", "tier"};
                for (size_t i = 0; i < 6; i++) {
                    cJSON *g = cJSON_GetObjectItemCaseSensitive(got, strs[i]);
                    cJSON *w = cJSON_GetObjectItemCaseSensitive(payload, strs[i]);
                    if (!cJSON_IsString(g) || strcmp(g->valuestring, w->valuestring) != 0)
                        FAIL("KAT %s: %s differs", name, strs[i]);
                }
                cJSON *gk = cJSON_GetObjectItemCaseSensitive(got, "kid");
                if (!cJSON_IsString(gk) || strcmp(gk->valuestring, jkid->valuestring) != 0)
                    FAIL("KAT %s: kid differs", name);
                static const char *const times[] = {"issued_at", "expires_at"};
                for (size_t i = 0; i < 2; i++) {
                    cJSON *g = cJSON_GetObjectItemCaseSensitive(got, times[i]);
                    long long w = utc(cJSON_GetObjectItemCaseSensitive(payload, times[i])->valuestring);
                    if (!cJSON_IsNumber(g) || (long long)g->valuedouble != w)
                        FAIL("KAT %s: %s is not %lld", name, times[i], w);
                }
                cJSON *gs = cJSON_GetObjectItemCaseSensitive(got, "scope");
                cJSON *ws = cJSON_GetObjectItemCaseSensitive(payload, "scope");
                int same = ws && !cJSON_IsNull(ws) ? cJSON_Compare(gs, ws, 1) : cJSON_IsNull(gs);
                if (!same) FAIL("KAT %s: scope differs", name);
                /* Absent metadata is no entry; absent quantity is none. */
                cJSON *gm = cJSON_GetObjectItemCaseSensitive(got, "metadata");
                cJSON *wm = cJSON_GetObjectItemCaseSensitive(payload, "metadata");
                cJSON *empty = cJSON_CreateObject();
                if (!cJSON_IsObject(gm) || !cJSON_Compare(gm, wm && !cJSON_IsNull(wm) ? wm : empty, 1))
                    FAIL("KAT %s: metadata differs", name);
                cJSON_Delete(empty);
                cJSON *gq = cJSON_GetObjectItemCaseSensitive(got, "quantity");
                cJSON *wq = cJSON_GetObjectItemCaseSensitive(payload, "quantity");
                if (wq && !cJSON_IsNull(wq) ? !cJSON_IsNumber(gq) || gq->valuedouble != wq->valuedouble
                                            : !cJSON_IsNull(gq))
                    FAIL("KAT %s: quantity differs", name);
                cJSON *ga = cJSON_GetObjectItemCaseSensitive(got, "max_activations");
                cJSON *wa = cJSON_GetObjectItemCaseSensitive(payload, "max_activations");
                /* Absent when the token states none: never written as null. */
                if (wa && !cJSON_IsNull(wa) ? !cJSON_IsNumber(ga) || ga->valuedouble != wa->valuedouble
                                            : ga != NULL)
                    FAIL("KAT %s: max_activations differs", name);
                cJSON_Delete(got);
                sawabona_free_string(licence);
            }
            free(env);
            ran++;
        }
    }
    printf("offline-token KAT: %d accepted + %d refused cases from %s\n",
           cJSON_GetArraySize(accepted), cJSON_GetArraySize(refused), path);
    if (ran != cJSON_GetArraySize(accepted) + cJSON_GetArraySize(refused)) FAIL("KAT: cases skipped");
    cJSON_Delete(kat);
}

/* ---- 2. edge cases on tokens signed here --------------------------------- */

static unsigned char SK[crypto_sign_SECRETKEYBYTES];
static char PK_B64[64];
static const char *KIDS[] = {"edge-1"};
static const char *KEYS[] = {PK_B64};

static char *b64(const unsigned char *bin, size_t n) {
    size_t cap = sodium_base64_encoded_len(n, sodium_base64_VARIANT_ORIGINAL);
    char *out = malloc(cap);
    sodium_bin2base64(out, cap, bin, n, sodium_base64_VARIANT_ORIGINAL);
    return out;
}

/* An envelope over `payload`, signed with SK. `head` is the text before
 * payload_b64, so a case can change the envelope's version or kid. */
static char *seal(const char *payload, const char *head) {
    unsigned char sig[crypto_sign_BYTES];
    crypto_sign_detached(sig, NULL, (const unsigned char *)payload, strlen(payload), SK);
    char *pl = b64((const unsigned char *)payload, strlen(payload));
    char *sg = b64(sig, sizeof sig);
    size_t n = strlen(head) + strlen(pl) + strlen(sg) + 64;
    char *env = malloc(n);
    snprintf(env, n, "{%s\"payload_b64\":\"%s\",\"signature\":\"%s\"}", head, pl, sg);
    free(pl); free(sg);
    return env;
}

#define HEAD "\"schema_version\":1,\"kid\":\"edge-1\","
#define FIELDS "\"license_id\":\"l\",\"license_key_hash\":\"h\",\"tenant_id\":\"t\"," \
               "\"product_slug\":\"p\",\"plan_slug\":\"p_pro\",\"tier\":\"tier1\""
#define TYPE "\"token_type\":\"offline_license_token_v1\""
#define WINDOW "\"issued_at\":\"2024-02-29T12:00:00Z\",\"expires_at\":\"2030-01-01T00:00:00Z\""
#define GOOD "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW "}"
#define NOW 1709208000LL

static void edge(const char *name, const char *payload, const char *head, const char *want) {
    char *env = seal(payload, head);
    free(expect(name, env, strlen(env), KIDS, KEYS, 1, "p", NOW, want));
    free(env);
}

static void edge_raw(const char *name, const char *env, const char *want) {
    free(expect(name, env, strlen(env), KIDS, KEYS, 1, "p", NOW, want));
}

static void run_edges(void) {
    unsigned char seed[crypto_sign_SEEDBYTES], pk[crypto_sign_PUBLICKEYBYTES];
    for (size_t i = 0; i < sizeof seed; i++) seed[i] = (unsigned char)(i * 3 + 1);
    crypto_sign_seed_keypair(pk, SK, seed);
    char *pkb = b64(pk, sizeof pk);
    snprintf(PK_B64, sizeof PK_B64, "%s", pkb);
    free(pkb);

    const char *U = SAWABONA_OFFLINE_TOKEN_UNREADABLE, *X = SAWABONA_OFFLINE_TOKEN_UNSUPPORTED;

    /* A leap day parses, to the second the Rust SDK pins; no scope is null. */
    char *env = seal(GOOD, HEAD);
    char *lic = expect("leap_day", env, strlen(env), KIDS, KEYS, 1, "p", NOW, NULL);
    if (lic) {
        cJSON *o = cJSON_Parse(lic);
        if ((long long)cJSON_GetObjectItemCaseSensitive(o, "issued_at")->valuedouble != 1709208000LL)
            FAIL("leap_day: issued_at is not 1709208000");
        if (!cJSON_IsNull(cJSON_GetObjectItemCaseSensitive(o, "scope")))
            FAIL("leap_day: an absent scope is not null");
        cJSON_Delete(o);
        free(lic);
    }

    /* Exactly at the limit is read; one byte over is not. */
    size_t base = strlen(env);
    char *big = malloc(SAWABONA_OFFLINE_TOKEN_MAX_BYTES + 2);
    memcpy(big, env, base);
    memset(big + base, ' ', SAWABONA_OFFLINE_TOKEN_MAX_BYTES + 1 - base);
    free(expect("at_max_bytes", big, SAWABONA_OFFLINE_TOKEN_MAX_BYTES, KIDS, KEYS, 1, "p", NOW, NULL));
    free(expect("over_max_bytes", big, SAWABONA_OFFLINE_TOKEN_MAX_BYTES + 1, KIDS, KEYS, 1, "p", NOW, U));
    free(big);

    /* The length is the caller's: bytes after it are not read. */
    char *tail = malloc(base + 8);
    memcpy(tail, env, base);
    memcpy(tail + base, "garbage", 8);
    free(expect("length_bounds_the_read", tail, base, KIDS, KEYS, 1, "p", NOW, NULL));
    free(expect("trailing_characters", tail, base + 7, KIDS, KEYS, 1, "p", NOW, U));
    free(tail);
    free(env);

    edge("non_leap_feb_29",
         "{\"schema_version\":1," TYPE "," FIELDS ",\"issued_at\":\"2023-02-29T00:00:00Z\","
         "\"expires_at\":\"2030-01-01T00:00:00Z\"}", HEAD, U);
    edge("hour_24",
         "{\"schema_version\":1," TYPE "," FIELDS ",\"issued_at\":\"2024-02-29T24:00:00Z\","
         "\"expires_at\":\"2030-01-01T00:00:00Z\"}", HEAD, U);
    edge("offset_not_z",
         "{\"schema_version\":1," TYPE "," FIELDS ",\"issued_at\":\"2024-02-29T12:00:00+00:00\","
         "\"expires_at\":\"2030-01-01T00:00:00Z\"}", HEAD, U);

    /* The envelope version must be an integer literal, at least 0. */
    edge("envelope_version_float", GOOD, "\"schema_version\":1.0,\"kid\":\"edge-1\",", U);
    edge("envelope_version_negative", GOOD, "\"schema_version\":-1,\"kid\":\"edge-1\",", U);
    edge("envelope_version_string", GOOD, "\"schema_version\":\"1\",\"kid\":\"edge-1\",", U);
    edge("envelope_version_leading_zero", GOOD, "\"schema_version\":01,\"kid\":\"edge-1\",", U);
    edge("envelope_version_2", GOOD, "\"schema_version\":2,\"kid\":\"edge-1\",", X);
    /* A key spelled with an escape is the same key. */
    edge("escaped_key", GOOD, "\"schema\\u005fversion\":1,\"kid\":\"edge-1\",", NULL);

    /* The payload's version: an integer 1, nothing that merely equals it. */
    edge("payload_version_float", "{\"schema_version\":1.0," TYPE "," FIELDS "," WINDOW "}", HEAD, X);
    edge("payload_version_true", "{\"schema_version\":true," TYPE "," FIELDS "," WINDOW "}", HEAD, X);
    edge("payload_token_type_number", "{\"schema_version\":1,\"token_type\":1," FIELDS "," WINDOW "}", HEAD, X);
    edge("payload_without_token_type", "{\"schema_version\":1," FIELDS "," WINDOW "}", HEAD, U);
    edge("payload_not_object", "[1]", HEAD, U);
    edge("payload_tier_number",
         "{\"schema_version\":1," TYPE ",\"license_id\":\"l\",\"license_key_hash\":\"h\","
         "\"tenant_id\":\"t\",\"product_slug\":\"p\",\"plan_slug\":\"p_pro\",\"tier\":1," WINDOW "}", HEAD, U);

    /* scope: null or an array of strings. */
    edge("scope_null", "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"scope\":null}", HEAD, NULL);
    edge("scope_empty", "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"scope\":[]}", HEAD, NULL);
    edge("scope_number", "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"scope\":[1]}", HEAD, U);
    edge("scope_string", "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"scope\":\"all\"}", HEAD, U);

    /* A NUL is part of the string, as in the Rust and Python SDKs: a slug
     * holding one is another product, and a field the verifier ignores may
     * hold one. */
    edge("nul_in_slug",
         "{\"schema_version\":1," TYPE ",\"license_id\":\"l\",\"license_key_hash\":\"h\","
         "\"tenant_id\":\"t\",\"product_slug\":\"p\\u0000x\",\"plan_slug\":\"p_pro\",\"tier\":\"t\"," WINDOW "}",
         HEAD, SAWABONA_OFFLINE_TOKEN_WRONG_PRODUCT);
    edge("nul_in_ignored_field",
         "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"note\":\"a\\u0000b\"}", HEAD, NULL);
    edge("nul_in_timestamp",
         "{\"schema_version\":1," TYPE "," FIELDS ",\"issued_at\":\"2024-02-29T12:00:00Z\\u0000\","
         "\"expires_at\":\"2030-01-01T00:00:00Z\"}", HEAD, U);
    edge_raw("nul_in_payload_b64",
             "{\"schema_version\":1,\"kid\":\"edge-1\",\"payload_b64\":\"e30=\\u0000\",\"signature\":\"\"}", U);
    /* ... and is handed back escaped, not cut short. */
    env = seal("{\"schema_version\":1," TYPE ",\"license_id\":\"l\\u0000m\",\"license_key_hash\":\"h\","
               "\"tenant_id\":\"t\",\"product_slug\":\"p\",\"plan_slug\":\"p_pro\",\"tier\":\"t\","
               WINDOW ",\"scope\":[\"a\\\"b\"]}", HEAD);
    lic = expect("nul_in_license_id", env, strlen(env), KIDS, KEYS, 1, "p", NOW, NULL);
    if (lic && (!strstr(lic, "\"license_id\":\"l\\u0000m\"") || !strstr(lic, "\"scope\":[\"a\\\"b\"]")))
        FAIL("nul_in_license_id: licence JSON is %s", lic);
    free(lic);
    free(env);
    /* An escaped surrogate pair is one character, decoded to its UTF-8: the
     * emoji U+1F600 comes back as F0 9F 98 80. */
    env = seal("{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"scope\":[\"\\ud83d\\ude00\"]}", HEAD);
    lic = expect("surrogate_pair_kept", env, strlen(env), KIDS, KEYS, 1, "p", NOW, NULL);
    if (lic && !strstr(lic, "\"scope\":[\"\xf0\x9f\x98\x80\"]"))
        FAIL("surrogate_pair_kept: licence JSON is %s", lic);
    free(lic);
    free(env);
    /* Not UTF-8 anywhere is unreadable. */
    edge("not_utf8", "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"note\":\"\xc3\x28\"}", HEAD, U);
    edge("utf8_kept", "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"note\":\"\xc3\xa9\"}", HEAD, NULL);

    /* quantity: a whole number from 1 to the largest signed 32-bit int. */
    edge("quantity_max", "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"quantity\":2147483647}", HEAD, NULL);
    edge("quantity_over_int32", "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"quantity\":2147483648}", HEAD, U);
    edge("quantity_negative", "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"quantity\":-1}", HEAD, U);
    edge("quantity_null", "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"quantity\":null}", HEAD, NULL);
    /* max_activations: the same rule. */
    edge("max_activations_max", "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"max_activations\":2147483647}", HEAD, NULL);
    edge("max_activations_over_int32", "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"max_activations\":2147483648}", HEAD, U);
    edge("max_activations_negative", "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"max_activations\":-1}", HEAD, U);
    edge("max_activations_null", "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"max_activations\":null}", HEAD, NULL);
    /* metadata: null is no entry; a nested object is not a string. */
    edge("metadata_nested", "{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"metadata\":{\"a\":{}}}", HEAD, U);
    env = seal("{\"schema_version\":1," TYPE "," FIELDS "," WINDOW ",\"metadata\":null,\"quantity\":7}", HEAD);
    lic = expect("metadata_null", env, strlen(env), KIDS, KEYS, 1, "p", NOW, NULL);
    if (lic && (!strstr(lic, "\"metadata\":{}") || !strstr(lic, "\"quantity\":7")
                || strstr(lic, "max_activations")))
        FAIL("metadata_null: licence JSON is %s", lic);
    free(lic);
    free(env);
    /* The first year is 0001. */
    edge("year_one",
         "{\"schema_version\":1," TYPE "," FIELDS ",\"issued_at\":\"0001-01-01T00:00:00Z\","
         "\"expires_at\":\"2030-01-01T00:00:00Z\"}", HEAD, NULL);

    /* Base64: standard alphabet with padding, nothing else. */
    edge_raw("payload_b64_urlsafe",
             "{\"schema_version\":1,\"kid\":\"edge-1\",\"payload_b64\":\"-_-_\",\"signature\":\"\"}", U);
    edge_raw("signature_short",
             "{\"schema_version\":1,\"kid\":\"edge-1\",\"payload_b64\":\"e30=\",\"signature\":\"AAAA\"}", U);
    edge_raw("not_an_object", "[]", U);
    edge_raw("empty", "", U);

    /* The last key pinned under a kid counts. */
    char other[64];
    unsigned char opk[crypto_sign_PUBLICKEYBYTES], osk[crypto_sign_SECRETKEYBYTES];
    crypto_sign_keypair(opk, osk);
    char *ob = b64(opk, sizeof opk);
    snprintf(other, sizeof other, "%s", ob);
    free(ob);
    env = seal(GOOD, HEAD);
    const char *two_kids[] = {"edge-1", "edge-1"};
    const char *old_then_new[] = {other, PK_B64};
    const char *new_then_old[] = {PK_B64, other};
    free(expect("last_pin_wins", env, strlen(env), two_kids, old_then_new, 2, "p", NOW, NULL));
    free(expect("last_pin_wins_refuses", env, strlen(env), two_kids, new_then_old, 2, "p", NOW,
                SAWABONA_OFFLINE_TOKEN_SIGNATURE_INVALID));

    /* A malformed pinned key is the caller's error: SAWABONA_SDK_ERR, no code. */
    const char *bad[] = {"AAAA"};
    char *licence = NULL, *reason = NULL, *err = NULL;
    int rc = verify(env, strlen(env), KIDS, bad, 1, "p", NOW, &licence, &reason, &err);
    if (rc != SAWABONA_SDK_ERR || reason || licence || !err)
        FAIL("malformed_pin: want SAWABONA_SDK_ERR with no reason, got rc=%d", rc);
    sawabona_free_string(err);
    sawabona_free_string(reason);
    rc = verify(env, strlen(env), KIDS, KEYS, 1, NULL, NOW, &licence, &reason, &err);
    if (rc != SAWABONA_SDK_ERR || reason) FAIL("null_product: want SAWABONA_SDK_ERR");
    sawabona_free_string(err);
    /* Every out-parameter may be NULL. */
    if (verify(env, strlen(env), KIDS, KEYS, 1, "p", NOW, NULL, NULL, NULL) != SAWABONA_SDK_OK)
        FAIL("null_outs: accepted token refused");
    if (verify(env, strlen(env), KIDS, KEYS, 1, "q", NOW, NULL, NULL, NULL) != SAWABONA_SDK_ERR_INVALID)
        FAIL("null_outs: wrong product accepted");
    free(env);
}

/* ---- 3. the README names every code --------------------------------------- */

static void scan_codes(const char *path, const char *readme, int at_least) {
    char *text = slurp(path, NULL);
    if (!text) { FAIL("cannot read %s", path); return; }
    regex_t re;
    regcomp(&re, "\"(offline_token_[a-z_]+)\"", REG_EXTENDED);
    regmatch_t m[2];
    int found = 0;
    for (const char *p = text; regexec(&re, p, 2, m, 0) == 0; p += m[0].rm_eo) {
        char quoted[96];
        int n = (int)(m[1].rm_eo - m[1].rm_so);
        snprintf(quoted, sizeof quoted, "`%.*s`", n, p + m[1].rm_so);
        if (!strstr(readme, quoted)) FAIL("README.md does not list %s, which %s raises", quoted, path);
        found++;
    }
    regfree(&re);
    free(text);
    if (found < at_least) FAIL("%s names %d offline-token codes, fewer than %d", path, found, at_least);
}

static void run_readme(const char *readme_path) {
    char *readme = slurp(readme_path, NULL);
    if (!readme) { FAIL("cannot read %s", readme_path); return; }
    /* The header defines the seven; the source raises them through those
     * macros, and any code it spells out itself must be listed too. */
    scan_codes("include/sawabona.h", readme, 7);
    scan_codes("src/sawabona.c", readme, 0);
    free(readme);
}

int main(int argc, char **argv) {
    const char *kat = argc > 1 ? argv[1] : "../sawabona/docs/security/offline_token_kat.json";
    const char *readme = argc > 2 ? argv[2] : "README.md";
    if (sodium_init() < 0) { fprintf(stderr, "libsodium init failed\n"); return 1; }
    run_kat(kat);
    run_edges();
    run_readme(readme);
    if (failures) { fprintf(stderr, "test_offline_token: %d failure(s)\n", failures); return 1; }
    printf("test_offline_token: OK\n");
    return 0;
}
