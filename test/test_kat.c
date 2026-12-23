/* Verifiable offline tests for the C SDK:
 *  - KAT: the proof computed through the kernel C ABI matches the same golden
 *    GPV vector the Rust/Python/TS SDKs pin → byte-identical by construction;
 *  - the client constructs offline (device-hash derivation links the FFI), and
 *    the local-only paths (check_quota / has_feature with no cache) behave.
 * The networked validate()/track_usage() flow is exercised against a live
 * gateway in integration, not here (no server in unit scope). */
#include "sawabona.h"
#include "sawabona_proof.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *EXPECTED_KAT_GPV_HEX =
    "433b67c2c12e1d10ec6851de975731af7b5dd74e525c2428257b0a9ef9ddad9e";

static void hexlify(const unsigned char *b, size_t n, char *out) {
    static const char *H = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2*i] = H[b[i] >> 4]; out[2*i+1] = H[b[i] & 0xf]; }
    out[2*n] = '\0';
}

/* minimal base64 decode for the test assertion */
static size_t b64dec(const char *in, unsigned char *out) {
    int t[256]; for (int i=0;i<256;i++) t[i]=-1;
    const char *a="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (int i=0;i<64;i++) t[(unsigned char)a[i]]=i;
    /* An unsigned accumulator that keeps only the bits not yet emitted: the
     * signed, never-masked one this replaces overflowed on the seventh
     * character, which UndefinedBehaviorSanitizer reported the first time it
     * ran this file. */
    size_t o=0; unsigned int acc=0; int bits=0;
    for (const char *p=in; *p; p++) { if (*p=='=') break; int v=t[(unsigned char)*p]; if(v<0) continue;
        acc=((acc<<6)|(unsigned)v)&0xFFFFFFu; bits+=6; if(bits>=8){bits-=8; out[o++]=(acc>>bits)&0xff;} }
    return o;
}

static int test_kat(void) {
    char *proof=NULL, *gpv=NULL, *err=NULL;
    /* No target_set argument: the kernel derives the family from the bootstrap
     * secret. The golden vector is unchanged, and that is a coincidence worth
     * stating — these inputs derive `geometric_forms`, which is exactly what
     * the removed argument used to say. One family in three. A vector that
     * still matches after a protocol change is the kind of pass that gets read
     * as proof nothing changed. */
    int rc = sawabona_compute_proof_v2(
        "SAW-KAT-FIXED-KEY", "kat-device-hash", "chal_kat0000000001",
        7654321ULL, "[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}]",
        1, 1, &proof, &gpv, &err);
    if (rc != SAWABONA_OK) { fprintf(stderr, "compute failed: %s\n", err?err:"?"); return 1; }
    assert(proof && gpv);
    unsigned char raw[64]; size_t n = b64dec(gpv, raw);
    char hex[129]; hexlify(raw, n, hex);
    if (strcmp(hex, EXPECTED_KAT_GPV_HEX) != 0) {
        fprintf(stderr, "KAT mismatch:\n got %s\n exp %s\n", hex, EXPECTED_KAT_GPV_HEX);
        return 1;
    }
    sawabona_string_free(proof); sawabona_string_free(gpv); sawabona_string_free(err);
    printf("  ok: KAT GPV proof matches golden vector\n");
    return 0;
}

static int test_client_offline(void) {
    sawabona_config cfg = {0};
    cfg.server_url = "http://localhost:9/"; /* unused offline */
    cfg.allow_insecure_http = 1;
    cfg.allow_unsigned_fallback = 1;      /* no trust anchor for a local engine */
    cfg.license_key = "TEST-LICENSE-KEY";
    cfg.product_slug = "demo";
    cfg.cache_dir = "/tmp/sawabona-c-sdk-test-cache";
    char *err = NULL;
    sawabona_client *c = sawabona_client_new(&cfg, &err);
    if (!c) { fprintf(stderr, "client_new failed: %s\n", err?err:"?"); return 1; }

    /* no cached token yet → quota check denies, no features */
    assert(sawabona_check_quota(c, "api_call", 1) == 0);
    assert(sawabona_has_feature(c, "anything") == 0);

    /* bad config is rejected */
    sawabona_config bad = {0};
    char *e2 = NULL;
    assert(sawabona_client_new(&bad, &e2) == NULL);
    sawabona_free_string(e2);

    sawabona_client_free(c);
    printf("  ok: client constructs offline; local-only paths behave\n");
    return 0;
}

/* --- signed entitlement KAT (cross-impl parity anchor) ---
 * Same envelope + public key the engine and every other SDK verify
 * (see ../sawabona/docs/security/entitlement_kat.json). */
static const char *KAT_ENVELOPE =
    "{\"schema_version\":1,\"kid\":\"ed25519-catalog-1\","
    "\"payload_b64\":\"eyJzY2hlbWFfdmVyc2lvbiI6MSwidG9rZW5fdHlwZSI6ImVudGl0bGVtZW50X3YxIiwia2lkIjoiZWQyNTUxOS1jYXRhbG9nLTEiLCJsaWNlbnNlX2lkIjoiMTExMTExMTEtMTExMS0xMTExLTExMTEtMTExMTExMTExMTExIiwidGVuYW50X2lkIjoidGVuYW50LWFiYyIsInByb2R1Y3Rfc2x1ZyI6IndpZGdldCIsInBsYW4iOiJoYXJtb255IiwicGxhbl9uYW1lIjoiSGFybW9ueSIsImZlYXR1cmVzIjpbImhhcm1vbnkiXSwiZGV2aWNlX2hhc2giOiJkZXZpY2UtaGFzaC14eXoiLCJjaGFsbGVuZ2Vfbm9uY2UiOiJjaGFsbGVuZ2UtMTIzIiwianRpIjoianRpLTAwMDEiLCJpYXQiOjE3ODEyNTg0MDAsIm5iZiI6MTc4MTI1ODQwMCwiZXhwIjoxNzgxNDMxMjAwfQ==\","
    "\"signature\":\"DFLcY+1xz7AvafUgl4+L1b7FT4Fk4nSge4huX61HC7OTPzg9bbNIBVQiK4x2rv09KxtdHBs7ulPEQc8wAxfFBQ==\"}";
static const char *KAT_PUBKEY = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";
static const char *KAT_KID = "ed25519-catalog-1";
#define KAT_IAT 1781258400LL
#define KAT_EXP 1781431200LL
#define KAT_NOW (KAT_IAT + 3600)

static int verify_kat(const char *envelope, const char *kid, const char *pubkey, long long now) {
    const char *kids[1] = { kid };
    const char *keys[1] = { pubkey };
    char *claims = NULL, *err = NULL;
    int rc = sawabona_verify_entitlement(envelope, kids, keys, 1, now, &claims, &err);
    sawabona_free_string(claims); sawabona_free_string(err);
    return rc;
}

static int test_entitlement_kat(void) {
    int fails = 0;
    const char *kids[1] = { KAT_KID };
    const char *keys[1] = { KAT_PUBKEY };

    /* 1. verifies + recovers claims */
    char *claims = NULL, *err = NULL;
    int rc = sawabona_verify_entitlement(KAT_ENVELOPE, kids, keys, 1, KAT_NOW, &claims, &err);
    if (rc != SAWABONA_SDK_OK || !claims) {
        fprintf(stderr, "entitlement KAT verify failed: %s\n", err ? err : "?"); fails++;
    } else if (!strstr(claims, "11111111-1111-1111-1111-111111111111")
               || !strstr(claims, "\"plan\":\"harmony\"")
               || !strstr(claims, "device-hash-xyz")) {
        fprintf(stderr, "entitlement KAT claims unexpected: %s\n", claims); fails++;
    } else {
        printf("  ok: entitlement KAT verifies and recovers claims\n");
    }
    sawabona_free_string(claims); sawabona_free_string(err);

    /* 2. wrong key denied */
    if (verify_kat(KAT_ENVELOPE, KAT_KID, "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=", KAT_NOW) == SAWABONA_SDK_OK) {
        fprintf(stderr, "wrong key not denied\n"); fails++;
    } else printf("  ok: entitlement wrong key denied\n");

    /* 3. unknown kid denied */
    if (verify_kat(KAT_ENVELOPE, "other-kid", KAT_PUBKEY, KAT_NOW) == SAWABONA_SDK_OK) {
        fprintf(stderr, "unknown kid not denied\n"); fails++;
    } else printf("  ok: entitlement unknown kid denied\n");

    /* 4. expired denied */
    if (verify_kat(KAT_ENVELOPE, KAT_KID, KAT_PUBKEY, KAT_EXP + 1) == SAWABONA_SDK_OK) {
        fprintf(stderr, "expired not denied\n"); fails++;
    } else printf("  ok: entitlement expired denied\n");

    /* 5. not yet valid denied */
    if (verify_kat(KAT_ENVELOPE, KAT_KID, KAT_PUBKEY, KAT_IAT - 1) == SAWABONA_SDK_OK) {
        fprintf(stderr, "not-yet-valid not denied\n"); fails++;
    } else printf("  ok: entitlement not-yet-valid denied\n");

    /* 6. tampered payload denied (flip a char in payload_b64) */
    {
        size_t L = strlen(KAT_ENVELOPE);
        char *tampered = malloc(L + 1);
        memcpy(tampered, KAT_ENVELOPE, L + 1);
        char *p = strstr(tampered, "eyJ"); /* start of payload_b64 */
        if (p) { p[10] = (p[10] == 'B') ? 'A' : 'B'; }
        if (verify_kat(tampered, KAT_KID, KAT_PUBKEY, KAT_NOW) == SAWABONA_SDK_OK) {
            fprintf(stderr, "tampered payload not denied\n"); fails++;
        } else printf("  ok: entitlement tampered payload denied\n");
        free(tampered);
    }

    return fails;
}

int main(void) {
    int fails = 0;
    printf("sawabona-sdk-c tests:\n");
    fails += test_kat();
    fails += test_entitlement_kat();
    fails += test_client_offline();
    if (fails) { printf("FAILED (%d)\n", fails); return 1; }
    printf("all passed\n");
    return 0;
}
