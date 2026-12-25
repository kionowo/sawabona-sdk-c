/*
 * A consumer's first program against an extracted sawabona-sdk-c archive.
 * The release workflow builds it with the README's pkg-config and CMake
 * commands, from a clean directory, and runs it.
 *
 * It needs no network and no licence. It checks known answers:
 *   - the proof kernel's golden GPV proof, the vector the Rust, Python and
 *     TypeScript SDKs pin (sawabona_proof.h, libsawabona_proof_ffi);
 *   - the signed-entitlement KAT every SDK verifies, through this SDK
 *     (sawabona.h, libsawabona, libsodium);
 *   - a client for the hosted engine constructs (libcurl, cJSON) and, with no
 *     licence cached, grants nothing.
 *
 *   cc -std=c11 sawabona_smoke.c $(pkg-config --cflags --libs sawabona-sdk)
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sawabona.h"
#include "sawabona_proof.h"

static const char *KAT_GPV_HEX =
    "433b67c2c12e1d10ec6851de975731af7b5dd74e525c2428257b0a9ef9ddad9e";

/* sawabona/docs/security/entitlement_kat.json */
static const char *KAT_ENVELOPE =
    "{\"schema_version\":1,\"kid\":\"ed25519-catalog-1\","
    "\"payload_b64\":\"eyJzY2hlbWFfdmVyc2lvbiI6MSwidG9rZW5fdHlwZSI6ImVudGl0bGVtZW50X3YxIiwia2lkIjoiZWQyNTUxOS1jYXRhbG9nLTEiLCJsaWNlbnNlX2lkIjoiMTExMTExMTEtMTExMS0xMTExLTExMTEtMTExMTExMTExMTExIiwidGVuYW50X2lkIjoidGVuYW50LWFiYyIsInByb2R1Y3Rfc2x1ZyI6IndpZGdldCIsInBsYW4iOiJoYXJtb255IiwicGxhbl9uYW1lIjoiSGFybW9ueSIsImZlYXR1cmVzIjpbImhhcm1vbnkiXSwiZGV2aWNlX2hhc2giOiJkZXZpY2UtaGFzaC14eXoiLCJjaGFsbGVuZ2Vfbm9uY2UiOiJjaGFsbGVuZ2UtMTIzIiwianRpIjoianRpLTAwMDEiLCJpYXQiOjE3ODEyNTg0MDAsIm5iZiI6MTc4MTI1ODQwMCwiZXhwIjoxNzgxNDMxMjAwfQ==\","
    "\"signature\":\"DFLcY+1xz7AvafUgl4+L1b7FT4Fk4nSge4huX61HC7OTPzg9bbNIBVQiK4x2rv09KxtdHBs7ulPEQc8wAxfFBQ==\"}";
static const char *KAT_PUBKEY = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";
static const char *KAT_KID = "ed25519-catalog-1";
#define KAT_NOW (1781258400LL + 3600)

static int failures = 0;

static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) failures++;
}

/* Standard base64 -> lowercase hex; 0 on malformed input. */
static int b64_to_hex(const char *in, char *hex, size_t cap) {
    static const char *a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    static const char *d = "0123456789abcdef";
    unsigned int acc = 0;
    int bits = 0;
    size_t n = 0;
    for (; *in && *in != '='; in++) {
        const char *p = strchr(a, *in);
        if (!p) return 0;
        acc = ((acc << 6) | (unsigned int)(p - a)) & 0xffffu;
        bits += 6;
        if (bits >= 8) {
            unsigned int byte;
            bits -= 8;
            byte = (acc >> bits) & 0xffu;
            if (n + 3 > cap) return 0;
            hex[n++] = d[byte >> 4];
            hex[n++] = d[byte & 0xf];
        }
    }
    hex[n] = '\0';
    return 1;
}

int main(void) {
    char *proof = NULL, *gpv = NULL, *err = NULL, *claims = NULL;
    char hex[256] = {0};

    /* 1. The kernel. */
    check(sawabona_abi_version() == 2, "kernel ABI generation 2");
    int rc = sawabona_compute_proof_v2(
        "SAW-KAT-FIXED-KEY", "kat-device-hash", "chal_kat0000000001", 7654321ULL,
        "[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}]", 1, 1, &proof, &gpv, &err);
    check(rc == SAWABONA_OK && gpv && b64_to_hex(gpv, hex, sizeof hex) &&
              strcmp(hex, KAT_GPV_HEX) == 0,
          "GPV proof matches the golden KAT vector");
    sawabona_string_free(proof);
    sawabona_string_free(gpv);
    sawabona_string_free(err);
    err = NULL;

    /* 2. The SDK verifies the signed-entitlement KAT. */
    const char *kids[1] = {KAT_KID};
    const char *keys[1] = {KAT_PUBKEY};
    rc = sawabona_verify_entitlement(KAT_ENVELOPE, kids, keys, 1, KAT_NOW, &claims, &err);
    check(rc == SAWABONA_SDK_OK && claims &&
              strstr(claims, "\"plan\":\"harmony\"") != NULL,
          "entitlement KAT verifies and recovers its claims");
    sawabona_free_string(claims);
    sawabona_free_string(err);
    err = NULL;

    /* 3. A client for the hosted engine: its key is built in. */
    char dir[] = "/tmp/sawabona-smoke-XXXXXX";
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }
    sawabona_config cfg = {0};
    cfg.server_url = "https://api.sawabona.dev";
    cfg.license_key = "saw_smoke";
    cfg.product_slug = "smoke";
    cfg.cache_dir = dir;
    sawabona_client *c = sawabona_client_new(&cfg, &err);
    check(c != NULL, "a client for the hosted engine constructs");
    if (c) {
        check(sawabona_client_trusts_kid(c, SAWABONA_HOSTED_KID) == 1,
              "it trusts the hosted engine's key");
        check(sawabona_check_quota(c, "api_call", 1) == 0 &&
                  sawabona_has_feature(c, "anything") == 0,
              "with no licence cached it grants nothing");
        sawabona_client_free(c);
    } else {
        fprintf(stderr, "%s\n", err ? err : "?");
    }
    sawabona_free_string(err);
    rmdir(dir);

    if (failures) {
        printf("%d check(s) failed\n", failures);
        return 1;
    }
    printf("all checks passed\n");
    return 0;
}
