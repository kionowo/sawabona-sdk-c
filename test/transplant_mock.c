/* See transplant_mock.h. */
#define _GNU_SOURCE
#include "transplant_mock.h"

#include "sawabona_proof.h"

#include <cjson/cJSON.h>
#include <sodium.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

static char *sha256hex(const char *s) {
    char *hex = NULL, *e = NULL;
    if (sawabona_sha256_hex((const unsigned char *)s, strlen(s), &hex, &e) != SAWABONA_OK) {
        sawabona_string_free(e);
        return NULL;
    }
    char *owned = strdup(hex);
    sawabona_string_free(hex);
    return owned;
}

static char *hmac_hex(const char *key, const char *data) {
    char *mac = NULL, *e = NULL;
    if (sawabona_hmac_sha256((const unsigned char *)key, strlen(key),
                             (const unsigned char *)data, strlen(data), &mac, &e) != SAWABONA_OK) {
        sawabona_string_free(e);
        return NULL;
    }
    char *owned = strdup(mac);
    sawabona_string_free(mac);
    return owned;
}

char *sawabona_test_device_hash(const char *product_slug) {
    char host[256] = {0};
    if (gethostname(host, sizeof host - 1) != 0) strcpy(host, "unknown");
    char in[512];
    snprintf(in, sizeof in, "%s:%s", product_slug, host);
    return sha256hex(in);
}

/* The same string every SDK computes for the licence-key binding. */
static char *key_digest(const char *license_key) {
    char in[512];
    snprintf(in, sizeof in, "sawabona-entitlement-key-binding:v1:%s", license_key);
    return sha256hex(in);
}

int sawabona_test_seed_transplant(const char *cache_dir,
                                  const char *license_key,
                                  const char *product_slug,
                                  const char *envelope_license_key,
                                  char *pubkey_b64, size_t pubkey_cap) {
    static const char *ENVELOPE_LICENSE_ID = "22222222-2222-2222-2222-222222222222";
    if (sodium_init() < 0) return -1;

    unsigned char pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES];
    crypto_sign_keypair(pk, sk);
    if (pubkey_cap < sodium_base64_ENCODED_LEN(sizeof pk, sodium_base64_VARIANT_ORIGINAL))
        return -1;
    sodium_bin2base64(pubkey_b64, pubkey_cap, pk, sizeof pk, sodium_base64_VARIANT_ORIGINAL);

    char *dh = sawabona_test_device_hash(product_slug);
    if (!dh) return -1;

    long long now = (long long)time(NULL);
    cJSON *p = cJSON_CreateObject();
    cJSON_AddNumberToObject(p, "schema_version", 1);
    cJSON_AddStringToObject(p, "token_type", "entitlement_v1");
    cJSON_AddStringToObject(p, "kid", SAWABONA_TRANSPLANT_KID);
    cJSON_AddStringToObject(p, "license_id", ENVELOPE_LICENSE_ID);
    cJSON_AddStringToObject(p, "tenant_id", "tenant-transplant");
    cJSON_AddStringToObject(p, "product_slug", product_slug);
    cJSON_AddItemToObject(p, "features", cJSON_CreateArray());
    cJSON_AddStringToObject(p, "device_hash", dh);
    if (envelope_license_key) {
        char *kd = key_digest(envelope_license_key);
        if (kd) { cJSON_AddStringToObject(p, "license_key_digest", kd); free(kd); }
    }
    cJSON *ent = cJSON_AddObjectToObject(p, "entitlements");
    cJSON_AddItemToObject(ent, "features", cJSON_CreateArray());
    cJSON_AddNumberToObject(cJSON_AddObjectToObject(ent, "limits"), "api_calls_month", 100);
    cJSON_AddStringToObject(p, "jti", "jti-transplant");
    cJSON_AddNumberToObject(p, "iat", (double)now);
    cJSON_AddNumberToObject(p, "nbf", (double)now);
    cJSON_AddNumberToObject(p, "exp", (double)(now + 3600));

    char *payload = cJSON_PrintUnformatted(p);
    cJSON_Delete(p);
    if (!payload) { free(dh); return -1; }
    size_t plen = strlen(payload);
    unsigned char sig[crypto_sign_BYTES];
    crypto_sign_detached(sig, NULL, (const unsigned char *)payload, plen, sk);
    size_t b64len = sodium_base64_ENCODED_LEN(plen, sodium_base64_VARIANT_ORIGINAL);
    char *pb64 = malloc(b64len);
    char sb64[256];
    if (!pb64) { free(payload); free(dh); return -1; }
    sodium_bin2base64(pb64, b64len, (const unsigned char *)payload, plen,
                      sodium_base64_VARIANT_ORIGINAL);
    sodium_bin2base64(sb64, sizeof sb64, sig, sizeof sig, sodium_base64_VARIANT_ORIGINAL);
    free(payload);

    cJSON *env = cJSON_CreateObject();
    cJSON_AddNumberToObject(env, "schema_version", 1);
    cJSON_AddStringToObject(env, "kid", SAWABONA_TRANSPLANT_KID);
    cJSON_AddStringToObject(env, "payload_b64", pb64);
    cJSON_AddStringToObject(env, "signature", sb64);
    free(pb64);

    cJSON *inner = cJSON_CreateObject();
    cJSON_AddStringToObject(inner, "token", "seed-token");
    cJSON_AddItemToObject(inner, "features", cJSON_CreateArray());
    cJSON_AddStringToObject(inner, "expires_at", "");
    cJSON_AddObjectToObject(inner, "usage_deltas");
    /* Copied WITH the envelope's licence id — which is exactly what lifting
     * another customer's cache file gives you, and what used to be believed. */
    cJSON_AddStringToObject(inner, "license_id", ENVELOPE_LICENSE_ID);
    cJSON_AddItemToObject(inner, "signed_entitlement", env);
    cJSON_AddNumberToObject(inner, "cached_at", (double)now);

    free(dh);
    char *data = cJSON_PrintUnformatted(inner);
    cJSON_Delete(inner);
    if (!data) return -1;
    int rc = sawabona_test_write_cache(cache_dir, license_key, product_slug, data);
    free(data);
    return rc;
}

int sawabona_test_write_cache(const char *cache_dir, const char *license_key,
                              const char *product_slug, const char *data) {
    /* The seal is keyed on this machine's device hash, exactly as the client
     * derives it: an entry sealed with anything else loads as tampered, and a
     * scenario built on it would prove nothing about what is served. */
    char *dh = sawabona_test_device_hash(product_slug);
    if (!dh) return -1;
    char keyin[600];
    snprintf(keyin, sizeof keyin, "cache:%s", dh);
    free(dh);
    char *seal = sha256hex(keyin);
    char *mac = seal ? hmac_hex(seal, data) : NULL;
    free(seal);
    if (!mac) return -1;

    cJSON *outer = cJSON_CreateObject();
    cJSON_AddStringToObject(outer, "data", data);
    cJSON_AddStringToObject(outer, "mac", mac);
    char *txt = cJSON_PrintUnformatted(outer);
    cJSON_Delete(outer);
    free(mac);
    if (!txt) return -1;

    mkdir(cache_dir, 0700);
    char *kh = sha256hex(license_key);
    int rc = -1;
    if (kh) {
        kh[16] = '\0';
        char path[1024];
        snprintf(path, sizeof path, "%s/license_%s.json", cache_dir, kh);
        free(kh);
        FILE *f = fopen(path, "wb");
        if (f) { fwrite(txt, 1, strlen(txt), f); fclose(f); rc = 0; }
    }
    free(txt);
    return rc;
}
