/* The trust anchors and the production posture.
 *
 *  - The hosted engine's key is embedded and trusted for SAWABONA_HOSTED_HOST
 *    only (exact, case-insensitive); a pin is merged with it.
 *  - Signed entitlements are required by default, everywhere: a client with no
 *    trust anchor is refused at construction, with a message saying how to fix
 *    it, unless a development opt-in is set.
 *  - Every development opt-in is refused when SAWABONA_ENVIRONMENT is
 *    production, prod or staging (trimmed, any case); ENVIRONMENT means
 *    nothing.
 *
 * Nothing here makes a request: construction is what is under test.
 */
#define _POSIX_C_SOURCE 200809L
#include "sawabona.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
static void check(int ok, const char *msg) {
    if (ok) printf("  ok: %s\n", msg);
    else { printf("  FAIL: %s\n", msg); fails++; }
}

static const char *CACHE_DIR = "/tmp/sawabona-c-trust-anchor-test-cache";
static const char *OTHER_KID = "ed25519-self-hosted-1";
static const char *OTHER_KEY = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";

typedef struct {
    const char *url;
    int pin;                       /* pin OTHER_KID */
    int pin_hosted_kid;            /* pin OTHER_KEY under the hosted kid */
    int allow_unsigned_fallback;
    int require_signed;
    int allow_insecure_offline_cache;
    int allow_insecure_http;
} knobs;

/* Build; returns the client or NULL, *err set on refusal. */
static sawabona_client *build(knobs k, char **err) {
    sawabona_config cfg = {0};
    cfg.server_url = k.url;
    cfg.license_key = "TRUST-ANCHOR-TEST-KEY";
    cfg.product_slug = "demo";
    cfg.cache_dir = CACHE_DIR;
    cfg.allow_unsigned_fallback = k.allow_unsigned_fallback;
    cfg.require_signed = k.require_signed;
    cfg.allow_insecure_offline_cache = k.allow_insecure_offline_cache;
    cfg.allow_insecure_http = k.allow_insecure_http;
    const char *kids[1] = { k.pin_hosted_kid ? SAWABONA_HOSTED_KID : OTHER_KID };
    const char *keys[1] = { OTHER_KEY };
    if (k.pin || k.pin_hosted_kid) {
        cfg.trusted_kids = kids;
        cfg.trusted_pubkeys_b64 = keys;
        cfg.trusted_keys_count = 1;
    }
    *err = NULL;
    return sawabona_client_new(&cfg, err);
}

/* The refusal, or NULL when it built. Caller frees. */
static char *refusal(knobs k) {
    char *err = NULL;
    sawabona_client *c = build(k, &err);
    if (c) { sawabona_client_free(c); sawabona_free_string(err); return NULL; }
    return err ? err : strdup("(refused with no message)");
}

static int says(const char *r, const char *needle) { return r && strstr(r, needle) != NULL; }

static void test_constants(void) {
    check(strcmp(SAWABONA_HOSTED_HOST, "api.sawabona.dev") == 0, "the hosted host is api.sawabona.dev");
    check(strcmp(SAWABONA_HOSTED_KID, "ed25519-catalog-1") == 0, "the hosted kid is ed25519-catalog-1");
    check(strcmp(SAWABONA_HOSTED_PUBLIC_KEY_B64, "wgojmtGrKj6wPEg6f+edNf2Ughlc+gJ2hC0f0mi5PDo=") == 0,
          "the hosted key is the canonical one");
}

static void test_hosted_anchor(void) {
    const char *hosted[] = { "https://api.sawabona.dev", "https://API.Sawabona.DEV/",
                             "https://api.sawabona.dev:443/engine" };
    for (size_t i = 0; i < sizeof hosted / sizeof hosted[0]; i++) {
        char msg[200], *err = NULL;
        knobs k = { .url = hosted[i] };
        sawabona_client *c = build(k, &err);
        snprintf(msg, sizeof msg, "the hosted engine needs no pin and trusts its kid: %s", hosted[i]);
        check(c && sawabona_client_trusts_kid(c, SAWABONA_HOSTED_KID), msg);
        if (!c) printf("    (%s)\n", err ? err : "?");
        sawabona_client_free(c); sawabona_free_string(err);
    }

    const char *others[] = { "https://license.example.com", "https://api.sawabona.dev.evil.example",
                             "https://sawabona.dev", "https://eu.api.sawabona.dev" };
    for (size_t i = 0; i < sizeof others / sizeof others[0]; i++) {
        char msg[200], *err = NULL;
        knobs k = { .url = others[i], .pin = 1 };
        sawabona_client *c = build(k, &err);
        snprintf(msg, sizeof msg, "another host gets the pin and not the hosted key: %s", others[i]);
        check(c && sawabona_client_trusts_kid(c, OTHER_KID) &&
              !sawabona_client_trusts_kid(c, SAWABONA_HOSTED_KID), msg);
        sawabona_client_free(c); sawabona_free_string(err);
    }

    char *err = NULL;
    knobs merged = { .url = "https://api.sawabona.dev", .pin = 1 };
    sawabona_client *c = build(merged, &err);
    check(c && sawabona_client_trusts_kid(c, SAWABONA_HOSTED_KID) &&
          sawabona_client_trusts_kid(c, OTHER_KID), "a pin is merged with the hosted anchor");
    sawabona_client_free(c); sawabona_free_string(err);

    knobs same_kid = { .url = "https://api.sawabona.dev", .pin_hosted_kid = 1 };
    c = build(same_kid, &err);
    check(c && sawabona_client_trusts_kid(c, SAWABONA_HOSTED_KID),
          "a pin under the hosted kid builds (the pin is the key used)");
    sawabona_client_free(c); sawabona_free_string(err);
}

static void test_strict_without_anchor(void) {
    knobs none = { .url = "https://license.example.com" };
    char *r = refusal(none);
    check(says(r, "no trust anchor"), "no anchor and no opt-in is refused");
    check(says(r, "trusted_kids") && says(r, "allow_unsigned_fallback"),
          "the refusal says how to fix it");
    sawabona_free_string(r);

    knobs explicit_require = { .url = "https://license.example.com", .require_signed = 1 };
    r = refusal(explicit_require);
    check(says(r, "no trust anchor"), "require_signed = 1 without an anchor is refused");
    sawabona_free_string(r);

    knobs fallback = { .url = "https://license.example.com", .allow_unsigned_fallback = 1 };
    r = refusal(fallback);
    check(r == NULL, "allow_unsigned_fallback builds without an anchor outside production");
    sawabona_free_string(r);

    knobs opt_out = { .url = "https://license.example.com", .require_signed = -1 };
    r = refusal(opt_out);
    check(r == NULL, "require_signed = -1 builds without an anchor outside production");
    sawabona_free_string(r);

    knobs offline = { .url = "https://license.example.com", .pin = 1, .allow_insecure_offline_cache = 1 };
    r = refusal(offline);
    check(r == NULL, "allow_insecure_offline_cache builds outside production");
    sawabona_free_string(r);

    knobs http = { .url = "http://127.0.0.1:8080", .pin = 1, .allow_insecure_http = 1 };
    r = refusal(http);
    check(r == NULL, "allow_insecure_http builds outside production");
    sawabona_free_string(r);
}

static void test_production(void) {
    const char *values[] = { "production", "prod", "staging", "Staging", "  PRODUCTION \t" };
    for (size_t i = 0; i < sizeof values / sizeof values[0]; i++) {
        setenv("SAWABONA_ENVIRONMENT", values[i], 1);
        char msg[200];

        knobs fallback = { .url = "https://license.example.com", .pin = 1, .allow_unsigned_fallback = 1 };
        char *r = refusal(fallback);
        snprintf(msg, sizeof msg, "allow_unsigned_fallback is refused with SAWABONA_ENVIRONMENT='%s'", values[i]);
        check(says(r, "development-only") && says(r, "allow_unsigned_fallback"), msg);
        sawabona_free_string(r);

        knobs opt_out = { .url = "https://license.example.com", .pin = 1, .require_signed = -1 };
        r = refusal(opt_out);
        snprintf(msg, sizeof msg, "require_signed = -1 is refused with SAWABONA_ENVIRONMENT='%s'", values[i]);
        check(says(r, "development-only"), msg);
        sawabona_free_string(r);

        knobs offline = { .url = "https://license.example.com", .pin = 1, .allow_insecure_offline_cache = 1 };
        r = refusal(offline);
        snprintf(msg, sizeof msg, "allow_insecure_offline_cache is refused with SAWABONA_ENVIRONMENT='%s'", values[i]);
        check(says(r, "development-only"), msg);
        sawabona_free_string(r);

        knobs http = { .url = "http://127.0.0.1:8080", .pin = 1, .allow_insecure_http = 1 };
        r = refusal(http);
        snprintf(msg, sizeof msg, "allow_insecure_http is refused with SAWABONA_ENVIRONMENT='%s'", values[i]);
        check(says(r, "development-only"), msg);
        sawabona_free_string(r);

        knobs hosted = { .url = "https://api.sawabona.dev" };
        r = refusal(hosted);
        snprintf(msg, sizeof msg, "a strict hosted client builds with SAWABONA_ENVIRONMENT='%s'", values[i]);
        check(r == NULL, msg);
        sawabona_free_string(r);

        knobs pinned = { .url = "https://license.example.com", .pin = 1 };
        r = refusal(pinned);
        snprintf(msg, sizeof msg, "a strict pinned client builds with SAWABONA_ENVIRONMENT='%s'", values[i]);
        check(r == NULL, msg);
        sawabona_free_string(r);
    }
    unsetenv("SAWABONA_ENVIRONMENT");

    /* Not production: ENVIRONMENT is not read, and an empty or blank
     * SAWABONA_ENVIRONMENT counts as unset. */
    struct { const char *name, *value; } not_production[] = {
        { "ENVIRONMENT", "production" },
        { "SAWABONA_ENVIRONMENT", "" },
        { "SAWABONA_ENVIRONMENT", "   " },
        { "SAWABONA_ENVIRONMENT", "development" },
        { "SAWABONA_ENVIRONMENT", "productions" },
    };
    for (size_t i = 0; i < sizeof not_production / sizeof not_production[0]; i++) {
        setenv(not_production[i].name, not_production[i].value, 1);
        char msg[200];
        knobs fallback = { .url = "https://license.example.com", .allow_unsigned_fallback = 1 };
        knobs offline = { .url = "https://license.example.com", .pin = 1, .allow_insecure_offline_cache = 1 };
        knobs http = { .url = "http://127.0.0.1:8080", .pin = 1, .allow_insecure_http = 1 };
        char *r1 = refusal(fallback), *r2 = refusal(offline), *r3 = refusal(http);
        snprintf(msg, sizeof msg, "%s='%s' is not production: the opt-ins build",
                 not_production[i].name, not_production[i].value);
        check(!r1 && !r2 && !r3, msg);
        sawabona_free_string(r1); sawabona_free_string(r2); sawabona_free_string(r3);
        unsetenv(not_production[i].name);
    }
}

int main(void) {
    unsetenv("SAWABONA_ENVIRONMENT");
    unsetenv("ENVIRONMENT");
    printf("sawabona-sdk-c: trust anchors and the production posture:\n");
    test_constants();
    test_hosted_anchor();
    test_strict_without_anchor();
    test_production();
    { char cmd[256]; snprintf(cmd, sizeof cmd, "rm -rf %s", CACHE_DIR); int rc = system(cmd); (void)rc; }
    if (fails) { printf("FAILED (%d)\n", fails); return 1; }
    printf("all passed\n");
    return 0;
}
