/* Every failing validation, repeated, must leave the heap where it found it.
 *
 * Driven through the PUBLIC interface — sawabona_validate — because that is
 * what a caller retries. The C++ and Ada suites run the same scenarios through
 * their own facades.
 */
#define _GNU_SOURCE
#include "sawabona.h"
#include "validate_leak_mock.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *CACHE_DIR = "/tmp/sawabona-c-leak-test-cache";
static const char *LICENSE_KEY = "TEST-LEAK-LICENSE-KEY";
static const char *PRODUCT = "demo";
/* A pinned key that verifies nothing here: the point of the last two scenarios
 * is the refusal path, which only exists when a key IS pinned. */
static const char *KID = "ed25519-leak-test";
static const char *PUBKEY_B64 = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";

/* Small on purpose. LeakSanitizer reports an allocation that survives, so one
 * lost per attempt is caught in a handful of attempts — where a byte-counting
 * gate needed hundreds and still could not tell a leak from arena noise. Under
 * the sanitizer each validation also computes a real proof, so hundreds of them
 * made this too slow to run as a matter of course. */
static const int WARMUP = 2;
static const int ITERATIONS = 6;

static void one_validation(const char *url, int pin_key) {
    sawabona_config cfg = {0};
    cfg.server_url = url;
    cfg.allow_insecure_http = 1;
    cfg.license_key = LICENSE_KEY;
    cfg.product_slug = PRODUCT;
    cfg.cache_dir = CACHE_DIR;
    cfg.timeout_seconds = 2;
    cfg.retry_attempts = 1;
    const char *kids[] = {KID};
    const char *pubs[] = {PUBKEY_B64};
    if (pin_key) {
        cfg.trusted_kids = kids;
        cfg.trusted_pubkeys_b64 = pubs;
        cfg.trusted_keys_count = 1;
    } else {
        cfg.allow_unsigned_fallback = 1;
    }

    char *err = NULL;
    sawabona_client *c = sawabona_client_new(&cfg, &err);
    sawabona_free_string(err);
    if (!c) return;

    sawabona_validation v = {0};
    err = NULL;
    sawabona_validate(c, &v, &err);
    sawabona_validation_free(&v);
    sawabona_free_string(err);
    sawabona_client_free(c);
}

int main(void) {
    printf("sawabona-sdk-c validation leak test, under LeakSanitizer:\n");
    int fails = 0;

    for (int scenario = 0; scenario < SAWABONA_LEAK_SCENARIO_COUNT; scenario++) {
        int pin_key = (scenario == SAWABONA_LEAK_BAD_SIGNATURE
                       || scenario == SAWABONA_LEAK_NO_ENTITLEMENT);
        int port = sawabona_leakmock_start(scenario, CACHE_DIR, LICENSE_KEY, PRODUCT);
        if (port < 0) {
            printf("  FAIL: %s — the mock engine did not start\n",
                   sawabona_leakmock_name(scenario));
            fails++;
            continue;
        }
        char url[64];
        snprintf(url, sizeof url, "http://127.0.0.1:%d", port);

        /* Warm up: the first calls through libcurl and the kernel allocate
         * one-time state that is not a leak. */
        for (int i = 0; i < WARMUP; i++) one_validation(url, pin_key);
        sawabona_leakmock_mark();
        /* Two measured windows: a leak grows both, a cache only the first. */
        for (int i = 0; i < ITERATIONS; i++) one_validation(url, pin_key);
        sawabona_leakmock_split();
        for (int i = 0; i < ITERATIONS; i++) one_validation(url, pin_key);
        fails += sawabona_leakmock_finish(ITERATIONS);
    }

    char cmd[256];
    snprintf(cmd, sizeof cmd, "rm -rf %s", CACHE_DIR);
    if (system(cmd) != 0) { /* nothing to remove */ }

    if (fails) { printf("FAILED (%d)\n", fails); return 1; }
    printf("all passed\n");
    return 0;
}
