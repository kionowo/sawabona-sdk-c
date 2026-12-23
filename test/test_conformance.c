/* The shared conformance vectors, run against this SDK.
 *
 * Every Sawabona SDK runs the same file — the engine's
 * `tests/conformance/sawabona-sdk/vectors.json`. `SAWABONA_VECTORS` points at
 * it for a CI job that lays the repositories out differently.
 *
 * Every case in the file. The binding digest is derived inside this SDK and is
 * not exported, so it is not compared against the vectors directly; it is
 * compared through what it is FOR — the engine hands back the vectors' own
 * envelopes, and only the one for our key may be accepted.
 *
 * What it owes, through the public `sawabona_validate`:
 *
 *   * the proof version the challenge advertises reaches the proof, or is named
 *     as the reason for refusing — never answered silently in the version the
 *     client was built with;
 *   * the engine's refusal code reaches `refusal_reason`, and absent stays absent;
 *   * an entitlement for another licence key is refused, and a good cache is
 *     NOT served in its place; our own key's entitlement is accepted.
 */
/* mkdtemp(3) is POSIX, not C11: the Makefile compiles to the strict standard. */
#define _DEFAULT_SOURCE
#include "conformance_mock.h"
#include "sawabona.h"

#include <cjson/cJSON.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

static char cache_dir[] = "/tmp/sawabona-c-conformance-XXXXXX";

/* One client on the mock engine, with the retry count the case needs. */
static sawabona_client *client_for(int port, int retries, char **err) {
    static char url[128];
    snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
    sawabona_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.server_url = url;
    cfg.license_key = "CONFORMANCE";
    cfg.product_slug = "conformance";
    cfg.cache_dir = cache_dir;
    cfg.retry_attempts = retries;
    cfg.timeout_seconds = 5;
    cfg.allow_unsigned_fallback = 1;
    cfg.allow_insecure_http = 1;   /* a loopback mock engine */
    return sawabona_client_new(&cfg, err);
}

/* The challenge says which version of the exchange is running.
 *
 * Two shapes are correct — answer in that version, or refuse BECAUSE of it. The
 * third, answering silently in the version the client was built with, is a
 * protocol upgrade reported to the customer as an invalid licence. */
static void proof_version_reaches_the_proof(cJSON *vectors) {
    printf("the advertised proof version reaches the proof, or is why it refused:\n");
    cJSON *cases = cJSON_GetObjectItemCaseSensitive(vectors, "cases");
    cJSON *vector = cJSON_GetObjectItemCaseSensitive(cases, "proof_version_reaches_the_proof");
    cJSON *challenge = cJSON_GetObjectItemCaseSensitive(vector, "challenge");
    cJSON *expect = cJSON_GetObjectItemCaseSensitive(vector, "expect");
    int advertised = (int)cJSON_GetObjectItemCaseSensitive(expect, "proof_version_used")->valuedouble;

    char *challenge_json = cJSON_PrintUnformatted(challenge);
    int port = sawabona_conformance_start(
        challenge_json, 400, "{\"message\":\"stop here\"}");
    free(challenge_json);
    if (port < 0) { failures += sawabona_conformance_check(0, "the mock engine started"); return; }

    char *err = NULL;
    sawabona_client *c = client_for(port, 1, &err);
    char *refusal = NULL;
    if (c) {
        sawabona_validation v;
        memset(&v, 0, sizeof v);
        char *verr = NULL;
        int rc = sawabona_validate(c, &v, &verr);
        if (rc == SAWABONA_SDK_OK) sawabona_validation_free(&v);
        refusal = verr;
        sawabona_client_free(c);
    }

    const char *submitted = sawabona_conformance_submitted();
    char wanted[64];
    snprintf(wanted, sizeof wanted, "\"proof_version\":%d", advertised);
    if (strstr(submitted, "proof_version")) {
        failures += sawabona_conformance_check(
            strstr(submitted, wanted) != NULL,
            "the submitted proof names the advertised version");
    } else {
        int said = refusal && (strstr(refusal, "proof") || strstr(refusal, "version")
                               || strstr(refusal, "upgrade"));
        char msg[512];
        snprintf(msg, sizeof msg,
                 "no proof carried the advertised version, and the refusal says why: %s",
                 refusal ? refusal : "(nothing)");
        failures += sawabona_conformance_check(said, msg);
    }
    free(refusal);
    free(err);
    sawabona_conformance_stop();
}

/* license_expired, license_revoked and license_pending_activation share HTTP
 * 400 and call for three different actions. An SDK that drops the code leaves
 * one sentence for all three; one that invents "unknown" gives a client a
 * branch the engine never reaches. */
static void refusal_code_reaches_the_public_error(cJSON *vectors) {
    printf("every engine refusal code reaches the public error:\n");
    cJSON *cases = cJSON_GetObjectItemCaseSensitive(vectors, "cases");
    cJSON *vector = cJSON_GetObjectItemCaseSensitive(
        cases, "the_engine_refusal_code_reaches_the_public_error");
    cJSON *responses = cJSON_GetObjectItemCaseSensitive(vector, "responses");
    failures += sawabona_conformance_check(cJSON_GetArraySize(responses) > 0,
                                           "the vectors carry refusal responses");

    const char *challenge =
        "{\"challenge_id\":\"c\",\"seed\":1,\"ops\":[],\"proof_version\":1,"
        "\"expires_at\":\"2099-01-01T00:00:00Z\"}";

    cJSON *response = NULL;
    cJSON_ArrayForEach(response, responses) {
        int status = (int)cJSON_GetObjectItemCaseSensitive(response, "status")->valuedouble;
        cJSON *body = cJSON_GetObjectItemCaseSensitive(response, "body");
        cJSON *expect = cJSON_GetObjectItemCaseSensitive(response, "expect");
        cJSON *wanted = cJSON_GetObjectItemCaseSensitive(expect, "reason");
        const char *want = cJSON_IsString(wanted) ? wanted->valuestring : NULL;

        char *body_json = cJSON_PrintUnformatted(body);
        int port = sawabona_conformance_start(challenge, status, body_json);
        free(body_json);
        if (port < 0) { failures += sawabona_conformance_check(0, "the mock engine started"); continue; }

        char *err = NULL;
        sawabona_client *c = client_for(port, 1, &err);
        char msg[512];
        if (!c) {
            snprintf(msg, sizeof msg, "status %d: a client could be built (%s)",
                     status, err ? err : "?");
            failures += sawabona_conformance_check(0, msg);
            free(err);
            sawabona_conformance_stop();
            continue;
        }
        sawabona_validation v;
        memset(&v, 0, sizeof v);
        char *verr = NULL;
        int rc = sawabona_validate(c, &v, &verr);

        const char *got = (rc == SAWABONA_SDK_ERR_INVALID && v.refusal_reason)
                              ? v.refusal_reason : NULL;
        int ok = want ? (got && strcmp(got, want) == 0) : (got == NULL);
        snprintf(msg, sizeof msg, "status %d: reason %s (engine said %s)", status,
                 got ? got : "null",
                 cJSON_IsString(cJSON_GetObjectItemCaseSensitive(body, "reason"))
                     ? cJSON_GetObjectItemCaseSensitive(body, "reason")->valuestring
                     : "nothing");
        failures += sawabona_conformance_check(ok, msg);

        sawabona_validation_free(&v);
        free(verr);
        free(err);
        sawabona_client_free(c);
        sawabona_conformance_stop();
    }
}

/* The licence-key binding. The scenario and its checks are the shared mock's,
 * so the C++ and Ada suites run exactly this; what is ours is the call. */
static void key_binding(const char *case_name) {
    printf("%s:\n", case_name);
    /* Its own cache directory: the scenario primes one entry and must not meet
     * an entry an earlier case left behind. */
    char dir[] = "/tmp/sawabona-c-conformance-binding-XXXXXX";
    if (!mkdtemp(dir)) { perror("mkdtemp"); failures++; return; }

    int port = sawabona_conformance_binding_start(case_name, dir);
    if (port >= 0) {
        static char url[128];
        snprintf(url, sizeof url, "http://127.0.0.1:%d", port);
        const char *kids[1] = {sawabona_conformance_binding_kid()};
        const char *pubs[1] = {sawabona_conformance_binding_pubkey()};
        sawabona_config cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.server_url = url;
        cfg.license_key = sawabona_conformance_binding_license_key();
        cfg.product_slug = sawabona_conformance_binding_product();
        cfg.cache_dir = dir;
        cfg.retry_attempts = 1;
        cfg.timeout_seconds = 5;
        cfg.trusted_kids = kids;
        cfg.trusted_pubkeys_b64 = pubs;
        cfg.trusted_keys_count = 1;
        cfg.allow_insecure_http = 1;   /* a loopback mock engine */
        char *err = NULL;
        sawabona_client *c = sawabona_client_new(&cfg, &err);
        if (!c) {
            char msg[512];
            snprintf(msg, sizeof msg, "a client could be built (%s)", err ? err : "?");
            failures += sawabona_conformance_check(0, msg);
        }
        /* Once while the engine is down, once against the envelope. */
        for (int call = 0; c && call < 2; call++) {
            sawabona_validation v;
            memset(&v, 0, sizeof v);
            char *verr = NULL;
            int rc = sawabona_validate(c, &v, &verr);
            char features[256] = "";
            size_t used = 0;
            for (size_t i = 0; rc == SAWABONA_SDK_OK && i < v.features_len; i++) {
                int w = snprintf(features + used, sizeof features - used, "%s%s",
                                 used ? "," : "", v.features[i]);
                if (w < 0 || (size_t)w >= sizeof features - used) break;
                used += (size_t)w;
            }
            sawabona_conformance_binding_observe(
                rc == SAWABONA_SDK_OK && v.valid, rc == SAWABONA_SDK_ERR_INVALID,
                rc == SAWABONA_SDK_OK && v.source ? v.source : "", features);
            sawabona_validation_free(&v);
            sawabona_free_string(verr);
        }
        sawabona_client_free(c);
        free(err);
    }
    failures += sawabona_conformance_binding_finish();
}

int main(void) {
    printf("sawabona-sdk-c shared conformance vectors:\n");
    if (!mkdtemp(cache_dir)) { perror("mkdtemp"); return 1; }

    char *where = NULL;
    char *raw = sawabona_conformance_vectors(&where);
    if (!raw) {
        /* A FAILURE, not a skip: a conformance test that passes because it could
         * not find its input is the shape this replaces. */
        fprintf(stderr, "the shared conformance vectors are not at %s. They live "
                        "in the sawabona repository beside this one; set SAWABONA_VECTORS.\n",
                where ? where : "(unknown)");
        return 1;
    }
    cJSON *vectors = cJSON_Parse(raw);
    free(raw);
    if (!vectors) { fprintf(stderr, "the vectors are not valid JSON\n"); return 1; }

    proof_version_reaches_the_proof(vectors);
    refusal_code_reaches_the_public_error(vectors);
    key_binding(SAWABONA_CONFORMANCE_KEY_REFUSED);
    key_binding(SAWABONA_CONFORMANCE_KEY_ACCEPTED);
    cJSON_Delete(vectors);

    if (failures) { printf("FAILED (%d)\n", failures); return 1; }
    printf("all passed\n");
    return 0;
}
