/* The licence key is not handed to a transport that does not protect it.
 *
 * The key travels in the body of every challenge and validate, so http://
 * publishes it to anyone on the path. It was accepted silently. https:// is now
 * the only scheme a client is built on; a local engine during development is
 * reached through an opt-in that is named, is limited to loopback, and is
 * refused whenever the environment says production or staging.
 *
 * C++ and Ada wrap this client and pass the same flag through, so what is
 * proven here holds for them too.
 */
#define _GNU_SOURCE
#include "sawabona.h"
#include "server_url_cases.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *CACHE_DIR = "/tmp/sawabona-c-server-url-test-cache";

static int fails = 0;
static void check(int cond, const char *msg) {
    if (cond) printf("  ok: %s\n", msg);
    else { printf("  FAIL: %s\n", msg); fails++; }
}

/* Build a client and return the refusal, or NULL when it constructed. The
 * caller owns the string. */
static char *refusal_for(const char *url, int allow_insecure_http) {
    sawabona_config cfg = {0};
    cfg.server_url = url;
    cfg.license_key = "SERVER-URL-TEST-KEY";
    cfg.product_slug = "demo";
    cfg.cache_dir = CACHE_DIR;
    cfg.allow_unsigned_fallback = 1;   /* not what is under test here */
    cfg.allow_insecure_http = allow_insecure_http;
    char *err = NULL;
    sawabona_client *c = sawabona_client_new(&cfg, &err);
    if (c) { sawabona_client_free(c); sawabona_free_string(err); return NULL; }
    return err ? err : strdup("(refused with no message)");
}

static int says(const char *refusal, const char *needle) {
    return refusal && strstr(refusal, needle) != NULL;
}

int main(void) {
    printf("sawabona-sdk-c: the server URL must protect the licence key:\n");

    /* The shared table first — the same one the C++ and Ada suites run, so a
     * case added here is a case added to all three. */
    size_t n_cases = 0;
    const sawabona_url_case *cases = sawabona_url_cases(&n_cases);
    for (size_t i = 0; i < n_cases; i++) {
        char msg[256];
        char *e = refusal_for(cases[i].url, cases[i].allow_insecure_http);
        snprintf(msg, sizeof msg, "%s (%s)", cases[i].what, cases[i].url);
        if (cases[i].must_be_refused)
            check(says(e, cases[i].why), msg);
        else
            check(e == NULL, msg);
        sawabona_free_string(e);
    }

    char *r = refusal_for("http://license.example.com", 0);
    check(says(r, "must use https"), "plain http is refused");
    sawabona_free_string(r);

    r = refusal_for("https://license.example.com/", 0);
    check(r == NULL, "https is accepted");
    sawabona_free_string(r);

    const char *loopback[] = {"http://127.0.0.1:8080/", "http://localhost:8080", "http://[::1]:8080"};
    for (size_t i = 0; i < sizeof loopback / sizeof loopback[0]; i++) {
        char msg[160];
        r = refusal_for(loopback[i], 0);
        snprintf(msg, sizeof msg, "%s needs the development opt-in", loopback[i]);
        check(r != NULL, msg);
        sawabona_free_string(r);

        r = refusal_for(loopback[i], 1);
        snprintf(msg, sizeof msg, "%s is accepted with the opt-in", loopback[i]);
        check(r == NULL, msg);
        sawabona_free_string(r);
    }

    r = refusal_for("http://192.168.1.10:8080", 1);
    check(says(r, "loopback"), "the opt-in does not reach off the machine");
    sawabona_free_string(r);

    r = refusal_for("ftp://license.example.com", 0);
    check(says(r, "scheme must be https"), "another scheme is refused");
    sawabona_free_string(r);

    r = refusal_for("license.example.com", 0);
    check(says(r, "absolute URL"), "a url with no scheme is refused");
    sawabona_free_string(r);

    /* Production is read from the environment, and it refuses the opt-in
     * outright — however local the address. */
    setenv("SAWABONA_ENVIRONMENT", "production", 1);
    r = refusal_for("http://127.0.0.1:8080", 1);
    check(says(r, "development-only"), "the opt-in is refused in production");
    sawabona_free_string(r);
    unsetenv("SAWABONA_ENVIRONMENT");

    /* ---- the shapes a hand-written parse reads the wrong half of ---------
     *
     * `a@b` means host `b` with user `a`, which is the opposite of how it
     * reads. The URL is libcurl's to parse now, and a URL carrying user
     * information is refused outright whatever its scheme: it is exactly this
     * shape, and credentials in a URL reach logs and proxies besides. */
    const char *userinfo[] = {
        "https://127.0.0.1@evil.example/",
        "https://evil.example@127.0.0.1/",
        "http://127.0.0.1@evil.example/",
        "http://evil.example@127.0.0.1/",
        "https://user:password@license.example.com/",
        "https://user@license.example.com/",
    };
    for (size_t i = 0; i < sizeof userinfo / sizeof userinfo[0]; i++) {
        char msg[200];
        r = refusal_for(userinfo[i], 1);
        snprintf(msg, sizeof msg, "user information is refused: %s", userinfo[i]);
        check(says(r, "user information"), msg);
        sawabona_free_string(r);
    }

    /* A name that resolves to 127.0.0.1 is still a name. Accepting it makes the
     * policy depend on a resolver's answer — which the owner of the zone
     * chooses, and can change between this check and the connection. */
    const char *names[] = {
        "http://localtest.me:8080",        /* a real zone answering 127.0.0.1 */
        "http://127.0.0.1.nip.io:8080",
        "http://loopback.example:8080",
        "http://localhost.evil.example:8080",
        "http://notlocalhost:8080",
    };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        char msg[200];
        r = refusal_for(names[i], 1);
        snprintf(msg, sizeof msg, "a DNS name is not a loopback address: %s", names[i]);
        check(says(r, "loopback"), msg);
        sawabona_free_string(r);
    }

    /* The whole 127/8 block and ::1, because the parser says what they are. */
    const char *loopbacks[] = {"http://127.0.0.1:1", "http://127.9.9.9:1", "http://[::1]:1"};
    for (size_t i = 0; i < sizeof loopbacks / sizeof loopbacks[0]; i++) {
        char msg[200];
        r = refusal_for(loopbacks[i], 1);
        snprintf(msg, sizeof msg, "a loopback address is accepted: %s", loopbacks[i]);
        check(r == NULL, msg);
        sawabona_free_string(r);
    }
    const char *offMachine[] = {
        "http://192.168.1.10:1", "http://10.0.0.1:1", "http://[::2]:1", "http://0.0.0.0:1",
    };
    for (size_t i = 0; i < sizeof offMachine / sizeof offMachine[0]; i++) {
        char msg[200];
        r = refusal_for(offMachine[i], 1);
        snprintf(msg, sizeof msg, "an address off this machine is refused: %s", offMachine[i]);
        check(r != NULL, msg);
        sawabona_free_string(r);
    }

    /* Only the literal name, and case does not matter. */
    r = refusal_for("http://LOCALHOST:8080", 1);
    check(r == NULL, "localhost is accepted whatever its case");
    sawabona_free_string(r);

    { char cmd[256]; snprintf(cmd, sizeof cmd, "rm -rf %s", CACHE_DIR); int rc = system(cmd); (void)rc; }
    if (fails) { printf("FAILED (%d)\n", fails); return 1; }
    printf("all passed\n");
    return 0;
}
