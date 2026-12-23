/* Two guarantees the transport must give, both invisible until they bite.
 *
 * 1. THE DEVELOPMENT LOOPBACK MODE GOES DIRECT.
 *
 *    `allow_insecure_http` says "this machine only", and a system proxy quietly
 *    undoes it. With `http_proxy` set, libcurl sends
 *    `GET http://127.0.0.1:9/x` TO THE PROXY — so the licence key leaves for
 *    whatever host the proxy runs on. The address being local says nothing
 *    about the route taken to it, and libcurl has no automatic loopback bypass.
 *
 *    The proxy here is a real socket. What it must never see is a request.
 *
 * 2. LIBCURL IS INITIALISED BEFORE THE FIRST LIBCURL CALL.
 *
 *    `curl_global_init` is not thread-safe and must run before any other
 *    libcurl function. `check_server_url` calls `curl_url()` during
 *    construction, before any request — so two threads building their first
 *    client at once used to be outside that contract with nothing to say so.
 *
 * C++ and Ada wrap this client, so what is proven here holds for them.
 */
#define _GNU_SOURCE
#include "sawabona.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>

static int fails = 0;
static void check(int cond, const char *msg) {
    if (cond) printf("  ok: %s\n", msg);
    else { printf("  FAIL: %s\n", msg); fails++; }
}

/* ---- 1. a proxy that records whether anything reached it ----------------- */

/* Listen on an ephemeral loopback port; *port receives it. -1 on failure. */
static int open_listener(int *port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) { close(fd); return -1; }
    if (listen(fd, 4) != 0) { close(fd); return -1; }
    socklen_t len = sizeof a;
    if (getsockname(fd, (struct sockaddr *)&a, &len) != 0) { close(fd); return -1; }
    *port = ntohs(a.sin_port);
    return fd;
}

/* Accept one connection, with a timeout, and report its first line. Returns 1
 * when something connected. */
static int proxy_saw_a_request(int fd, char *line, size_t cap) {
    struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    int c = accept(fd, NULL, NULL);
    if (c < 0) return 0;
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    ssize_t n = recv(c, line, cap - 1, 0);
    line[n > 0 ? (size_t)n : 0] = '\0';
    char *nl = strchr(line, '\r');
    if (nl) *nl = '\0';
    close(c);
    return 1;
}

static void run_one_validation(const char *url, int allow_insecure_http) {
    sawabona_config cfg = {0};
    cfg.server_url = url;
    cfg.license_key = "TRANSPORT-GUARD-KEY";
    cfg.product_slug = "demo";
    cfg.cache_dir = "/tmp/sawabona-c-transport-cache";
    cfg.retry_attempts = 1;
    cfg.timeout_seconds = 2;
    cfg.allow_unsigned_fallback = 1;
    cfg.allow_insecure_http = allow_insecure_http;
    char *err = NULL;
    sawabona_client *c = sawabona_client_new(&cfg, &err);
    sawabona_free_string(err);
    if (!c) return;
    sawabona_validation v = {0};
    err = NULL;
    /* Every outcome is fine; nothing answers on the engine port. What is under
     * test is where the bytes went. */
    (void)sawabona_validate(c, &v, &err);
    sawabona_validation_free(&v);
    sawabona_free_string(err);
    /* The usage call carries the bearer token, so it is exercised too. */
    sawabona_usage u = {0};
    err = NULL;
    (void)sawabona_track_usage(c, "api_call", 1, NULL, &u, &err);
    sawabona_usage_free(&u);
    sawabona_free_string(err);
    sawabona_client_free(c);
}

static void the_loopback_mode_goes_direct(void) {
    printf("the development loopback mode ignores a system proxy:\n");
    int port = 0;
    int listener = open_listener(&port);
    if (listener < 0) { printf("  FAIL: could not open a listener\n"); fails++; return; }

    char proxy[64];
    snprintf(proxy, sizeof proxy, "http://127.0.0.1:%d", port);
    /* Both spellings, and no_proxy cleared: the point is that the SDK does not
     * depend on a bypass list somebody may have emptied. */
    setenv("http_proxy", proxy, 1);
    setenv("HTTP_PROXY", proxy, 1);
    setenv("all_proxy", proxy, 1);
    setenv("no_proxy", "", 1);
    setenv("NO_PROXY", "", 1);

    /* The engine port answers nothing; the proxy port is the one being watched. */
    run_one_validation("http://127.0.0.1:9", 1);

    char line[512] = {0};
    int reached = proxy_saw_a_request(listener, line, sizeof line);
    close(listener);
    check(!reached, reached
              ? "the licence key was sent to the proxy"
              : "the proxy received nothing");
    if (reached) printf("        it saw: %s\n", line);

    unsetenv("http_proxy"); unsetenv("HTTP_PROXY"); unsetenv("all_proxy");
    unsetenv("no_proxy"); unsetenv("NO_PROXY");
    int rc = system("rm -rf /tmp/sawabona-c-transport-cache"); (void)rc;
}

/* ---- 2. concurrent first construction ------------------------------------ */

#define THREADS 16

static void *construct(void *arg) {
    /* Every thread builds its first client at the same moment, and each one
     * calls curl_url() through check_server_url before any request exists. */
    char url[64];
    snprintf(url, sizeof url, "https://license%d.example.com", *(int *)arg);
    sawabona_config cfg = {0};
    cfg.server_url = url;
    cfg.license_key = "CONCURRENT-CONSTRUCT-KEY";
    cfg.product_slug = "demo";
    cfg.cache_dir = "/tmp/sawabona-c-concurrent-cache";
    cfg.allow_unsigned_fallback = 1;
    char *err = NULL;
    sawabona_client *c = sawabona_client_new(&cfg, &err);
    sawabona_free_string(err);
    if (!c) return (void *)(intptr_t)0;
    sawabona_client_free(c);
    return (void *)(intptr_t)1;
}

static void construction_is_safe_before_any_request(void) {
    printf("concurrent first construction, before any HTTP request:\n");
    pthread_t t[THREADS];
    int ids[THREADS];
    int built = 0;
    for (int i = 0; i < THREADS; i++) {
        ids[i] = i;
        if (pthread_create(&t[i], NULL, construct, &ids[i]) != 0) {
            printf("  FAIL: could not start thread %d\n", i);
            fails++;
            return;
        }
    }
    for (int i = 0; i < THREADS; i++) {
        void *r = NULL;
        pthread_join(t[i], &r);
        built += (int)(intptr_t)r;
    }
    char msg[128];
    snprintf(msg, sizeof msg, "all %d clients constructed (%d succeeded)", THREADS, built);
    check(built == THREADS, msg);
    int rc = system("rm -rf /tmp/sawabona-c-concurrent-cache"); (void)rc;
}

int main(void) {
    printf("sawabona-sdk-c transport guards:\n");
    construction_is_safe_before_any_request();
    the_loopback_mode_goes_direct();
    if (fails) { printf("FAILED (%d)\n", fails); return 1; }
    printf("all passed\n");
    return 0;
}
