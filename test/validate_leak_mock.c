#define _GNU_SOURCE
#include "validate_leak_mock.h"

#include <arpa/inet.h>
#include <errno.h>
#include <malloc.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

/* The canned challenge the C suite already uses: a real seed and one op, so the
 * kernel computes a proof and the client actually reaches the validate stage. */
static const char *CHALLENGE_OK =
    "{\"challenge_id\":\"chal_kat0000000001\",\"seed\":7654321,"
    "\"ops\":[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}],"
    "\"require_gpv\":false}";

/* A token whose middle segment is base64url({"features":[]}), so the JWT
 * fallback decodes cleanly and only the tested field is wrong. */
static const char *TOKEN = "a.eyJmZWF0dXJlcyI6W119.c";

static int lm_scenario = -1;
static pid_t lm_server = -1;
static size_t lm_marked = 0;
static size_t lm_split = 0;

const char *sawabona_leakmock_name(int scenario) {
    switch (scenario) {
    case SAWABONA_LEAK_TRANSPORT:          return "the engine cannot be reached";
    case SAWABONA_LEAK_CHALLENGE_DENIED:   return "the challenge is refused (403)";
    case SAWABONA_LEAK_CHALLENGE_UNKNOWN:  return "the licence is unknown at the challenge (404)";
    case SAWABONA_LEAK_CHALLENGE_OUTAGE:   return "the challenge is an outage (503)";
    case SAWABONA_LEAK_CHALLENGE_BAD_JSON: return "the challenge answers junk";
    case SAWABONA_LEAK_VALIDATE_DENIED:    return "the validation is refused (401)";
    case SAWABONA_LEAK_VALIDATE_OUTAGE:    return "the validation is an outage (500)";
    case SAWABONA_LEAK_VALIDATE_BAD_JSON:  return "the validation answers junk";
    case SAWABONA_LEAK_VALIDATE_NO_TOKEN:  return "the validation carries no token";
    case SAWABONA_LEAK_BAD_SIGNATURE:      return "the signed entitlement does not verify";
    case SAWABONA_LEAK_NO_ENTITLEMENT:     return "a key is pinned and nothing is signed";
    default:                               return "unknown scenario";
    }
}

static void lm_send(int fd, int status, const char *body) {
    char hdr[256];
    int bl = (int)strlen(body);
    int hl = snprintf(hdr, sizeof hdr,
        "HTTP/1.1 %d X\r\nContent-Type: application/json\r\n"
        "Content-Length: %d\r\nConnection: close\r\n\r\n", status, bl);
    if (write(fd, hdr, (size_t)hl) < 0) return;
    if (write(fd, body, (size_t)bl) < 0) return;
}

static void lm_handle(int fd) {
    char req[16384]; size_t len = 0; ssize_t n;
    size_t body_start = 0; long clen = -1;
    while (len < sizeof(req) - 1) {
        n = read(fd, req + len, sizeof(req) - 1 - len);
        if (n <= 0) break;
        len += (size_t)n; req[len] = '\0';
        if (!body_start) {
            char *he = strstr(req, "\r\n\r\n");
            if (he) {
                body_start = (size_t)(he - req) + 4;
                char *cl = strcasestr(req, "Content-Length:");
                if (cl) clen = strtol(cl + 15, NULL, 10);
            }
        }
        if (body_start && (clen < 0 || (long)(len - body_start) >= clen)) break;
    }

    int is_challenge = strstr(req, "/geometric-proof/challenge") != NULL;
    int is_validate = strstr(req, "/licenses/validate") != NULL;

    if (is_challenge) {
        switch (lm_scenario) {
        case SAWABONA_LEAK_CHALLENGE_DENIED:
            lm_send(fd, 403, "{\"error\":\"license_revoked\",\"message\":\"License has been "
                             "revoked\",\"status\":403,\"reason\":\"license_revoked\"}");
            return;
        case SAWABONA_LEAK_CHALLENGE_UNKNOWN:
            lm_send(fd, 404, "{\"error\":\"not_found\",\"message\":\"No such licence\","
                             "\"status\":404,\"reason\":\"license_not_found\"}");
            return;
        case SAWABONA_LEAK_CHALLENGE_OUTAGE:
            lm_send(fd, 503, "{\"error\":\"unavailable\"}");
            return;
        case SAWABONA_LEAK_CHALLENGE_BAD_JSON:
            lm_send(fd, 200, "not json at all {{{");
            return;
        default:
            lm_send(fd, 200, CHALLENGE_OK);
            return;
        }
    }

    if (is_validate) {
        char body[1024];
        switch (lm_scenario) {
        case SAWABONA_LEAK_VALIDATE_DENIED:
            lm_send(fd, 401, "{\"error\":\"unauthorized\",\"message\":\"Not your licence\","
                             "\"status\":401,\"reason\":\"license_invalid\"}");
            return;
        case SAWABONA_LEAK_VALIDATE_OUTAGE:
            lm_send(fd, 500, "{\"error\":\"boom\"}");
            return;
        case SAWABONA_LEAK_VALIDATE_BAD_JSON:
            lm_send(fd, 200, "}{ not json");
            return;
        case SAWABONA_LEAK_VALIDATE_NO_TOKEN:
            lm_send(fd, 200, "{\"expires_at\":\"\"}");
            return;
        case SAWABONA_LEAK_BAD_SIGNATURE:
            /* A well-formed envelope whose signature is nonsense: the client
             * gets past parsing and fails at verification. */
            snprintf(body, sizeof body,
                "{\"token\":\"%s\",\"expires_at\":\"\",\"signed_entitlement\":"
                "{\"schema_version\":1,\"kid\":\"ed25519-leak-test\","
                "\"payload_b64\":\"eyJzY2hlbWFfdmVyc2lvbiI6MX0=\","
                "\"signature\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\"}}", TOKEN);
            lm_send(fd, 200, body);
            return;
        case SAWABONA_LEAK_NO_ENTITLEMENT:
            snprintf(body, sizeof body, "{\"token\":\"%s\",\"expires_at\":\"\"}", TOKEN);
            lm_send(fd, 200, body);
            return;
        default:
            snprintf(body, sizeof body, "{\"token\":\"%s\",\"expires_at\":\"\"}", TOKEN);
            lm_send(fd, 200, body);
            return;
        }
    }

    lm_send(fd, 404, "{}");
}

int sawabona_leakmock_start(int scenario, const char *cache_dir,
                            const char *license_key, const char *product) {
    (void)license_key; (void)product;
    lm_scenario = scenario;
    lm_marked = 0;

    char cmd[600];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", cache_dir);
    if (system(cmd) != 0) { /* nothing to remove */ }

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return -1;
    int one = 1; setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = 0;
    socklen_t al = sizeof a;
    if (bind(lfd, (struct sockaddr *)&a, sizeof a) != 0 ||
        listen(lfd, 16) != 0 ||
        getsockname(lfd, (struct sockaddr *)&a, &al) != 0) { close(lfd); return -1; }
    int port = ntohs(a.sin_port);

    if (scenario == SAWABONA_LEAK_TRANSPORT) {
        /* Hand back a port nobody answers on: every POST is refused. */
        close(lfd);
        return port;
    }

    lm_server = fork();
    if (lm_server < 0) { close(lfd); return -1; }
    if (lm_server == 0) {
        signal(SIGPIPE, SIG_IGN);
        for (;;) {
            int cfd = accept(lfd, NULL, NULL);
            if (cfd < 0) { if (errno == EINTR) continue; break; }
            lm_handle(cfd);
            close(cfd);
        }
        _exit(0);
    }
    close(lfd);
    return port;
}

static size_t lm_in_use(void) {
    malloc_trim(0);
    return (size_t)mallinfo2().uordblks;
}

void sawabona_leakmock_mark(void) {
    lm_marked = lm_in_use();
}

void sawabona_leakmock_split(void) {
    lm_split = lm_in_use();
}

int sawabona_leakmock_finish(int iterations) {
    size_t after = lm_in_use();
    if (lm_server > 0) {
        kill(lm_server, SIGTERM);
        waitpid(lm_server, NULL, 0);
        lm_server = -1;
    }

    /* The byte figures are CONTEXT, never the verdict.
     *
     * Counting allocator bytes was tried as the gate and abandoned: glibc's
     * arenas move by hundreds of bytes between identical runs, which is the
     * same order as the allocation being looked for, so the same scenario read
     * 0 one run and 2 700 the next. A gate like that fails for reasons nobody
     * can act on.
     *
     * LeakSanitizer decides instead. It attributes every surviving allocation
     * to the function that made it, so a lost nonce is reported by name and
     * this binary exits non-zero. Nothing here needs a threshold. */
    size_t first = lm_split > lm_marked ? lm_split - lm_marked : 0;
    size_t second = after > lm_split ? after - lm_split : 0;
    printf("  ran: %s — %d + %d validations (heap moved %zu then %zu bytes)\n",
           sawabona_leakmock_name(lm_scenario), iterations, iterations, first, second);
    fflush(stdout);
    return 0;
}
