/* See transport_probe.h. */
#define _GNU_SOURCE
#include "transport_probe.h"

#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

int sawabona_probe_start_proxy(void) {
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

    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%d", ntohs(a.sin_port));
    /* Both spellings, and the bypass lists emptied: the SDK must not depend on
     * a list somebody else owns. */
    setenv("http_proxy", url, 1);
    setenv("HTTP_PROXY", url, 1);
    setenv("all_proxy", url, 1);
    setenv("no_proxy", "", 1);
    setenv("NO_PROXY", "", 1);
    return fd;
}

int sawabona_probe_proxy_was_reached(int fd, char *line, unsigned long cap) {
    if (cap) line[0] = '\0';
    struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    int c = accept(fd, NULL, NULL);
    if (c < 0) { close(fd); return 0; }
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    ssize_t n = recv(c, line, (size_t)cap - 1, 0);
    line[n > 0 ? (size_t)n : 0] = '\0';
    char *nl = strchr(line, '\r');
    if (nl) *nl = '\0';
    close(c);
    close(fd);
    return 1;
}

void sawabona_probe_clear_proxy_env(void) {
    unsetenv("http_proxy");
    unsetenv("HTTP_PROXY");
    unsetenv("all_proxy");
    unsetenv("no_proxy");
    unsetenv("NO_PROXY");
}
