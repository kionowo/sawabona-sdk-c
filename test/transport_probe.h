/* The transport guarantees, driven from C++ and Ada through their own client.
 *
 * Both are facades over this C client, so the proxy decision and the libcurl
 * initialisation order are made here. Rather than restate the socket plumbing
 * in each language, they open the watched socket through this helper and drive
 * their OWN client at the engine URL it hands back. Same arrangement as
 * server_url_cases.h and transplant_mock.h.
 */
#ifndef SAWABONA_TRANSPORT_PROBE_H
#define SAWABONA_TRANSPORT_PROBE_H

#ifdef __cplusplus
extern "C" {
#endif

/* Open a loopback socket, point every proxy environment variable at it and
 * empty the bypass lists. Returns the listening file descriptor, or -1.
 *
 * The caller then builds a client on `http://127.0.0.1:9` — nothing answers
 * there — and drives it. */
int sawabona_probe_start_proxy(void);

/* Whether anything connected to the watched socket within a short window. On a
 * hit, the first request line is copied into `line`. Closes the socket.
 * Returns 1 when the proxy was reached (the failure), 0 when it was not. */
int sawabona_probe_proxy_was_reached(int fd, char *line, unsigned long cap);

/* Undo what start_proxy set. */
void sawabona_probe_clear_proxy_env(void);

#ifdef __cplusplus
}
#endif

#endif /* SAWABONA_TRANSPORT_PROBE_H */
