/* The server-URL policy cases, shared by the C++ and Ada suites.
 *
 * Those two SDKs are facades over this C client, so the URL the licence key is
 * allowed to reach is decided by this implementation — and what decides it is
 * libcurl's parser, not a hand-written split. Rather than restate the table in
 * each language, they drive it from here and only their own `Client` type
 * differs. Same arrangement as transplant_mock.h and interleave_mock.h.
 */
#ifndef SAWABONA_SERVER_URL_CASES_H
#define SAWABONA_SERVER_URL_CASES_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* One case: a URL, whether the development opt-in is set, and whether building
 * a client on it must be REFUSED. `why` is a fragment the refusal must contain,
 * or NULL when the case is expected to build. */
typedef struct {
    const char *url;
    int allow_insecure_http;
    int must_be_refused;
    const char *why;
    const char *what;   /* what the case is about, for the report */
} sawabona_url_case;

/* The table, and its length. */
const sawabona_url_case *sawabona_url_cases(size_t *count);

#ifdef __cplusplus
}
#endif

#endif /* SAWABONA_SERVER_URL_CASES_H */
