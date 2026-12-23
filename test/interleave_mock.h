/* The concurrent_replay scenario, shared by the C, C++ and Ada suites.
 *
 * Ported from sawabona-sdk-ts/test/concurrent_replay.test.ts. The offline usage
 * buffer lives in the C SDK and the C++ and Ada SDKs delegate to it, so each
 * suite drives this scenario through its OWN public track_usage. This file is
 * the observer only: a forked mock engine, and the checks.
 *
 * One bucket per event type meant a lost replay of key A, re-buffered after new
 * usage of the same event arrived under key B, merged into B's bucket: A was
 * dropped or charged twice.
 *
 * Use: start → build a client on http://127.0.0.1:<port> with the same cache
 * dir, licence key and product → call track_usage("live", 1) the number of
 * times the mode says → finish.
 */
#ifndef SAWABONA_INTERLEAVE_MOCK_H
#define SAWABONA_INTERLEAVE_MOCK_H

#ifdef __cplusplus
extern "C" {
#endif

/* The engine commits key A and loses the answer while new usage under key B
 * arrives. Drive TWO track calls: A is charged once (5), B once (3), no POST
 * carries 8, and the buffer ends empty. */
#define SAWABONA_INTERLEAVE_LOST_ANSWER 1
/* The engine refuses key A with 503, committing nothing, while B arrives. Drive
 * ONE track call: the buffer then holds two buckets, A = 5 and B = 3. */
#define SAWABONA_INTERLEAVE_REFUSED     2

/* Seed the cache entry with one buffered bucket (event "api", 5 units, key "A")
 * and start the mock engine on loopback. Returns its port, or -1. */
int sawabona_interleave_start(int mode, const char *cache_dir, const char *license_key,
                              const char *product);

/* Check the outcome, print one ok/FAIL line per check, stop the engine.
 * Returns the number of failed checks. */
int sawabona_interleave_finish(void);

#ifdef __cplusplus
}
#endif

#endif
