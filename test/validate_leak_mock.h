/* Every way a validation can fail, and none of them may lose memory.
 *
 * `validate_online` keeps the challenge id alive past the request — the engine
 * signs the challenge it consumed, and the entitlement is compared against it —
 * and it was released on two of the nine ways out. The other seven walked past
 * it, once per attempt, so a client retrying against a sick engine bled memory
 * for as long as it kept trying.
 *
 * The offline buffer and the client live in the C SDK, so the C++ and Ada
 * suites drive this same scenario through THEIR OWN public validate. This file
 * is the observer only: a forked mock engine, and the accounting.
 *
 * Measured with the allocator rather than a sanitizer, on purpose: it is
 * deterministic, needs no suppressions for libcurl's one-time allocations, and
 * reads the same in all three languages.
 *
 * Use: start(scenario) → a few warm-up validates → mark() → N validates →
 * finish(N).
 */
#ifndef SAWABONA_VALIDATE_LEAK_MOCK_H
#define SAWABONA_VALIDATE_LEAK_MOCK_H

#ifdef __cplusplus
extern "C" {
#endif

/* Nothing is listening: the POST never completes. */
#define SAWABONA_LEAK_TRANSPORT            0
/* The challenge stage answers each class the client treats differently. */
#define SAWABONA_LEAK_CHALLENGE_DENIED     1   /* 403 — authoritative denial */
#define SAWABONA_LEAK_CHALLENGE_UNKNOWN    2   /* 404 — authoritative denial */
#define SAWABONA_LEAK_CHALLENGE_OUTAGE     3   /* 503 — retryable */
#define SAWABONA_LEAK_CHALLENGE_BAD_JSON   4   /* 200 with junk */
/* Past the challenge, at the validation stage. */
#define SAWABONA_LEAK_VALIDATE_DENIED      5   /* 401 */
#define SAWABONA_LEAK_VALIDATE_OUTAGE      6   /* 500 */
#define SAWABONA_LEAK_VALIDATE_BAD_JSON    7
#define SAWABONA_LEAK_VALIDATE_NO_TOKEN    8   /* 200, no token field */
#define SAWABONA_LEAK_BAD_SIGNATURE        9   /* a signed entitlement that is not */
#define SAWABONA_LEAK_NO_ENTITLEMENT      10   /* a pinned key and nothing signed */
#define SAWABONA_LEAK_SCENARIO_COUNT      11

/* A name for the line the driver prints. */
const char *sawabona_leakmock_name(int scenario);

/* Start the mock engine on loopback. Returns its port, or -1.
 * SAWABONA_LEAK_TRANSPORT starts nothing and returns a closed port. */
int sawabona_leakmock_start(int scenario, const char *cache_dir,
                            const char *license_key, const char *product);

/* Snapshot the allocator after the caller's warm-up iterations. */
void sawabona_leakmock_mark(void);

/* Snapshot again, between the two measured windows. */
void sawabona_leakmock_split(void);

/* Report the run and stop the engine. Always returns 0: the verdict is
 * LeakSanitizer's, carried by the process exit code. Counting allocator bytes
 * was tried as the gate and abandoned — glibc arena noise is the same order of
 * magnitude as the allocation being looked for. */
int sawabona_leakmock_finish(int iterations);

#ifdef __cplusplus
}
#endif

#endif
