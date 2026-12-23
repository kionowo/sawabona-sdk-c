/* The shared conformance vectors, and a mock engine to run them against.
 *
 * Every Sawabona SDK runs the same file — the engine's
 * `tests/conformance/sawabona-sdk/vectors.json`, read and not copied, because a
 * copy passes after the contract moves. `SAWABONA_VECTORS` points at it for a
 * CI job that lays the repositories out differently.
 *
 * This file is the observer only, exactly as `interleave_mock` is: the C, C++
 * and Ada suites each drive their OWN public validate against the engine it
 * forks. The C++ and Ada SDKs delegate the exchange to this one, so a single
 * mock serves all three.
 */
#ifndef SAWABONA_CONFORMANCE_MOCK_H
#define SAWABONA_CONFORMANCE_MOCK_H

#ifdef __cplusplus
extern "C" {
#endif

/* Read the vectors as a JSON string the caller frees, or NULL.
 *
 * NULL is a FAILURE for the caller to report, never a skip: a conformance test
 * that passes because it could not find its input is the shape this replaces.
 * `where` receives the path that was tried. */
char *sawabona_conformance_vectors(char **where);

/* Fork an engine on loopback that answers the challenge with `challenge_json`,
 * then every /validate with `validate_status` and `validate_json`.
 * Returns its port, or -1. */
int sawabona_conformance_start(const char *challenge_json, int validate_status,
                               const char *validate_json);

/* The body of the last /validate the engine received, or "" if none arrived.
 * The version the client answered in is the one thing the proof-version case is
 * about, and a client that refused before asking sends nothing — which is the
 * other correct answer. */
const char *sawabona_conformance_submitted(void);

/* Stop the engine. */
void sawabona_conformance_stop(void);

/* One ok/FAIL line. Returns 0 when `cond` holds, 1 otherwise. */
int sawabona_conformance_check(int cond, const char *msg);

/* ---- The proof-version and refusal-code cases, read from the vectors ----
 *
 * For a suite with no JSON reader of its own — Ada's. Rather than a copy of
 * the challenge, the response bodies, their statuses and the reasons they
 * expect, which goes stale the day the vectors move, these read each field out
 * of the shared file.
 *
 * Call sawabona_conformance_cases_load() first; it returns 0, or -1 with the
 * reason printed as a FAIL line. Every string stays valid until
 * sawabona_conformance_cases_unload(). */
#define SAWABONA_CONFORMANCE_PROOF_VERSION "proof_version_reaches_the_proof"
#define SAWABONA_CONFORMANCE_REFUSAL_CODE  "the_engine_refusal_code_reaches_the_public_error"

int sawabona_conformance_cases_load(void);
void sawabona_conformance_cases_unload(void);

/* The proof-version case: the challenge the engine sends, as JSON, and the
 * version the proof must be computed for. */
const char *sawabona_conformance_proof_challenge(void);
int sawabona_conformance_proof_version_used(void);

/* The refusal-code case: the challenge the exchange opens with, then one
 * engine response per index — its status, its body as JSON, and the reason
 * the public error must carry, or NULL where the engine sent none (absent has
 * to stay absent; "" would be an invented code). */
const char *sawabona_conformance_refusal_challenge(void);
int sawabona_conformance_refusal_count(void);
int sawabona_conformance_refusal_status(int i);
const char *sawabona_conformance_refusal_body(int i);
const char *sawabona_conformance_refusal_reason(int i);

/* ---- The licence-key binding: an envelope for another key, and our own ----
 *
 * The two cases `an_entitlement_for_another_key_is_refused` and
 * `an_entitlement_for_our_own_key_is_accepted`, run once here for all three
 * suites. A transplanted envelope carries a genuine signature, this product and
 * this machine; only its key digest names something the thief does not hold.
 * And a cache holding a perfectly good entry is exactly where a fallback is
 * tempting and wrong: serving it turns the refusal into a success.
 *
 * Use, per case:
 *   1. port = sawabona_conformance_binding_start(case, cache_dir) — primes a
 *      valid cache entry for the case's configured key and forks the engine.
 *   2. Build a client on http://127.0.0.1:<port>, with that cache dir, the
 *      licence key, product and pinned key the accessors below return, and
 *      ONE retry attempt (the engine's answers are a script, one per call).
 *   3. Call the SDK's PUBLIC validate twice, reporting each through
 *      sawabona_conformance_binding_observe. The first meets an engine that
 *      is down, so the cache must answer — which proves it is there to fall
 *      back on. The second meets the case's envelope.
 *   4. failures += sawabona_conformance_binding_finish().
 *
 * The case's envelope is re-sealed here from the vectors' seed and claims
 * template, adding what the template cannot carry: this machine's device hash
 * and the challenge the engine consumed (see conformance_mock.c). */
#define SAWABONA_CONFORMANCE_KEY_REFUSED  "an_entitlement_for_another_key_is_refused"
#define SAWABONA_CONFORMANCE_KEY_ACCEPTED "an_entitlement_for_our_own_key_is_accepted"

/* Prime the cache and start the engine. Returns its port, or -1 (the reason is
 * already printed, and counted by finish). */
int sawabona_conformance_binding_start(const char *case_name, const char *cache_dir);

/* What to configure the client with. Valid until the next start. */
const char *sawabona_conformance_binding_license_key(void);
const char *sawabona_conformance_binding_product(void);
const char *sawabona_conformance_binding_kid(void);
const char *sawabona_conformance_binding_pubkey(void);

/* What one validate did. `valid`: it returned a validation marked valid.
 * `refused`: it failed as an invalid licence (the SDK's licence-invalid code,
 * exception or error class). `source`: the validation's source ("online",
 * "cache_fallback"), or "" when nothing was returned. `features`: the returned
 * features, comma-joined, or "". */
void sawabona_conformance_binding_observe(int valid, int refused, const char *source,
                                          const char *features);

/* Print one ok/FAIL line per check, stop the engine. Returns the number of
 * failed checks, setup included. */
int sawabona_conformance_binding_finish(void);

#ifdef __cplusplus
}
#endif

#endif
