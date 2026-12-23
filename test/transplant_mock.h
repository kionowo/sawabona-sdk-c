/* The cross-licence transplant scenario, shared by the C++ and Ada suites.
 *
 * Those two SDKs are facades over this C client, so the refusal they must make
 * is this one. Rather than reimplement the Ed25519 minting and the sealed cache
 * format in each, they seed a cache entry through here and then drive their own
 * client — the same shape as interleave_mock.h, which the replay scenario
 * shares for the same reason.
 */
#ifndef SAWABONA_TRANSPLANT_MOCK_H
#define SAWABONA_TRANSPLANT_MOCK_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The kid every seeded envelope is signed under; pin it against the public key
 * this call hands back. */
#define SAWABONA_TRANSPLANT_KID "ed25519-transplant-test"

/* Seed `cache_dir` with a cache entry for `license_key`, whose signed
 * entitlement is perfect in every respect EXCEPT the licence key it names.
 *
 * `envelope_license_key` is the key the envelope was issued for: pass a
 * different key to stage the transplant, the same key for the control, or NULL
 * to stage the envelope an engine that does not sign the field yet produces.
 * The cached `license_id` always matches the envelope's, because that is what
 * copying another customer's cache file gives you.
 *
 * The pinned public key (base64) is written to `pubkey_b64`. Returns 0 on
 * success, -1 otherwise.
 */
int sawabona_test_seed_transplant(const char *cache_dir,
                                  const char *license_key,
                                  const char *product_slug,
                                  const char *envelope_license_key,
                                  char *pubkey_b64, size_t pubkey_cap);

/* The two halves of that seeding, for a scenario that signs its own envelope.
 *
 * The shared conformance mock seals with the vectors' key rather than a fresh
 * one, so it needs the machine's device hash and the sealed on-disk format but
 * not the minting above. One copy of the format, so a change to it cannot land
 * in one scenario and not the other. */

/* This machine's device hash for `product_slug`, derived exactly as the client
 * derives it. Caller frees (libc free); NULL on failure. */
char *sawabona_test_device_hash(const char *product_slug);

/* Write `data` (the cache entry's inner JSON document) into `cache_dir` as the
 * client's cache file for `license_key`, HMAC-sealed with this machine's
 * device hash for `product_slug`. Returns 0 on success, -1 otherwise. */
int sawabona_test_write_cache(const char *cache_dir, const char *license_key,
                              const char *product_slug, const char *data);

#ifdef __cplusplus
}
#endif

#endif /* SAWABONA_TRANSPLANT_MOCK_H */
