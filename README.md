# Sawabona C SDK

A C client for the [Sawabona](https://sawabona.dev) licensing platform.

The geometric proof is computed by the shared `sawabona-proof` kernel through
its C ABI (`libsawabona_proof_ffi`) — **the same code** every other Sawabona
SDK runs — so proofs are byte-identical by construction. This SDK
adds the client layer: online-first validation, usage tracking with offline
fallback, a local quota check, and an HMAC-sealed token cache.

## Dependencies

- `libsawabona_proof_ffi`, built from the `sawabona` repository by `make ffi` (`cargo build -p sawabona-proof-ffi --release`), so a Rust toolchain
- [libcurl](https://curl.se/libcurl/) — HTTP
- [cJSON](https://github.com/DaveGamble/cJSON) — JSON
- [libsodium](https://libsodium.org/) — Ed25519 entitlement verification

A C11 compiler and `pkg-config`, which the Makefile asks for the three libraries.

On Debian/Ubuntu: `apt-get install pkg-config libcurl4-openssl-dev libcjson-dev libsodium-dev`.

## Getting the source

It is not on any package registry. The SDK binds the proof kernel, which is built
from the engine's repository, so the two are checked out side by side — the Makefile looks
for the engine at `../sawabona`:

```sh
git clone https://github.com/kionowo/sawabona.git
git clone https://github.com/kionowo/sawabona-sdk-c.git
cd sawabona-sdk-c
```

Cloned alone, `make ffi` and `make test` stop at `cd: can't cd to ../sawabona`, and `make` at the missing `include/sawabona_proof.h`, the engine's header that `make ffi` copies. With the engine elsewhere, pass `SAWABONA_FFI_DIR=/path/to/sawabona` to `make`.

## Build & test

```sh
make ffi     # build the kernel C ABI from ../sawabona
make test    # build the SDK and run its test suites (proof parity, trust, cache, revocation, allocator, leak, offline token)
make         # build build/libsawabona.a
```

Override `SAWABONA_FFI_DIR`, `FFI_TARGET`, `FFI_LIBDIR` if your checkout differs.

The two AddressSanitizer tests (`test_allocator`, `test_validate_leak`) run
under `setarch -R`, which turns address randomisation off, when `setarch` works
on the machine. GCC 12's AddressSanitizer can hang forever on some kernels
otherwise.

## Usage

```c
#include "sawabona.h"

sawabona_config cfg = {0};
cfg.server_url   = "https://api.sawabona.dev";   /* the hosted engine: nothing to pin */
cfg.license_key  = "saw_...";
cfg.product_slug = "my-product";
/* optional: cfg.cache_dir, cfg.offline_grace_hours (72), cfg.retry_attempts (3),
   cfg.timeout_seconds (10). cfg.tenant_id and cfg.enable_telemetry are unused:
   they stay in the struct only so its layout does not change. */

char *err = NULL;
sawabona_client *c = sawabona_client_new(&cfg, &err);
if (!c) { fprintf(stderr, "%s\n", err); sawabona_free_string(err); return 1; }

sawabona_validation v;
int rc = sawabona_validate(c, &v, &err);
if (rc == SAWABONA_SDK_OK && v.valid) {
    printf("plan=%s features=%zu source=%s\n", v.plan ? v.plan : "-", v.features_len, v.source);
    if (sawabona_has_feature(c, "advanced_export")) { /* ... */ }
} else if (rc == SAWABONA_SDK_ERR_INVALID) {
    fprintf(stderr, "license invalid: %s (%s)\n", err,
            v.refusal_reason ? v.refusal_reason : "no reason code");
}
sawabona_validation_free(&v);    /* on every outcome: it also owns the refusal fields */
sawabona_free_string(err); err = NULL;

/* metered usage; offline → recorded locally and flushed by a later online call */
sawabona_usage u;
sawabona_track_usage(c, "api_call", 1, NULL, &u, &err);
sawabona_usage_free(&u);

if (!sawabona_check_quota(c, "api_call", 1)) { /* over quota, refuse */ }

sawabona_client_free(c);
```

## Trust and production

`sawabona_validate` reads the licence from a **signed entitlement** the SDK
verifies with libsodium against a public key **built into your binary** —
online **and on cache load** (a forged offline cache is rejected). That is the
only check that holds on a machine whose user wants the licence to say more
than it does: they can install a CA and answer any https request, so a key
fetched at run time anchors nothing, and neither does TLS. The `token` JWT is
HS256 and can't be verified client-side.

- **Hosted engine: nothing to pin.** For `api.sawabona.dev` the SDK trusts the
  hosted engine's key, embedded as `SAWABONA_HOSTED_KID` /
  `SAWABONA_HOSTED_PUBLIC_KEY_B64` in `sawabona.h`. It is added for
  `SAWABONA_HOSTED_HOST` only (exact, case-insensitive), and merged with any
  pin. `sawabona_client_trusts_kid(c, kid)` says which kids a client trusts.
- **Self-hosted engine: pin its key.** Get it from
  `GET https://<engine>/api/v1/catalog/public-key` →
  `{"public_key_b64": "...", "kid": "..."}` and embed `{kid → key}` as a
  build-time constant (pin the next one beside the current one before a
  rotation; never fetch it at run time):

  ```c
  const char *kids[]    = { "ed25519-catalog-1" };
  const char *pubkeys[] = { PUBKEY_B64 };
  cfg.server_url          = "https://licence.example.com";
  cfg.trusted_kids        = kids;
  cfg.trusted_pubkeys_b64 = pubkeys;
  cfg.trusted_keys_count  = 1;
  ```
- **Strict by default, everywhere.** A bad signature, an unknown `kid`, an
  expired entitlement, a device mismatch — **or an answer with no signed
  entitlement at all** — is `SAWABONA_SDK_ERR_INVALID`, and an unsigned cache
  entry is never served. A client with no trust anchor (not the hosted engine,
  nothing pinned) is refused by `sawabona_client_new`, with a message that says
  how to fix it.
- **Development opt-ins, refused in production.**
  `cfg.allow_unsigned_fallback = 1` (or its older spelling
  `cfg.require_signed = -1`) accepts an online answer with no signed
  entitlement and a client with no anchor; `cfg.allow_insecure_offline_cache = 1`
  serves an unsigned cache entry; `cfg.allow_insecure_http = 1` accepts
  `http://` to a loopback address. `sawabona_client_new` refuses each of them
  when the deployment is production.
- **One variable.** Production means `SAWABONA_ENVIRONMENT`, trimmed and
  case-insensitive, is `production`, `prod` or `staging` (empty counts as
  unset). Nothing else is read for this: `ENVIRONMENT` and `NODE_ENV` mean
  nothing to this SDK.

`SAWABONA_OFFLINE_USAGE_MAX_EVENTS` bounds the offline usage buffer (default
256), both in distinct event types and in buffered events per type.

`sawabona_verify_entitlement()` verifies an envelope standalone.

## Verifying an offline token (no network)

A machine with no network gets its licence as a file: the offline token the
engine issues to `POST /api/v1/licenses/{id}/offline-token` (the vendor's
operator) or `POST /api/v1/licenses/self/offline-token` (the holder, where
the plan allows). `sawabona_verify_offline_token` reads it with nothing but the
bytes, the pinned keys and the clock. It needs no client object and opens no
connection.

```c
/* Pinned in the build: the vendor's registered key, or the engine's catalogue
 * key (`GET /api/v1/catalog/public-key`). Pin the next one beside the current
 * one before a rotation. */
const char *kids[]    = { "ed25519-catalog-1" };
const char *pubkeys[] = { PUBKEY_B64 };

char *licence = NULL, *reason = NULL, *err = NULL;
int rc = sawabona_verify_offline_token(bytes, bytes_len, kids, pubkeys, 1,
                                       "my-product", (long long)time(NULL),
                                       &licence, &reason, &err);
if (rc == SAWABONA_SDK_OK) {
    puts(licence);   /* {"kid":…,"plan_slug":…,"expires_at":…,"scope":…,"metadata":{…},"quantity":50,"max_activations":3} */
} else if (rc == SAWABONA_SDK_ERR_INVALID &&
           strcmp(reason, SAWABONA_OFFLINE_TOKEN_EXPIRED) == 0) {
    /* ask for a new file */
} else {
    fprintf(stderr, "%s (%s)\n", err, reason ? reason : "caller error");
}
sawabona_free_string(licence);
sawabona_free_string(reason);
sawabona_free_string(err);
```

The keys are passed in code. Never read them from a file or the environment
the holder controls, and never fetch them: a key the program obtains at run
time is no anchor on a machine its holder owns. A pinned key that is not 32
bytes of base64 returns `SAWABONA_SDK_ERR` with no `reason`, before the token
is read.

The checks run in this order, and the first failure is the refusal,
returned as `SAWABONA_SDK_ERR_INVALID`. Each `reason` is a stable code, never
reworded; the header defines each one as a `SAWABONA_OFFLINE_TOKEN_*` macro:

| Check | `reason` when it fails |
|---|---|
| At most 64 KiB, JSON in UTF-8, no key written twice, no lone surrogate escape, the four envelope fields with their types, canonical base64, a 64-byte signature | `offline_token_unreadable` |
| `kid` is a pinned key | `offline_token_unknown_key` |
| The signature verifies over the decoded payload | `offline_token_signature_invalid` |
| `schema_version` 1 in the envelope and the payload, `token_type` `offline_license_token_v1` | `offline_token_unsupported` |
| No key written twice and no lone surrogate escape in the payload, every payload field present with its type, metadata an object of strings, quantity and max_activations whole numbers of at least 1, `issued_at` and `expires_at` as `YYYY-MM-DDTHH:MM:SSZ` | `offline_token_unreadable` |
| `product_slug` is the product passed | `offline_token_wrong_product` |
| `now` is not more than 300 s before `issued_at` | `offline_token_not_yet_valid` |
| `now` is before `expires_at` | `offline_token_expired` |

On success, `*out_licence_json` is a JSON object carrying `kid`, `license_id`,
`license_key_hash`, `tenant_id`, `product_slug`, `plan_slug`, `tier`,
`issued_at` and `expires_at` (unix seconds), `scope`: `null` means the
whole product, an array names what of it the licence covers, in the vendor's
words; `metadata`: the vendor's own string entries, `{}` when there are none;
`quantity`: how many of the product the licence counts (seats, machines),
an integer of at least 1, or `null` when it counts none; and
`max_activations`: how many machines the licence may run on, the engine's
"Max activations", an integer of at least 1, present only when the token states
a ceiling (tokens issued before the field state none). A reader of this object
skips any key it does not know, whatever its type: a later version adds keys.

The JSON is read strictly: a key written twice in one object, at any depth,
is unreadable rather than resolved to either copy, and so is an escaped lone
surrogate. A string may hold an escaped NUL; the licence JSON writes it back
escaped, so it is never cut short.

The machine's clock is the only one an air-gapped site has, so a holder who
sets it back extends the token. The token itself is bound to no machine: a
product that honours `max_activations` keeps its own count.

Every SDK checks itself against the same Known-Answer Test,
`sawabona/docs/security/offline_token_kat.json`, which the engine re-signs.
`make test-offline` runs it from the `sawabona` checkout beside this one.

## Behaviour (identical to the other SDKs)

- **validate()**: requests a geometric-proof challenge, computes the proof via
  the kernel, submits it, and reads the authoritative `features` / `plan` from
  the **verified signed entitlement** (the JWT claims only under the
  development opt-in `allow_unsigned_fallback`). Retries transient failures with exponential
  backoff; on `400/401/403/404` at the challenge or the validation it returns
  `SAWABONA_SDK_ERR_INVALID` (no retry), with `refusal_status` set to the HTTP
  status and `refusal_reason` to the engine's stable `reason` code (for example
  `license_expired`), NULL / 0 when the refusal did not arrive in the engine's
  error envelope; `*err` is the sentence, for display. An engine speaking a
  proof protocol this build does not implement returns `SAWABONA_SDK_ERR_UPGRADE`:
  not retried, not a refusal, the cache left alone.
  After exhausting retries it falls back to a cached token within the offline
  grace window (`source == "cache_fallback"`).
- **A refusal drops the licence at once.** A server denial, or a cached
  entitlement the SDK will not serve, clears the features first
  (`sawabona_has_feature` answers 0 from then on), then deletes the cached
  token and usage spool. This client then ignores the cache — no fallback, no
  `check_quota` — until an online validation succeeds. If a file could not be
  deleted, `sawabona_cache_cleanup_error(c)` says which and why; the refusal is
  still what `sawabona_validate` returns.
- **invalidate_cache()**: drops the licence the same way. It returns
  `SAWABONA_SDK_OK`, or `SAWABONA_SDK_ERR` when a file stayed on disk (the
  reason is on `sawabona_cache_cleanup_error(c)`). The licence is dropped either
  way.
- **Dev-only unsigned cache** (`cfg.allow_insecure_offline_cache`, refused in
  production): a cached token that has expired, or cannot be decoded, is
  refused.
- **track_usage()**: posts the event with `Authorization: Bearer <token>`; on a
  transport error it records the delta locally and returns
  `SAWABONA_SDK_ERR_USAGE` with `status == "offline"`.
- **When the allowance is used up**: the engine answers `429` with
  `reason: "quota_exhausted"` and a `resets_at` date. That event can never be
  counted — sent again it is refused again, and sent after the reset it would
  be charged to the wrong period — so the SDK does not keep it. A live
  `track_usage()` returns `SAWABONA_SDK_ERR_QUOTA_EXHAUSTED` with
  `status == "quota_exhausted"`, records nothing, and
  `sawabona_quota_resets_at(c)` gives the date. A buffered event refused this
  way during replay is removed from the buffer and never sent again;
  `sawabona_take_dropped_usage(c, &json, &err)` returns those events as a JSON
  array (`event_type`, `units`, `idempotency_key`, `reason`, `resets_at`),
  each once. A `429` without a `reason` is the request throttle: a buffered
  event stays and is retried later under the same key.
- **check_quota()**: an optimistic local pre-check, not the engine's answer.
  It compares the signed monthly limit with the usage this client buffered
  offline and has not sent yet. It does not see what the engine already counted
  this period — usage acknowledged earlier, other devices, the month rolling
  over — so it can say yes to an event the engine then refuses with
  `SAWABONA_SDK_ERR_QUOTA_EXHAUSTED` on `track_usage`, which is the decision.
  Use it to skip work that is certainly over the limit, never to prove there is
  room.
- **cache**: one HMAC-sealed JSON file per license under `cache_dir`, keyed by a
  device hash derived from `product_slug` + hostname.

## License

Apache-2.0.
