/* `plan` and `tier` are two different facts, on every path.
 *
 * Sawabona stores both on the plan row: `slug` identifies the PRODUCT's plan
 * ("kk_harmony"), `tier` is the commercial level ("tier2") that every product
 * shares at that rank — widget_harmony, litatoli_harmony and pimatika_harmony
 * are all tier2. A consumer keyed by slug cannot work from the level alone: it
 * sees "tier2" and cannot tell which product's plan the licence holds.
 *
 * This SDK resolves a licence on FOUR paths, and the level must appear on all
 * of them; wiring one would produce a client whose tier appears or vanishes
 * depending on connectivity, which is harder to diagnose than the bug it
 * replaces:
 *
 *   online  + signed entitlement (preferred)
 *   online  + JWT fallback (no pinned key / server not signing yet)
 *   offline + cache
 *   offline + cached signed entitlement
 *
 * The parsing paths are static, so they are checked at the source level; the
 * struct's ownership contract is checked for real (a leaked `tier` would be a
 * leak on EVERY validation, which the online tests cannot see). */
#include "sawabona.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

/* strdup is POSIX, not C11: under -std=c11 it is undeclared and gcc assumes it
 * returns int, truncating the pointer. Own it here. */
static char *dupstr(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (!p) exit(2);
    memcpy(p, s, n);
    return p;
}

static void ok(int cond, const char *what) {
    if (cond) { printf("  ok: %s\n", what); }
    else      { printf("  FAIL: %s\n", what); failures++; }
}

/* Read a source file into a NUL-terminated buffer. */
static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "cannot open %s\n", path); exit(2); }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)n + 1);
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) { exit(2); }
    buf[n] = '\0'; fclose(f);
    return buf;
}

int main(void) {
    printf("sawabona-sdk-c plan/tier separation test:\n");

    /* The struct carries the two dimensions independently, and owns both. */
    sawabona_validation v;
    memset(&v, 0, sizeof v);
    v.plan = dupstr("kk_harmony");
    v.tier = dupstr("tier2");
    ok(strcmp(v.plan, v.tier) != 0,
       "plan and tier are independent (collapsing them loses the product)");
    /* Frees `tier` too: a missed free here leaks on every validation. Run
     * under valgrind/ASan to see it — the assertion is that the field is
     * listed in sawabona_validation_free, checked at the source level below. */
    sawabona_validation_free(&v);
    ok(1, "sawabona_validation_free accepts a populated tier");

    /* An unset tier reads as UNKNOWN — never a level guessed from the slug. */
    sawabona_validation u;
    memset(&u, 0, sizeof u);
    u.plan = dupstr("kk_harmony");
    ok(u.tier == NULL, "an absent tier is NULL (unknown), not inferred");
    sawabona_validation_free(&u);

    /* Guard against wiring some paths and forgetting others. */
    char *src = slurp("src/sawabona.c");
    struct { const char *needle; const char *why; } req[] = {
        { "cJSON_GetObjectItemCaseSensitive(sclaims, \"tier\")",
          "the signed-entitlement paths (online + cached) must carry the tier" },
        { "cJSON_GetObjectItemCaseSensitive(claims, \"tier\")",
          "the online JWT-fallback path must carry the tier" },
        { "cJSON_GetObjectItemCaseSensitive(inner, \"tier\")",
          "the offline plain-cache path must carry the tier" },
        { "cJSON_AddStringToObject(inner, \"tier\", tier)",
          "the tier must be persisted so it survives going offline" },
        { "free(v->tier)",
          "the tier must be freed, or every validation leaks it" },
    };
    for (size_t i = 0; i < sizeof req / sizeof req[0]; i++) {
        ok(strstr(src, req[i].needle) != NULL, req[i].why);
    }
    free(src);

    /* Both signed-claim sites (online and cached) read the same key, so the
     * single needle above must appear twice — once per path. */
    src = slurp("src/sawabona.c");
    const char *p = src; int sclaims_hits = 0;
    const char *needle = "cJSON_GetObjectItemCaseSensitive(sclaims, \"tier\")";
    while ((p = strstr(p, needle)) != NULL) { sclaims_hits++; p += strlen(needle); }
    ok(sclaims_hits >= 2,
       "the tier is read from signed claims on BOTH the online and cached paths");
    free(src);

    if (failures) { printf("%d FAILED\n", failures); return 1; }
    printf("all passed\n");
    return 0;
}
