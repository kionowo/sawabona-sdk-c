/* The Base64 decoder behind signature verification accepts exactly what the
 * wire carries and nothing else.
 *
 * It decodes three kinds of field: an envelope's payload and signature and a
 * pinned public key (standard alphabet, padded — what the engine writes), and
 * a JWT's segments (URL-safe alphabet, no padding). The loop it replaced
 * shifted a signed int left for every character without discarding the bits
 * already consumed, which overflowed on the seventh character — undefined
 * behaviour on every signature check — and skipped any byte it did not
 * recognise, so a corrupted field decoded to something instead of nothing.
 *
 * The decoder is file-local, so the SDK source is compiled into this test.
 */
#include "../src/sawabona.c"

static int failures;

static void expect_decodes(const char *what, const char *in, b64_variant v, const unsigned char *want, size_t want_len) {
    size_t got_len = 0;
    unsigned char *got = b64_decode(in, strlen(in), v, &got_len);
    if (!got) { fprintf(stderr, "  FAIL: %s: refused\n", what); failures++; return; }
    if (got_len != want_len || memcmp(got, want, want_len) != 0) {
        fprintf(stderr, "  FAIL: %s: %zu byte(s), expected %zu\n", what, got_len, want_len);
        failures++;
    } else {
        printf("  ok: %s\n", what);
    }
    free(got);
}

static void expect_refuses(const char *what, const char *in, b64_variant v) {
    size_t got_len = 0;
    unsigned char *got = b64_decode(in, strlen(in), v, &got_len);
    if (got) { fprintf(stderr, "  FAIL: %s: decoded %zu byte(s)\n", what, got_len); failures++; free(got); return; }
    printf("  ok: %s\n", what);
}

int main(void) {
    printf("sawabona-sdk-c base64 decoder:\n");
    if (sodium_init() < 0) { fprintf(stderr, "sodium_init failed\n"); return 1; }

    /* A long input: 3 000 bytes, through every bit position of the
     * accumulator many times over, in both alphabets. */
    unsigned char raw[3000];
    for (size_t i = 0; i < sizeof raw; i++) raw[i] = (unsigned char)(i * 7 + 3);
    char std_b64[sodium_base64_ENCODED_LEN(sizeof raw, sodium_base64_VARIANT_ORIGINAL)];
    char url_b64[sodium_base64_ENCODED_LEN(sizeof raw, sodium_base64_VARIANT_URLSAFE_NO_PADDING)];
    sodium_bin2base64(std_b64, sizeof std_b64, raw, sizeof raw, sodium_base64_VARIANT_ORIGINAL);
    sodium_bin2base64(url_b64, sizeof url_b64, raw, sizeof raw, sodium_base64_VARIANT_URLSAFE_NO_PADDING);
    expect_decodes("3000 bytes, standard alphabet, padded", std_b64, B64_STANDARD, raw, sizeof raw);
    expect_decodes("3000 bytes, URL-safe alphabet, unpadded", url_b64, B64_URL_NOPAD, raw, sizeof raw);

    /* Lengths that need one and two padding characters. */
    expect_decodes("one byte, padded", "QQ==", B64_STANDARD, (const unsigned char *)"A", 1);
    expect_decodes("two bytes, padded", "QUI=", B64_STANDARD, (const unsigned char *)"AB", 2);
    expect_decodes("three bytes, no padding needed", "QUJD", B64_STANDARD, (const unsigned char *)"ABC", 3);
    expect_decodes("one byte, URL-safe, unpadded", "QQ", B64_URL_NOPAD, (const unsigned char *)"A", 1);
    expect_decodes("the JWT payload the tests use", "eyJmZWF0dXJlcyI6W119", B64_URL_NOPAD,
                   (const unsigned char *)"{\"features\":[]}", 15);

    /* A character outside the alphabet refuses the whole input — it used to
     * be skipped, so a corrupted signature still decoded to SOMETHING. */
    expect_refuses("a '!' in the middle", "QUJD!QUJD", B64_STANDARD);
    expect_refuses("a space in the middle", "QUJD QUJD", B64_STANDARD);
    expect_refuses("a '!' in the middle, URL-safe", "QUJD!QUJD", B64_URL_NOPAD);
    expect_refuses("a NUL-free but non-ASCII byte", "QUJD\xc3\xa9", B64_STANDARD);

    /* Padding is accepted only where it belongs. */
    expect_refuses("padding in the middle", "QQ==QUJD", B64_STANDARD);
    expect_refuses("padding where none is due", "QUJD=", B64_STANDARD);
    expect_refuses("padding in a URL-safe, unpadded field", "QQ==", B64_URL_NOPAD);
    expect_refuses("a truncated group", "Q", B64_STANDARD);
    expect_refuses("a truncated group, URL-safe", "Q", B64_URL_NOPAD);
    expect_refuses("standard padding missing", "QQ", B64_STANDARD);

    /* The alphabets are not interchangeable: a field written in one is not
     * read with the other. */
    expect_refuses("URL-safe characters in a standard field", "-_-_", B64_STANDARD);
    expect_refuses("standard characters in a URL-safe field", "+/+/", B64_URL_NOPAD);

    if (failures) { fprintf(stderr, "%d failure(s)\n", failures); return 1; }
    printf("all passed\n");
    return 0;
}
