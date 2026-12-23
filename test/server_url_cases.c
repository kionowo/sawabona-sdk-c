/* See server_url_cases.h. */
#include "server_url_cases.h"

static const sawabona_url_case CASES[] = {
    /* https is the only scheme a client is built on. */
    {"https://license.example.com/", 0, 0, NULL, "https is accepted"},
    {"http://license.example.com", 0, 1, "must use https", "plain http is refused"},
    {"ftp://license.example.com", 0, 1, "scheme must be https", "another scheme is refused"},
    {"license.example.com", 0, 1, "absolute URL", "a url with no scheme is refused"},

    /* The development opt-in, and how far it reaches. */
    {"http://127.0.0.1:8080/", 0, 1, "must use https", "loopback still needs the opt-in"},
    {"http://127.0.0.1:8080/", 1, 0, NULL, "loopback with the opt-in"},
    {"http://localhost:8080", 1, 0, NULL, "localhost with the opt-in"},
    {"http://LOCALHOST:8080", 1, 0, NULL, "localhost whatever its case"},
    {"http://[::1]:8080", 1, 0, NULL, "::1 with the opt-in"},
    {"http://127.9.9.9:1", 1, 0, NULL, "the whole 127/8 block"},
    {"http://192.168.1.10:8080", 1, 1, "loopback", "a LAN address is refused"},
    {"http://10.0.0.1:1", 1, 1, "loopback", "a private address is refused"},
    {"http://0.0.0.0:1", 1, 1, "loopback", "the unspecified address is refused"},
    {"http://[::2]:1", 1, 1, "loopback", "another IPv6 address is refused"},

    /* A name that resolves to 127.0.0.1 is still a name: the policy must not
     * depend on an answer the owner of a zone chooses. */
    {"http://localtest.me:8080", 1, 1, "loopback", "a zone answering 127.0.0.1"},
    {"http://127.0.0.1.nip.io:8080", 1, 1, "loopback", "a name shaped like an address"},
    {"http://localhost.evil.example:8080", 1, 1, "loopback", "a name ending in a domain"},
    {"http://notlocalhost:8080", 1, 1, "loopback", "a name containing localhost"},

    /* `a@b` is host `b` with user `a`, which is the opposite of how it reads. */
    {"https://127.0.0.1@evil.example/", 1, 1, "user information", "userinfo, address first"},
    {"https://evil.example@127.0.0.1/", 1, 1, "user information", "userinfo, name first"},
    {"http://127.0.0.1@evil.example/", 1, 1, "user information", "userinfo over http"},
    {"http://evil.example@127.0.0.1/", 1, 1, "user information", "userinfo over http, reversed"},
    {"https://user:password@license.example.com/", 1, 1, "user information", "credentials in the URL"},
    {"https://user@license.example.com/", 1, 1, "user information", "a bare username"},
};

const sawabona_url_case *sawabona_url_cases(size_t *count) {
    if (count) *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
