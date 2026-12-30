#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "netpgp.h"

static int failures;
static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) ++failures;
}

int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    netpgp_t pgp = {0};
    char data[] = "NetPGP C API\0binary\r\n\x1a\xff\n";
    char bytes[65536], plain[65536];
    const size_t len = sizeof(data) - 1;
    check("set/get/increment/unset variable",
          netpgp_setvar(&pgp, "counter", "1") && netpgp_incvar(&pgp, "counter", 2) &&
          strcmp(netpgp_getvar(&pgp, "counter"), "3") == 0 &&
          netpgp_unsetvar(&pgp, "counter") && !netpgp_getvar(&pgp, "counter"));
    if (!netpgp_set_homedir(&pgp, argv[1], NULL, 0) ||
        !netpgp_setvar(&pgp, "userid", argv[2]) ||
        !netpgp_setvar(&pgp, "need seckey", "1") ||
        !netpgp_setvar(&pgp, "pass-fd", "0") ||
        !netpgp_setvar(&pgp, "hash", "SHA256") ||
        !netpgp_setvar(&pgp, "cipher", "AES256") || !netpgp_init(&pgp)) {
        check("initialize context and keyrings", 0);
        return 1;
    }
    check("initialize context and keyrings", 1);
    const char *version = netpgp_get_info("version");
    check("library version information", version && *version);
    check("debug flag registration", netpgp_set_debug("api-smoke.c") &&
          netpgp_get_debug("api-smoke.c"));
    check("find key", netpgp_find_key(&pgp, argv[2]));
    char *value = NULL;
    check("list keys JSON", netpgp_list_keys_json(&pgp, &value, 0) > 0 && value);
    FILE *formatted = fopen("api-formatted.txt", "w+");
    check("format key listing JSON", formatted && value &&
          netpgp_format_json(formatted, value, 0) == 1);
    if (formatted) fclose(formatted);
    free(value);
    value = NULL;
    check("matching key JSON", netpgp_match_keys_json(&pgp, &value, argv[2], "mr", 0) > 0 && value);
    free(value);
    value = netpgp_get_key(&pgp, argv[2], "mr");
    check("key metadata", value && *value);
    free(value);
    value = netpgp_export_key(&pgp, argv[2]);
    check("export public key", value && strstr(value, "BEGIN PGP PUBLIC KEY BLOCK"));
    free(value);
    FILE *matches = fopen("api-matches.txt", "w+");
    check("match key in machine-readable format", matches &&
          netpgp_match_keys(&pgp, argv[2], "mr", matches, 0) == 1);
    if (matches) fclose(matches);
    FILE *pubkeys = fopen("api-pubkeys.txt", "w+");
    check("match public keys", pubkeys && netpgp_match_pubkeys(&pgp, argv[2], pubkeys) == 1);
    if (pubkeys) fclose(pubkeys);
    check("validate keyring signatures", netpgp_validate_sigs(&pgp));
    for (int armor = 0; armor < 2; ++armor) {
        int n = netpgp_sign_memory(&pgp, argv[2], data, len, bytes, sizeof(bytes), armor, 0);
        check(armor ? "armored memory sign" : "binary memory sign", n > 0);
        int got = n > 0 ? netpgp_verify_memory(&pgp, bytes, n, plain, sizeof(plain), armor) : 0;
        check(armor ? "armored memory verify and recover" : "binary memory verify and recover",
              got == (int)len && memcmp(plain, data, len) == 0);
        n = netpgp_encrypt_memory(&pgp, argv[2], data, len, bytes, sizeof(bytes), armor);
        check(armor ? "armored memory encrypt" : "binary memory encrypt", n > 0);
        got = n > 0 ? netpgp_decrypt_memory(&pgp, bytes, n, plain, sizeof(plain), armor) : 0;
        check(armor ? "armored memory decrypt" : "binary memory decrypt",
              got == (int)len && memcmp(plain, data, len) == 0);
    }
    check("release context", netpgp_end(&pgp));
    return failures ? 1 : 0;
}
