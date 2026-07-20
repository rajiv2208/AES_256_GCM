#include <stdio.h>
#include <string.h>
#include "aes256_secure.h"

static void hex2bin(const char *hex, unsigned char *out, int outlen) {
    for (int i = 0; i < outlen; i++) sscanf(hex + i*2, "%2hhx", &out[i]);
}
static void print_hex(const char *label, const unsigned char *buf, int len) {
    printf("%s: ", label);
    for (int i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");
}

int main(void) {
    unsigned char key[32]; hex2bin("feffe9928665731c6d6a8f9467308308"
                                    "feffe9928665731c6d6a8f9467308308", key, 32);
    unsigned char iv[12];  hex2bin("cafebabefacedbaddecaf888", iv, 12);
    unsigned char pt[64];  hex2bin("d9313225f88406e5a55909c5aff5269a"
                                   "86a7a9531534f7da2e4c303d8a318a72"
                                   "1c3c0c95956809532fcf0e2449a6b525"
                                   "b16aedf5aa0de657ba637b391aafd255", pt, 64);
    unsigned char expected_ct[64]; hex2bin("522dc1f099567d07f47f37a32a84427d"
                                            "643a8cdcbfe5c0c97598a2bd2555d1aa"
                                            "8cb08e48590dbb3da7b08b1056828838"
                                            "c5f61e6393ba7a0abcc9f662898015ad", expected_ct, 64);
    unsigned char expected_tag[16]; hex2bin("b094dac5d93471bdec1a502270e3cc6c", expected_tag, 16);

    aes256_ctx ctx;
    aes256_secure_init(&ctx, key);

    unsigned char ct[64], tag[16];
    aes256_secure_encrypt(&ctx, iv, NULL, 0, pt, 64, ct, tag);

    int ok = (memcmp(ct, expected_ct, 64) == 0) && (memcmp(tag, expected_tag, 16) == 0);
    printf("[NIST CAVP vector] %s\n", ok ? "PASS" : "FAIL");
    if (!ok) {
        print_hex("  got ct ", ct, 64);
        print_hex("  want ct", expected_ct, 64);
    }

    unsigned char out[64];
    int auth_ok = aes256_secure_decrypt(&ctx, iv, NULL, 0, ct, 64, tag, out);
    int rt_ok = auth_ok && (memcmp(out, pt, 64) == 0);
    printf("[round trip decrypt] %s\n", rt_ok ? "PASS" : "FAIL");

    ct[0] ^= 0x01;
    int should_fail = aes256_secure_decrypt(&ctx, iv, NULL, 0, ct, 64, tag, out);
    printf("[tamper detection] %s\n", (should_fail == 0) ? "PASS" : "FAIL");

    aes256_secure_wipe(&ctx);
    printf("\n%s\n", (ok && rt_ok && !should_fail) ? "ALL TESTS PASSED" : "SOME TESTS FAILED");
    return (ok && rt_ok && !should_fail) ? 0 : 1;
}
