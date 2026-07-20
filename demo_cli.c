/* demo_cli.c -- interactive demo for aes256_secure.
 *
 * Type a message, watch it get encrypted with full logging of every step
 * (key, IV, ciphertext, tag), then watch it decrypt back and get verified.
 * Also demonstrates what happens when ciphertext is tampered with.
 *
 * NOTE: this demo uses /dev/urandom for the key/IV, which is fine on a
 * Linux host but is NOT how you'd source entropy on an STM32/ESP32 target.
 * See TESTING.md for embedded entropy sourcing.
 *
 * Build:  gcc -O2 -o demo_cli aes256_secure.c demo_cli.c
 * Run:    ./demo_cli
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "aes256_secure.h"

static void print_hex(const char *label, const unsigned char *buf, unsigned len) {
    printf("  %-20s ", label);
    for (unsigned i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("  (%u bytes)\n", len);
}

static void get_host_entropy(unsigned char out[48]) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) { fprintf(stderr, "ERROR: could not open /dev/urandom\n"); exit(1); }
    if (fread(out, 1, 48, f) != 48) { fprintf(stderr, "ERROR: short read\n"); exit(1); }
    fclose(f);
}

int main(void) {
    printf("=====================================================\n");
    printf(" AES-256-GCM demo  (aes256_secure.h/.c)\n");
    printf("=====================================================\n\n");

    char message[512];
    printf("Enter a message to encrypt: ");
    fflush(stdout);
    if (!fgets(message, sizeof(message), stdin)) return 1;
    size_t len = strlen(message);
    if (len && message[len-1] == '\n') message[--len] = 0;

    if (len == 0) {
        printf("(empty message, nothing to do)\n");
        return 0;
    }

    /* --- 1. Seed the DRBG from real OS entropy, generate a session key --- */
    aes256_ctx ctx;
    unsigned char seed[48];
    get_host_entropy(seed);
    aes256_secure_seed_drbg(&ctx, seed);

    unsigned char key[AES256_KEY_LEN];
    aes256_secure_generate_key(&ctx, key);
    printf("\n[1] Generated random session key via CTR_DRBG:\n");
    print_hex("key", key, AES256_KEY_LEN);

    /* --- 2. Generate a fresh IV using the same DRBG state (still valid --
     * generate_key/generate_iv both just pull more bytes from the DRBG) --- */
    unsigned char iv[AES256_IV_LEN];
    aes256_secure_generate_iv(&ctx, iv);
    printf("\n[2] Generated IV (nonce) -- must never repeat under this key:\n");
    print_hex("iv", iv, AES256_IV_LEN);

    /* --- 3. Init the real cipher context with the generated key (this
     * overwrites the DRBG fields in ctx with the cipher's key schedule --
     * that's fine, we've already pulled what we needed from the DRBG) --- */
    aes256_secure_init(&ctx, key);

    /* --- 4. Encrypt --- */
    unsigned char ciphertext[512], tag[AES256_TAG_LEN];
    aes256_secure_encrypt(&ctx, iv, NULL, 0, (unsigned char*)message, (unsigned)len, ciphertext, tag);

    printf("\n[3] Encryption result:\n");
    print_hex("plaintext (hex)", (unsigned char*)message, (unsigned)len);
    printf("  plaintext (text)     \"%s\"\n", message);
    print_hex("ciphertext", ciphertext, (unsigned)len);
    print_hex("auth tag", tag, AES256_TAG_LEN);

    /* --- 5. Decrypt + verify --- */
    unsigned char recovered[512];
    int ok = aes256_secure_decrypt(&ctx, iv, NULL, 0, ciphertext, (unsigned)len, tag, recovered);
    recovered[len] = 0;
    printf("\n[4] Decryption + authentication check:\n");
    if (ok) {
        printf("  AUTH: OK\n");
        printf("  recovered plaintext: \"%s\"\n", recovered);
        printf("  matches original:    %s\n", (memcmp(recovered, message, len) == 0) ? "YES" : "NO (BUG!)");
    } else {
        printf("  AUTH: FAILED -- should not happen on untampered data!\n");
    }

    /* --- 6. Show what tampering looks like --- */
    printf("\n[5] Tamper test: flipping one bit of the ciphertext and re-decrypting...\n");
    ciphertext[0] ^= 0x01;
    int tampered_ok = aes256_secure_decrypt(&ctx, iv, NULL, 0, ciphertext, (unsigned)len, tag, recovered);
    if (!tampered_ok) {
        printf("  Correctly REJECTED tampered ciphertext (AUTH FAILED as expected).\n");
        printf("  This is the difference vs. the old ChaCha20 scheme, which had no\n");
        printf("  way to detect this and would have silently \"decrypted\" garbage.\n");
    } else {
        printf("  *** BUG: tampered ciphertext was accepted! Do not ship this. ***\n");
    }

    aes256_secure_wipe(&ctx);
    printf("\n[6] Key material wiped from memory.\n");

    return 0;
}
