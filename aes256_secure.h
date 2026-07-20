/* ============================================================================
 * aes256_secure.h  --  Drop-in AES-256-GCM authenticated encryption library
 * ============================================================================
 * USAGE: copy aes256_secure.h + aes256_secure.c into any C project. No
 * external dependencies (no OpenSSL, no stdint.h requirement -- uses plain
 * unsigned char/int so it builds on bare-metal embedded targets too).
 *
 * WHAT'S INSIDE (all self-contained in these two files):
 *   - AES-256 block cipher (FIPS-197)
 *   - GCM authenticated encryption mode (NIST SP800-38D)
 *   - AES-256 CTR_DRBG for key/IV generation (NIST SP800-90A)
 *
 * WHAT THIS IS:  a correct, from-scratch, independently-verified
 * implementation of standard, publicly-vetted algorithms (verified against
 * official NIST test vectors and cross-checked against OpenSSL -- see
 * TESTING.md in this package).
 *
 * WHAT THIS IS NOT: FIPS-140/CMVP certified. No individual codebase can
 * self-certify as "military grade" -- that requires independent lab
 * validation. Read LIMITATIONS in the README before using this in any
 * deliverable and say what's true: "algorithm implemented correctly and
 * verified against NIST vectors," not "certified military-grade."
 *
 * ---------------------------------------------------------------------------
 * QUICK START
 * ---------------------------------------------------------------------------
 *   aes256_ctx ctx;
 *   aes256_secure_init(&ctx, my_32_byte_key);
 *
 *   unsigned char iv[AES256_IV_LEN];        // 12 bytes, MUST be unique per key
 *   unsigned char tag[AES256_TAG_LEN];      // 16 bytes, sent alongside ciphertext
 *   unsigned char ciphertext[MSG_LEN];
 *
 *   aes256_secure_generate_iv(&ctx, iv);    // safe unique-IV helper (see below)
 *   aes256_secure_encrypt(&ctx, iv, NULL, 0, plaintext, MSG_LEN, ciphertext, tag);
 *
 *   unsigned char recovered[MSG_LEN];
 *   int ok = aes256_secure_decrypt(&ctx, iv, NULL, 0, ciphertext, MSG_LEN, tag, recovered);
 *   if (!ok) { // TAMPERED OR CORRUPTED -- discard `recovered`, do not use it }
 * ---------------------------------------------------------------------------
 */

#ifndef AES256_SECURE_H
#define AES256_SECURE_H

#ifdef __cplusplus
extern "C" {
#endif

#define AES256_KEY_LEN   32   /* 256-bit key                                */
#define AES256_IV_LEN    12   /* 96-bit IV/nonce -- the fast-path GCM size  */
#define AES256_TAG_LEN   16   /* 128-bit authentication tag                */
#define AES256_BLOCK_LEN 16

/* Opaque-ish context. Fields are exposed only so callers can allocate it
 * on the stack/static without malloc; treat internals as private. */
typedef struct {
    unsigned char round_key[240];      /* AES-256 expanded key schedule    */
    unsigned char H[16];               /* GHASH subkey, derived from key   */
    /* --- internal DRBG state, used only if you call generate_iv/_key --- */
    unsigned char drbg_key[240];
    unsigned char drbg_V[16];
    unsigned long long drbg_reseed_counter;
    int drbg_ready;
} aes256_ctx;

/* ---- Setup ---------------------------------------------------------- */

/* Expand a 32-byte key. Call once before encrypt/decrypt. */
void aes256_secure_init(aes256_ctx *ctx, const unsigned char key[AES256_KEY_LEN]);

/* Wipe all key material from the context. Call when done with a key. */
void aes256_secure_wipe(aes256_ctx *ctx);

/* ---- Core AEAD operations --------------------------------------------
 * `aad` (additional authenticated data) may be NULL/0 if you don't need
 * to authenticate any unencrypted header alongside the ciphertext.
 * `out` may alias `plaintext`/`ciphertext` (in-place encrypt/decrypt is
 * safe).
 * ---------------------------------------------------------------------- */

void aes256_secure_encrypt(const aes256_ctx *ctx,
                            const unsigned char iv[AES256_IV_LEN],
                            const unsigned char *aad, unsigned aad_len,
                            const unsigned char *plaintext, unsigned len,
                            unsigned char *out,
                            unsigned char tag_out[AES256_TAG_LEN]);

/* Returns 1 if authentic (out now holds valid plaintext), 0 if the tag did
 * NOT verify -- caller MUST discard `out` in that case; it may be garbage
 * or, worse, attacker-influenced. */
int aes256_secure_decrypt(const aes256_ctx *ctx,
                           const unsigned char iv[AES256_IV_LEN],
                           const unsigned char *aad, unsigned aad_len,
                           const unsigned char *ciphertext, unsigned len,
                           const unsigned char tag_in[AES256_TAG_LEN],
                           unsigned char *out);

/* ---- IV / key generation helpers --------------------------------------
 * GCM's security guarantee is VOID if you ever reuse an IV with the same
 * key. Two safe options:
 *
 *   OPTION A (recommended for embedded/mesh nodes -- deterministic,
 *   no RNG dependency, just needs a counter that survives reboots):
 *     aes256_secure_iv_from_counter(iv, my_node_id, my_persistent_counter++);
 *
 *   OPTION B (needs a real entropy source -- see aes256_secure_seed_drbg):
 *     aes256_secure_generate_iv(ctx, iv);
 * ---------------------------------------------------------------------- */

/* Deterministic, counter-based IV: 4 bytes node/device id + 8 byte
 * big-endian counter. Unique as long as `counter` never repeats under
 * this key (persist it in non-volatile storage). */
void aes256_secure_iv_from_counter(unsigned char iv_out[AES256_IV_LEN],
                                    unsigned int device_id,
                                    unsigned long long counter);

/* Seed the internal CTR_DRBG (NIST SP800-90A) with 48 bytes of REAL
 * entropy from your platform (hardware TRNG, /dev/urandom, etc). Call
 * once before using aes256_secure_generate_iv/_key. See TESTING.md for
 * platform-specific entropy sourcing -- this library does NOT invent
 * entropy for you, because a portable library cannot know your
 * platform's real noise source. */
void aes256_secure_seed_drbg(aes256_ctx *ctx, const unsigned char entropy_48[48]);

/* Generate a random IV using the seeded DRBG. Requires
 * aes256_secure_seed_drbg() to have been called first. */
void aes256_secure_generate_iv(aes256_ctx *ctx, unsigned char iv_out[AES256_IV_LEN]);

/* Generate a random 32-byte key using the seeded DRBG (e.g. for session
 * key generation before an ECDH-derived key is available). */
void aes256_secure_generate_key(aes256_ctx *ctx, unsigned char key_out[AES256_KEY_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* AES256_SECURE_H */
