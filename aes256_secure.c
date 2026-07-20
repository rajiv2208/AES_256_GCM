/* ============================================================================
 * aes256_secure.c  --  implementation. See aes256_secure.h for the public API
 * and usage docs. Pure C, no external dependencies.
 * ============================================================================
 */
#include "aes256_secure.h"

typedef unsigned char u8;
typedef unsigned int  u32;

/* ===================== AES-256 core (FIPS-197) ========================= */

static const u8 sbox[256] = {
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const u8 rcon[15] = {
  0x8d,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36,0x6c,0xd8,0xab,0x4d
};

#define NK 8
#define NB 4
#define NR 14
#define ROUNDKEYLEN (NB*4*(NR+1)) /* 240 */

static u8 gmul(u8 a, u8 b) {
    u8 p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        u8 hi = a & 0x80;
        a = (u8)(a << 1);
        if (hi) a ^= 0x1b;
        b >>= 1;
    }
    return p;
}

static void aes256_expand_key(u8 rk[ROUNDKEYLEN], const u8 key[32]) {
    for (int i = 0; i < NK; i++) {
        rk[i*4+0]=key[i*4+0]; rk[i*4+1]=key[i*4+1];
        rk[i*4+2]=key[i*4+2]; rk[i*4+3]=key[i*4+3];
    }
    u8 temp[4];
    int rcon_iter = 1;
    for (int i = NK; i < NB*(NR+1); i++) {
        temp[0]=rk[(i-1)*4+0]; temp[1]=rk[(i-1)*4+1];
        temp[2]=rk[(i-1)*4+2]; temp[3]=rk[(i-1)*4+3];

        if (i % NK == 0) {
            u8 t = temp[0];
            temp[0]=(u8)(sbox[temp[1]]^rcon[rcon_iter]);
            temp[1]=sbox[temp[2]]; temp[2]=sbox[temp[3]]; temp[3]=sbox[t];
            rcon_iter++;
        } else if (i % NK == 4) {
            temp[0]=sbox[temp[0]]; temp[1]=sbox[temp[1]];
            temp[2]=sbox[temp[2]]; temp[3]=sbox[temp[3]];
        }
        rk[i*4+0]=(u8)(rk[(i-NK)*4+0]^temp[0]);
        rk[i*4+1]=(u8)(rk[(i-NK)*4+1]^temp[1]);
        rk[i*4+2]=(u8)(rk[(i-NK)*4+2]^temp[2]);
        rk[i*4+3]=(u8)(rk[(i-NK)*4+3]^temp[3]);
    }
}

static void add_round_key(u8 *state, const u8 *rk) { for (int i=0;i<16;i++) state[i]^=rk[i]; }
static void sub_bytes(u8 *state) { for (int i=0;i<16;i++) state[i]=sbox[state[i]]; }

static void shift_rows(u8 *state) {
    u8 t;
    t=state[1]; state[1]=state[5]; state[5]=state[9]; state[9]=state[13]; state[13]=t;
    t=state[2]; state[2]=state[10]; state[10]=t;
    t=state[6]; state[6]=state[14]; state[14]=t;
    t=state[15]; state[15]=state[11]; state[11]=state[7]; state[7]=state[3]; state[3]=t;
}

static void mix_columns(u8 *state) {
    for (int c=0;c<4;c++) {
        u8 *col = state + c*4;
        u8 a0=col[0],a1=col[1],a2=col[2],a3=col[3];
        col[0]=(u8)(gmul(a0,2)^gmul(a1,3)^a2^a3);
        col[1]=(u8)(a0^gmul(a1,2)^gmul(a2,3)^a3);
        col[2]=(u8)(a0^a1^gmul(a2,2)^gmul(a3,3));
        col[3]=(u8)(gmul(a0,3)^a1^a2^gmul(a3,2));
    }
}

static void aes256_encrypt_block(const u8 rk[ROUNDKEYLEN], u8 block[16]) {
    add_round_key(block, rk);
    for (int round=1; round<NR; round++) {
        sub_bytes(block); shift_rows(block); mix_columns(block);
        add_round_key(block, rk+round*16);
    }
    sub_bytes(block); shift_rows(block);
    add_round_key(block, rk+NR*16);
}

/* ===================== GHASH + GCM (SP800-38D) ========================= */

static void ghash_mul(const u8 X[16], const u8 Y[16], u8 out[16]) {
    u8 Z[16]={0}, V[16];
    for (int i=0;i<16;i++) V[i]=Y[i];
    for (int i=0;i<128;i++) {
        int byte_i=i/8, bit_i=7-(i%8);
        if (X[byte_i] & (1<<bit_i)) for (int j=0;j<16;j++) Z[j]^=V[j];
        int lsb = V[15]&1;
        for (int j=15;j>0;j--) V[j]=(u8)((V[j]>>1)|((V[j-1]&1)<<7));
        V[0]=(u8)(V[0]>>1);
        if (lsb) V[0]^=0xe1;
    }
    for (int j=0;j<16;j++) out[j]=Z[j];
}

static void ghash(const u8 H[16], const u8 *aad, unsigned aad_len,
                   const u8 *c, unsigned c_len, u8 out[16]) {
    u8 Y[16]={0}, block[16];
    unsigned i;
    for (i=0;i+16<=aad_len;i+=16) { for(int j=0;j<16;j++) Y[j]^=aad[i+j]; ghash_mul(Y,H,Y); }
    if (i<aad_len) {
        for (int j=0;j<16;j++) block[j]=0;
        for (unsigned j=0;j<aad_len-i;j++) block[j]=aad[i+j];
        for (int j=0;j<16;j++) Y[j]^=block[j]; ghash_mul(Y,H,Y);
    }
    for (i=0;i+16<=c_len;i+=16) { for(int j=0;j<16;j++) Y[j]^=c[i+j]; ghash_mul(Y,H,Y); }
    if (i<c_len) {
        for (int j=0;j<16;j++) block[j]=0;
        for (unsigned j=0;j<c_len-i;j++) block[j]=c[i+j];
        for (int j=0;j<16;j++) Y[j]^=block[j]; ghash_mul(Y,H,Y);
    }
    unsigned long long aad_bits=(unsigned long long)aad_len*8ULL;
    unsigned long long c_bits=(unsigned long long)c_len*8ULL;
    for (int j=0;j<8;j++) block[j]=(u8)(aad_bits>>(56-8*j));
    for (int j=0;j<8;j++) block[8+j]=(u8)(c_bits>>(56-8*j));
    for (int j=0;j<16;j++) Y[j]^=block[j];
    ghash_mul(Y,H,Y);
    for (int j=0;j<16;j++) out[j]=Y[j];
}

static void inc32(u8 ctr[16]) { for (int i=15;i>=12;i--) if (++ctr[i]!=0) break; }

static void gctr(const u8 rk[ROUNDKEYLEN], u8 ctr[16], const u8 *in, unsigned len, u8 *out) {
    u8 ks[16]; unsigned i=0;
    while (i<len) {
        for (int j=0;j<16;j++) ks[j]=ctr[j];
        aes256_encrypt_block(rk, ks);
        unsigned chunk=(len-i<16)?(len-i):16;
        for (unsigned j=0;j<chunk;j++) out[i+j]=(u8)(in[i+j]^ks[j]);
        inc32(ctr); i+=chunk;
    }
}

/* ===================== Public API ===================== */

void aes256_secure_init(aes256_ctx *ctx, const unsigned char key[AES256_KEY_LEN]) {
    aes256_expand_key(ctx->round_key, key);
    u8 zero[16]={0};
    aes256_encrypt_block(ctx->round_key, zero);
    for (int i=0;i<16;i++) ctx->H[i]=zero[i];
    ctx->drbg_ready = 0;
}

void aes256_secure_wipe(aes256_ctx *ctx) {
    volatile u8 *p = ctx->round_key;
    for (int i=0;i<240;i++) p[i]=0;
    volatile u8 *h = ctx->H;
    for (int i=0;i<16;i++) h[i]=0;
    volatile u8 *dk = ctx->drbg_key;
    for (int i=0;i<240;i++) dk[i]=0;
    volatile u8 *dv = ctx->drbg_V;
    for (int i=0;i<16;i++) dv[i]=0;
    ctx->drbg_reseed_counter = 0;
    ctx->drbg_ready = 0;
}

void aes256_secure_encrypt(const aes256_ctx *ctx,
                            const unsigned char iv[AES256_IV_LEN],
                            const unsigned char *aad, unsigned aad_len,
                            const unsigned char *plaintext, unsigned len,
                            unsigned char *out,
                            unsigned char tag_out[AES256_TAG_LEN]) {
    u8 J0[16];
    for (int i=0;i<12;i++) J0[i]=iv[i];
    J0[12]=0; J0[13]=0; J0[14]=0; J0[15]=1;

    u8 ctr[16]; for (int i=0;i<16;i++) ctr[i]=J0[i];
    inc32(ctr);
    gctr(ctx->round_key, ctr, plaintext, len, out);

    u8 S[16];
    ghash(ctx->H, aad, aad_len, out, len, S);

    u8 tagblock[16]; for (int i=0;i<16;i++) tagblock[i]=J0[i];
    aes256_encrypt_block(ctx->round_key, tagblock);
    for (int i=0;i<16;i++) tag_out[i]=(u8)(tagblock[i]^S[i]);
}

int aes256_secure_decrypt(const aes256_ctx *ctx,
                           const unsigned char iv[AES256_IV_LEN],
                           const unsigned char *aad, unsigned aad_len,
                           const unsigned char *ciphertext, unsigned len,
                           const unsigned char tag_in[AES256_TAG_LEN],
                           unsigned char *out) {
    u8 J0[16];
    for (int i=0;i<12;i++) J0[i]=iv[i];
    J0[12]=0; J0[13]=0; J0[14]=0; J0[15]=1;

    u8 S[16];
    ghash(ctx->H, aad, aad_len, ciphertext, len, S);

    u8 tagblock[16]; for (int i=0;i<16;i++) tagblock[i]=J0[i];
    aes256_encrypt_block(ctx->round_key, tagblock);

    u8 expected[16];
    for (int i=0;i<16;i++) expected[i]=(u8)(tagblock[i]^S[i]);

    u8 diff=0;
    for (int i=0;i<16;i++) diff |= (u8)(expected[i]^tag_in[i]);
    if (diff != 0) return 0;

    u8 ctr[16]; for (int i=0;i<16;i++) ctr[i]=J0[i];
    inc32(ctr);
    gctr(ctx->round_key, ctr, ciphertext, len, out);
    return 1;
}

void aes256_secure_iv_from_counter(unsigned char iv_out[AES256_IV_LEN],
                                    unsigned int device_id,
                                    unsigned long long counter) {
    iv_out[0]=(u8)(device_id>>24); iv_out[1]=(u8)(device_id>>16);
    iv_out[2]=(u8)(device_id>>8);  iv_out[3]=(u8)(device_id);
    for (int i=0;i<8;i++) iv_out[4+i]=(u8)(counter>>(56-8*i));
}

/* ===================== CTR_DRBG (SP800-90A), embedded in same ctx ====== */

static void inc_v(u8 V[16]) { for (int i=15;i>=0;i--) if (++V[i]!=0) break; }

static void drbg_update(aes256_ctx *ctx, const u8 provided_data[48]) {
    u8 temp[48]; unsigned filled=0;
    while (filled<48) {
        inc_v(ctx->drbg_V);
        u8 block[16]; for (int i=0;i<16;i++) block[i]=ctx->drbg_V[i];
        aes256_encrypt_block(ctx->drbg_key, block);
        unsigned chunk=(48-filled<16)?(48-filled):16;
        for (unsigned i=0;i<chunk;i++) temp[filled+i]=block[i];
        filled+=chunk;
    }
    if (provided_data) for (int i=0;i<48;i++) temp[i]^=provided_data[i];
    u8 new_key[32]; for (int i=0;i<32;i++) new_key[i]=temp[i];
    aes256_expand_key(ctx->drbg_key, new_key);
    for (int i=0;i<16;i++) ctx->drbg_V[i]=temp[32+i];
}

void aes256_secure_seed_drbg(aes256_ctx *ctx, const unsigned char entropy_48[48]) {
    u8 zero_key[32]={0};
    aes256_expand_key(ctx->drbg_key, zero_key);
    for (int i=0;i<16;i++) ctx->drbg_V[i]=0;
    drbg_update(ctx, entropy_48);
    ctx->drbg_reseed_counter = 1;
    ctx->drbg_ready = 1;
}

static void drbg_generate(aes256_ctx *ctx, u8 *out, unsigned len) {
    unsigned filled=0;
    while (filled<len) {
        inc_v(ctx->drbg_V);
        u8 block[16]; for (int i=0;i<16;i++) block[i]=ctx->drbg_V[i];
        aes256_encrypt_block(ctx->drbg_key, block);
        unsigned chunk=(len-filled<16)?(len-filled):16;
        for (unsigned i=0;i<chunk;i++) out[filled+i]=block[i];
        filled+=chunk;
    }
    drbg_update(ctx, 0);
    ctx->drbg_reseed_counter++;
}

void aes256_secure_generate_iv(aes256_ctx *ctx, unsigned char iv_out[AES256_IV_LEN]) {
    drbg_generate(ctx, iv_out, AES256_IV_LEN);
}

void aes256_secure_generate_key(aes256_ctx *ctx, unsigned char key_out[AES256_KEY_LEN]) {
    drbg_generate(ctx, key_out, AES256_KEY_LEN);
}
