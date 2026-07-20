#include <stdio.h>
#include <stdlib.h>
#include "aes256_secure.h"

int main(int argc, char **argv) {
    srand(argc > 1 ? atoi(argv[1]) : 999);
    for (int t = 0; t < 25; t++) {
        unsigned char key[32], iv[12], aad[32], pt[64];
        int aad_len = rand() % 33;
        int pt_len  = 1 + rand() % 64;
        for (int i=0;i<32;i++) key[i]=(unsigned char)(rand()&0xff);
        for (int i=0;i<12;i++) iv[i]=(unsigned char)(rand()&0xff);
        for (int i=0;i<aad_len;i++) aad[i]=(unsigned char)(rand()&0xff);
        for (int i=0;i<pt_len;i++) pt[i]=(unsigned char)(rand()&0xff);

        aes256_ctx ctx; aes256_secure_init(&ctx, key);
        unsigned char ct[64], tag[16];
        aes256_secure_encrypt(&ctx, iv, aad, aad_len, pt, pt_len, ct, tag);

        printf("KEY="); for(int i=0;i<32;i++) printf("%02x",key[i]); printf("\n");
        printf("IV=");  for(int i=0;i<12;i++) printf("%02x",iv[i]);  printf("\n");
        printf("AAD="); for(int i=0;i<aad_len;i++) printf("%02x",aad[i]); printf("\n");
        printf("PT=");  for(int i=0;i<pt_len;i++) printf("%02x",pt[i]); printf("\n");
        printf("CT=");  for(int i=0;i<pt_len;i++) printf("%02x",ct[i]); printf("\n");
        printf("TAG="); for(int i=0;i<16;i++) printf("%02x",tag[i]); printf("\n");
        printf("---\n");
    }
    return 0;
}
