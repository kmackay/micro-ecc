/* Copyright 2014, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#include "uECC.h"

#include <stdio.h>
#include <string.h>

void vli_print(uint8_t *vli, unsigned int size) {
    for(unsigned i=0; i<size; ++i) {
        printf("%02X ", (unsigned)vli[i]);
    }
}

int main() {
    int i, c;
    uint8_t private1[48] = {0};
    uint8_t private2[48] = {0};
    uint8_t public1[96] = {0};
    uint8_t public2[96] = {0};
    uint8_t secret1[48] = {0};
    uint8_t secret2[48] = {0};

    const struct uECC_Curve_t * curves[8];
    int num_curves = 0;
#if uECC_SUPPORTS_secp160r1
    curves[num_curves++] = uECC_secp160r1();
#endif
#if uECC_SUPPORTS_secp192r1
    curves[num_curves++] = uECC_secp192r1();
#endif
#if uECC_SUPPORTS_secp224r1
    curves[num_curves++] = uECC_secp224r1();
#endif
#if uECC_SUPPORTS_secp256r1
    curves[num_curves++] = uECC_secp256r1();
#endif
#if uECC_SUPPORTS_secp256k1
    curves[num_curves++] = uECC_secp256k1();
#endif
#if uECC_SUPPORTS_secp384r1
    curves[num_curves++] = uECC_secp384r1();
#endif
#if uECC_SUPPORTS_brainpoolP256r1
    curves[num_curves++] = uECC_brainpoolP256r1();
#endif
#if uECC_SUPPORTS_brainpoolP384r1
    curves[num_curves++] = uECC_brainpoolP384r1();
#endif

    printf("Testing 256 random private key pairs\n");

    for (c = 0; c < num_curves; ++c) {
        for (i = 0; i < 256; ++i) {
            printf(".");
            fflush(stdout);

            if (!uECC_make_key(public1, private1, curves[c]) ||
                !uECC_make_key(public2, private2, curves[c])) {
                printf("uECC_make_key() failed\n");
                return 1;
            }

            if (!uECC_shared_secret(public2, private1, secret1, curves[c])) {
                printf("shared_secret() failed (1)\n");
                return 1;
            }

            if (!uECC_shared_secret(public1, private2, secret2, curves[c])) {
                printf("shared_secret() failed (2)\n");
                return 1;
            }

            if (memcmp(secret1, secret2, (size_t)(uECC_curve_public_key_size(curves[c]) / 2)) != 0) {
                unsigned sec_sz = (unsigned)(uECC_curve_public_key_size(curves[c]) / 2);
                unsigned priv_sz = (unsigned)uECC_curve_private_key_size(curves[c]);
                unsigned pub_sz = (unsigned)uECC_curve_public_key_size(curves[c]);
                printf("Shared secrets are not identical!\n");
                printf("Private key 1 = ");
                vli_print(private1, priv_sz);
                printf("\n");
                printf("Private key 2 = ");
                vli_print(private2, priv_sz);
                printf("\n");
                printf("Public key 1 = ");
                vli_print(public1, pub_sz);
                printf("\n");
                printf("Public key 2 = ");
                vli_print(public2, pub_sz);
                printf("\n");
                printf("Shared secret 1 = ");
                vli_print(secret1, sec_sz);
                printf("\n");
                printf("Shared secret 2 = ");
                vli_print(secret2, sec_sz);
                printf("\n");
                return 1;
            }
        }
        printf("\n");
    }

    return 0;
}
