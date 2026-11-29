/* Copyright 2014, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#include "uECC.h"

#include <stdio.h>
#include <string.h>

int main(void) {
    int i, c;
    uint8_t private[48] = {0};
    uint8_t public[96] = {0};
    uint8_t hash[48] = {0};
    uint8_t sig[96] = {0};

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

    printf("Testing 256 signatures\n");
    for (c = 0; c < num_curves; ++c) {
        for (i = 0; i < 256; ++i) {
            printf(".");
            fflush(stdout);

            if (!uECC_make_key(public, private, curves[c])) {
                printf("uECC_make_key() failed\n");
                return 1;
            }
            memcpy(hash, public, sizeof(hash));

            if (!uECC_sign(private, hash, sizeof(hash), sig, curves[c])) {
                printf("uECC_sign() failed\n");
                return 1;
            }

            if (!uECC_verify(public, hash, sizeof(hash), sig, curves[c])) {
                printf("uECC_verify() failed\n");
                return 1;
            }
        }
        printf("\n");
    }

    return 0;
}
