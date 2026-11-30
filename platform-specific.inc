/* Copyright 2015, Kenneth MacKay. Licensed under the BSD 2-clause license. */

#ifndef _UECC_PLATFORM_SPECIFIC_H_
#define _UECC_PLATFORM_SPECIFIC_H_

#include "types.h"

#if (defined(_WIN32) || defined(_WIN64))
/* Windows (including UWP and Xbox) */

#if defined(_MSC_VER)
#pragma comment(lib, "bcrypt.lib")
#endif

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

static int default_RNG(uint8_t *dest, unsigned size) {
    NTSTATUS status = BCryptGenRandom(NULL, (PUCHAR)dest, (ULONG)size,
                                      BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return BCRYPT_SUCCESS(status) ? 1 : 0;
}
#define default_RNG_defined 1

#elif defined(unix) || defined(__linux__) || defined(__unix__) || defined(__unix) || \
    (defined(__APPLE__) && defined(__MACH__)) || defined(uECC_POSIX)

/* Some POSIX-like system with /dev/urandom or /dev/random. */
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>

#ifndef O_CLOEXEC
    #define O_CLOEXEC 0
#endif

static int default_RNG(uint8_t *dest, unsigned size) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd == -1) {
        fd = open("/dev/random", O_RDONLY | O_CLOEXEC);
        if (fd == -1) {
            return 0;
        }
    }

    char *ptr = (char *)dest;
    size_t left = size;
    while (left > 0) {
        ssize_t bytes_read = read(fd, ptr, left);
        if (bytes_read <= 0) { /* read failed or EOF */
            close(fd);
            return 0;
        }
        left -= (size_t)bytes_read;
        ptr += bytes_read;
    }

    close(fd);
    return 1;
}
#define default_RNG_defined 1

#elif defined(RIOT_VERSION)

#include <random.h>

static int default_RNG(uint8_t *dest, unsigned size) {
    random_bytes(dest, size);
    return 1;
}
#define default_RNG_defined 1

#elif defined(NRF52_SERIES)

#include "app_error.h"
#include "nrf_crypto_rng.h"

static int default_RNG(uint8_t *dest, unsigned size)
{
    // make sure to call nrf_crypto_init and nrf_crypto_rng_init first
    ret_code_t ret_code = nrf_crypto_rng_vector_generate(dest, size);
    return (ret_code == NRF_SUCCESS) ? 1 : 0;
}
#define default_RNG_defined 1

#endif /* platform */

/* ========== MSP430-specific ========== */
#if (uECC_PLATFORM == uECC_msp430)
/* uECC_MSP430_HWMULT - MSP430 only: selects how uECC multiplies (the assembly multiplication,
   reductions and inversion helpers, and the multiplications in the C code that can involve
   secret data):
   32 - the 32x32-bit hardware multiplier (MPY32).
   16 - the 16x16-bit hardware multiplier (MPY, or the MPY16-compatible registers of MPY32).
   0  - constant-time software multiplication.
If uECC_MSP430_HWMULT is not explicitly defined then it is set from the device header
(<msp430.h>, selected with -mmcu): 32 if the device has MPY32, 16 if it has MPY, otherwise 0
(also 0 if there is no device header, e.g. when compiling with only -mcpu). GCC's -mhwmult option
does not affect it; -mhwmult only selects the multiplication routines used by compiler-generated
code. To avoid using the hardware multiplier on a device that has one, define
uECC_MSP430_HWMULT as 0 (and optionally compile with -mhwmult=none). */

#if !defined(uECC_MSP430_HWMULT) || !defined(uECC_MSP430_MPY_BASE)
    #if defined(__has_include) && !defined(__MSP430GENERIC__) && \
        !defined(__MSP430I2XXGENERIC__) && !defined(__MSP430i2XXGENERIC__)
        #if __has_include(<msp430.h>)
            #include <msp430.h>
            /* The device headers define short status-register bit names. */
            #undef C
            #undef Z
            #undef N
            #undef V
        #endif
    #endif
#endif
#ifndef uECC_MSP430_HWMULT
    #if defined(__MSP430_HAS_MPY32__)
        #define uECC_MSP430_HWMULT 32
    #elif defined(__MSP430_HAS_MPY__)
        #define uECC_MSP430_HWMULT 16
    #else
        #define uECC_MSP430_HWMULT 0
    #endif
#endif

#if (uECC_MSP430_HWMULT != 0) && (uECC_MSP430_HWMULT != 16) && (uECC_MSP430_HWMULT != 32)
    #error "uECC_MSP430_HWMULT must be 0, 16, or 32"
#endif

/* uECC_MSP430_MPY_BASE - MSP430 only: address of the multiplier registers (MPY at +0, MPYS +2,
MAC +4, MACS +6, OP2 +8, RESLO +0xA, RESHI +0xC, SUMEXT +0xE, and for MPY32 the registers from
MPY32L at +0x10 to MPY32CTL0 at +0x2C). If not explicitly defined, it is taken from the device
header when that defines it (0x04C0 on F5xx/F6xx/FRxx devices), otherwise it is 0x0130 (the
address on all classic MSP430 devices and on the F2xx/F4xx MSP430X devices). The device header
is also read for this when uECC_MSP430_HWMULT is defined explicitly. */
#ifndef uECC_MSP430_MPY_BASE
    #if defined(__MSP430_BASEADDRESS_MPY32__)
        #define uECC_MSP430_MPY_BASE __MSP430_BASEADDRESS_MPY32__
    #elif defined(__MSP430_BASEADDRESS_MPY__)
        #define uECC_MSP430_MPY_BASE __MSP430_BASEADDRESS_MPY__
    #else
        #define uECC_MSP430_MPY_BASE 0x0130
    #endif
#endif

/* uECC_MSP430_DISABLE_INTERRUPTS - MSP430 only, with a hardware multiplier. If enabled
(defined as nonzero, the default), the assembly code disables interrupts while it uses the
hardware multiplier, since an interrupt handler that also uses the multiplier would corrupt
the result. SR is saved and restored, so GIE returns to its previous state. This delays
interrupts by up to one multiplication: for 256-bit curves on the classic CPU with MPY16, about
3,500 cycles when unrolled (L4+ single-curve / L5+ multi-curve), and about 5,300 cycles when
looped (L1-L3 single-curve / L1-L4 multi-curve; less with MPY32). Define it as 0 if no interrupt
handler uses the multiplier (or if they save and restore
its state). */
#ifndef uECC_MSP430_DISABLE_INTERRUPTS
    #define uECC_MSP430_DISABLE_INTERRUPTS 1
#endif

#endif /* uECC_PLATFORM == uECC_msp430 */

#endif /* _UECC_PLATFORM_SPECIFIC_H_ */
