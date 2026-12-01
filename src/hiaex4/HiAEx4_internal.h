#ifndef HiAEx4_INTERNAL_H
#define HiAEx4_INTERNAL_H

#include "../common/common.h"
#include "../common/cpu.h"
#include "HiAEx4.h"

/* Implementation function table */
typedef struct {
    const char *name;
    void (*init)(HiAEx4_state_t *state, const uint8_t *key, const uint8_t *nonce);
    void (*absorb)(HiAEx4_state_t *state, const uint8_t *ad, size_t len);
    void (*finalize)(HiAEx4_state_t *state, uint64_t ad_len, uint64_t msg_len, uint8_t *tag);
    void (*finalize_mac)(HiAEx4_state_t *state, uint64_t data_len, uint8_t *tag);
    int (*verify)(HiAEx4_state_t *state, uint64_t ad_len, uint64_t msg_len, const uint8_t *tag);
    void (*enc)(HiAEx4_state_t *state, uint8_t *ci, const uint8_t *mi, size_t size);
    void (*dec)(HiAEx4_state_t *state, uint8_t *mi, const uint8_t *ci, size_t size);
    void (*enc_partial_noupdate)(HiAEx4_state_t *state, uint8_t *ci, const uint8_t *mi,
                                 size_t size);
    void (*dec_partial_noupdate)(HiAEx4_state_t *state, uint8_t *mi, const uint8_t *ci,
                                 size_t size);
    int (*encrypt)(const uint8_t *key, const uint8_t *nonce, const uint8_t *msg, uint8_t *ct,
                   size_t msg_len, const uint8_t *ad, size_t ad_len, uint8_t *tag);
    int (*decrypt)(const uint8_t *key, const uint8_t *nonce, uint8_t *msg, const uint8_t *ct,
                   size_t ct_len, const uint8_t *ad, size_t ad_len, const uint8_t *tag);
    int (*mac)(const uint8_t *key, const uint8_t *nonce, const uint8_t *data, size_t data_len,
               uint8_t *tag);
} HiAEx4_impl_t;

/* Cryptographic parameter sizes */
#define HIAEX4_KEYBYTES   32 /* 256-bit key */
#define HIAEX4_NONCEBYTES 16 /* 128-bit nonce */
#define HIAEX4_MACBYTES   16 /* 128-bit authentication tag */

/* Internal constants */
#define P_0 0
#define P_1 1
#define P_4 13
/*
 * The keystream is AESL(S[P_0] ^ S[P_1]) ^ ROTL40(S[P_7]) in each 128-bit lane.
 * ROTL40 rotates the block, read as a little-endian 128-bit integer, left by 40 bits:
 * output byte i is input byte (i - 5) mod 16.
 */
#define P_7 9
#define I_1 3
#define I_2 13

#define UNROLL_BLOCK_SIZE (4 * 256)
#define BLOCK_SIZE        (4 * 16)
#define STATE             16

/* Implementation forcing macros - define at compile time to force specific implementation */
#ifdef HIAEX4_FORCE_SOFTWARE
#    define HIAEX4_FORCED_IMPL "Software"
#endif
#ifdef HIAEX4_FORCE_VAES_AVX4
#    define HIAEX4_FORCED_IMPL "VAES-AVX4"
#endif
#ifdef HIAEX4_FORCE_ARM
#    define HIAEX4_FORCED_IMPL "ARM NEON"
#endif
#ifdef HIAEX4_FORCE_ARM_SHA3
#    define HIAEX4_FORCED_IMPL "ARM SHA3"
#endif

/* Internal constant arrays */
static const uint8_t C0[BLOCK_SIZE] = { HIAE_C0_BYTES, HIAE_C0_BYTES, HIAE_C0_BYTES,
                                        HIAE_C0_BYTES };
static const uint8_t C1[BLOCK_SIZE] = { HIAE_C1_BYTES, HIAE_C1_BYTES, HIAE_C1_BYTES,
                                        HIAE_C1_BYTES };

/* Finalizes the state and checks the tag without exposing the computed one */
int hiaex4_verify(HiAEx4_state_t *state, uint64_t ad_len, uint64_t msg_len, const uint8_t *tag);

/* Internal helper functions */
static inline int
hiaex4_constant_time_compare(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint16_t acc = 0U;
    size_t   i   = 0U;

#if defined(__GNUC__) || defined(__clang__)
    {
        uint64_t acc64 = 0U;
        uint64_t a64, b64;

        for (; i + 8U <= len; i += 8U) {
            memcpy(&a64, a + i, sizeof a64);
            memcpy(&b64, b + i, sizeof b64);
            acc64 |= a64 ^ b64;
        }
        acc64 |= acc64 >> 32;
        acc64 |= acc64 >> 16;
        acc64 |= acc64 >> 8;
        acc = (uint16_t) (acc64 & 0xffU);
    }
#endif
    for (; i < len; i++) {
        acc |= a[i] ^ b[i];
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(acc) :);
    acc--;
    acc >>= 15;

    return (int) acc - 1;
#else
    {
        volatile uint16_t result = acc;

        return -(result != 0);
    }
#endif
}

#endif /* HiAEx4_INTERNAL_H */
