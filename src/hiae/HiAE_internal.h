#ifndef HIAE_INTERNAL_H
#define HIAE_INTERNAL_H

#include "../common/common.h"
#include "../common/cpu.h"
#include "HiAE.h"

/* Implementation function table */
typedef struct {
    const char *name;
    void (*init)(HiAE_state_t *state, const uint8_t *key, const uint8_t *nonce);
    void (*absorb)(HiAE_state_t *state, const uint8_t *ad, size_t len);
    void (*finalize)(HiAE_state_t *state, uint64_t ad_len, uint64_t msg_len, uint8_t *tag);
    int (*verify)(HiAE_state_t *state, uint64_t ad_len, uint64_t msg_len, const uint8_t *tag);
    void (*enc)(HiAE_state_t *state, uint8_t *ci, const uint8_t *mi, size_t size);
    void (*dec)(HiAE_state_t *state, uint8_t *mi, const uint8_t *ci, size_t size);
    void (*enc_partial_noupdate)(HiAE_state_t *state, uint8_t *ci, const uint8_t *mi, size_t size);
    void (*dec_partial_noupdate)(HiAE_state_t *state, uint8_t *mi, const uint8_t *ci, size_t size);
    int (*encrypt)(const uint8_t *key, const uint8_t *nonce, const uint8_t *msg, uint8_t *ct,
                   size_t msg_len, const uint8_t *ad, size_t ad_len, uint8_t *tag);
    int (*decrypt)(const uint8_t *key, const uint8_t *nonce, uint8_t *msg, const uint8_t *ct,
                   size_t ct_len, const uint8_t *ad, size_t ad_len, const uint8_t *tag);
    int (*mac)(const uint8_t *key, const uint8_t *nonce, const uint8_t *data, size_t data_len,
               uint8_t *tag);
} HiAE_impl_t;

/* Cryptographic parameter sizes */
#define HIAE_KEYBYTES   32 /* 256-bit key */
#define HIAE_NONCEBYTES 16 /* 128-bit nonce */
#define HIAE_MACBYTES   16 /* 128-bit authentication tag */

/* Internal constants */
#define P_0 0
#define P_1 1
#define P_4 13
/*
 * The keystream is AESL(S[P_0] ^ S[P_1]) ^ ROTL40(S[P_7]).
 * ROTL40 rotates the block, read as a little-endian 128-bit integer, left by 40 bits:
 * output byte i is input byte (i - 5) mod 16.
 */
#define P_7 9
#define I_1 3
#define I_2 13

#define UNROLL_BLOCK_SIZE 256
#define BLOCK_SIZE        16
#define STATE             16

/* Implementation forcing macros - define at compile time to force specific implementation */
#ifdef HIAE_FORCE_SOFTWARE
#    define HIAE_FORCED_IMPL "Software"
#endif
#ifdef HIAE_FORCE_AESNI
#    define HIAE_FORCED_IMPL "AES-NI"
#endif
#ifdef HIAE_FORCE_VAES_AVX512
#    define HIAE_FORCED_IMPL "VAES+AVX512"
#endif
#ifdef HIAE_FORCE_ARM
#    define HIAE_FORCED_IMPL "ARM NEON"
#endif
#ifdef HIAE_FORCE_ARM_SHA3
#    define HIAE_FORCED_IMPL "ARM SHA3"
#endif

/* Internal constant arrays */
static const uint8_t C0[BLOCK_SIZE] = { 0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d,
                                        0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34 };
static const uint8_t C1[BLOCK_SIZE] = { 0x4a, 0x40, 0x93, 0x82, 0x22, 0x99, 0xf3, 0x1d,
                                        0x00, 0x82, 0xef, 0xa9, 0x8e, 0xc4, 0xe6, 0xc8 };

/* Finalizes the state and checks the tag without exposing the computed one */
int hiae_verify(HiAE_state_t *state, uint64_t ad_len, uint64_t msg_len, const uint8_t *tag);

/* Internal helper functions */
static inline int
hiae_constant_time_compare(const uint8_t *a, const uint8_t *b, size_t len)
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

#endif /* HIAE_INTERNAL_H */
