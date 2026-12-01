/*
 * HiAE Test Vector Validation
 * Test vectors from draft-pham-cfrg-hiae
 */

#include "HiAE.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Helper function to convert hex string to bytes
static int
hex_to_bytes(const char *hex, uint8_t *bytes, size_t max_len)
{
    size_t len = strlen(hex);
    if (len % 2 != 0)
        return -1;

    size_t byte_len = len / 2;
    if (byte_len > max_len)
        return -1;

    for (size_t i = 0; i < byte_len; i++) {
        unsigned int byte;
        if (sscanf(hex + 2 * i, "%2x", &byte) != 1)
            return -1;
        bytes[i] = (uint8_t) byte;
    }
    return byte_len;
}

// Helper function to print hex bytes
static void
print_hex(const char *label, const uint8_t *data, size_t len)
{
    printf("%s: ", label);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");
}

// Test vector structure
typedef struct {
    const char *name;
    const char *key;
    const char *nonce;
    const char *ad;
    const char *plaintext;
    const char *ciphertext;
    const char *tag;
} TestVector;

static const TestVector test_vectors[] = {
    // Test Vector 1 - Empty plaintext, no AD
    { .name       = "Test Vector 1",
      .key        = "4b7a9c3ef8d2165a0b3e5f8c9d4a7b1e2c5f8a9d3b6e4c7f0a1d2e5b8c9f4a7d",
      .nonce      = "a5b8c2d9e3f4a7b1c8d5e9f2a3b6c7d8",
      .ad         = "",
      .plaintext  = "",
      .ciphertext = "",
      .tag        = "a25049aa37deea054de461d10ce7840b" },
    // Test Vector 2 - Single block plaintext, no AD
    { .name       = "Test Vector 2",
      .key        = "2f8e4d7c3b9a5e1f8d2c6b4a9f3e7d5c1b8a6f4e3d2c9b5a8f7e6d4c3b2a1f9e",
      .nonce      = "7c3e9f5a1d8b4c6f2e9a5d7b3f8c1e4a",
      .ad         = "",
      .plaintext  = "55f00fcc339669aa55f00fcc339669aa",
      .ciphertext = "9f7212a396f6017cc97cee18c8afcea3",
      .tag        = "ed9e2edc8241c3184fc08972bd8e9952" },
    // Test Vector 3 - Empty plaintext with AD
    { .name       = "Test Vector 3",
      .key        = "9f3e7d5c4b8a2f1e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e",
      .nonce      = "3d8c7f2a5b9e4c1f8a6d3b7e5c2f9a4d",
      .ad         = "394a5b6c7d8e9fb0c1d2e3f405162738495a6b7c8d9eafc0d1e2f30415263748",
      .plaintext  = "",
      .ciphertext = "",
      .tag        = "7e19c04f68f5af633bf67529cfb5e5f4" },
    // Test Vector 4 - Rate-aligned plaintext (256 bytes)
    { .name       = "Test Vector 4",
      .key        = "6c8f2d5a9e3b7f4c1d8a5e9f3c7b2d6a4f8e1c9b5d3a7e2f4c8b6d9a1e5f3c7d",
      .nonce      = "9a5c7e3f1b8d4a6c2e9f5b7d3a8c1e6f",
      .ad         = "",
      .plaintext  = "ffffffffffffffffffffffffffffffff"
                    "ffffffffffffffffffffffffffffffff"
                    "ffffffffffffffffffffffffffffffff"
                    "ffffffffffffffffffffffffffffffff"
                    "ffffffffffffffffffffffffffffffff"
                    "ffffffffffffffffffffffffffffffff"
                    "ffffffffffffffffffffffffffffffff"
                    "ffffffffffffffffffffffffffffffff"
                    "ffffffffffffffffffffffffffffffff"
                    "ffffffffffffffffffffffffffffffff"
                    "ffffffffffffffffffffffffffffffff"
                    "ffffffffffffffffffffffffffffffff"
                    "ffffffffffffffffffffffffffffffff"
                    "ffffffffffffffffffffffffffffffff"
                    "ffffffffffffffffffffffffffffffff"
                    "ffffffffffffffffffffffffffffffff",
      .ciphertext = "b2dd721280cbe867297633b9d0886e51"
                    "ce9e5e158a4c3fcb31372c53316a6218"
                    "276eeb2236a99e65aa1f875f6b9a56b4"
                    "d26c37ca94fffc5b3eb899392f349768"
                    "d58ddbce262797c9ec4d6e0d899784ed"
                    "6a127a18ad10e052ab8668be7c82e252"
                    "3fc3f355b5d5c64f6cbdb48d734f76f2"
                    "c1bca23816e63f9e9c7733db4bcc7da5"
                    "41e3a92d7af205af6a32bbd9c3ccc688"
                    "a46f6c7d718f2f0694dad96060810275"
                    "a51b618a877b35a41c6841967c625032"
                    "72c1bb33726baefe980361ebd1d0d8e0"
                    "ede60d0243c36c9db160268ad00ca107"
                    "ab0e6c23aadfbcf7716e191cdd80c3cd"
                    "4a099db519a5fddfbfeb8e2fabc0245d"
                    "85048f5511ee32a6ff270af379dc89e8",
      .tag        = "4f42c3042cba3973153673156309dd69" },
    // Test Vector 5 - Rate + 1 byte plaintext
    { .name       = "Test Vector 5",
      .key        = "3e9d6c5b4a8f7e2d1c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d",
      .nonce      = "6f2e8a5c9b3d7f1e4a8c5b9d3f7e2a6c",
      .ad         = "6778899aabbccddeef00112233445566",
      .plaintext  = "cc339669aa55f00fcc339669aa55f00f"
                    "cc339669aa55f00fcc339669aa55f00f"
                    "cc339669aa55f00fcc339669aa55f00f"
                    "cc339669aa55f00fcc339669aa55f00f"
                    "cc339669aa55f00fcc339669aa55f00f"
                    "cc339669aa55f00fcc339669aa55f00f"
                    "cc339669aa55f00fcc339669aa55f00f"
                    "cc339669aa55f00fcc339669aa55f00f"
                    "cc339669aa55f00fcc339669aa55f00f"
                    "cc339669aa55f00fcc339669aa55f00f"
                    "cc339669aa55f00fcc339669aa55f00f"
                    "cc339669aa55f00fcc339669aa55f00f"
                    "cc339669aa55f00fcc339669aa55f00f"
                    "cc339669aa55f00fcc339669aa55f00f"
                    "cc339669aa55f00fcc339669aa55f00f"
                    "cc339669aa55f00fcc339669aa55f00f"
                    "cc",
      .ciphertext = "fcc852ecd11637c0ab1382975a7ae513"
                    "75b21e5503e1e379ec1cb6ebc478e4ca"
                    "3cfa2df41cf9a0c2588b4fe2a61e08cf"
                    "65772af342f3874154713bc01517d87e"
                    "229d8cfcd49481687d6d56bc7bd0bf2d"
                    "7838f296337f393865fbac6aaac5685f"
                    "845ab6f0eaeabcc2b72424daf76e7cb8"
                    "4c244311dc57a7dbc5836826d25ccc29"
                    "100ca27e2958bc1dfe8e8cd1de52099a"
                    "2d27cd3e5880698b401b62de1d0d8b83"
                    "b111ce3526eb4d40cea3ed9d5334e46c"
                    "79e8545a0c4e249d03649d2f33410749"
                    "066120166103bb32cf06f46aba4cff3d"
                    "4098f1ea954a6d28bb6eea68f156a92d"
                    "c92ea05a982631a647392b8e051365a4"
                    "467ac5af0c7f382606c58fe772468359"
                    "34",
      .tag        = "61bac11505dd8bbf55e7fbb7489de7b0" },
    // Test Vector 6 - Rate - 1 byte plaintext
    { .name       = "Test Vector 6",
      .key        = "8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f",
      .nonce      = "4d8b2f6a9c3e7f5d1b8a4c6e9f3d5b7a",
      .ad         = "",
      .plaintext  = "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "000000000000000000000000000000",
      .ciphertext = "85415e9c2e243e37abd96eaaac3025d0"
                    "a84d3e0e96babce67c2e5b1239982612"
                    "5460b0a5d796be5652160107fbc81769"
                    "00a22309580d75f926fb230b0db98abc"
                    "88517ce9cfee504e9100cefe1ab38710"
                    "9c4272ccf029a789d73f3e1f1f0248d2"
                    "a42492b22bf7a81a5c47c68550dc51f3"
                    "cdc081859ae3fb86d5f066ff3b77af7d"
                    "33e4e9ec0d17b9a9722ad0fd9a480c53"
                    "6469d125a40277d0a04bace53f1f861b"
                    "b8f6cadcedfc8135150b55e017ec36b7"
                    "59a7407f41e72635158d957586b5edb9"
                    "85901eb0f46d2b949ec57cd0960002d0"
                    "7571fbeb83b5baeaeba3b13214cea2a3"
                    "0c0070975e6e2889205b910dfe898d1b"
                    "912f6d47237be10b1a54662429a1e7",
      .tag        = "221dd1b69afb4e0c149e0a058e471a4a" },
    // Test Vector 7 - Medium plaintext with AD
    { .name       = "Test Vector 7",
      .key        = "5d9c3b7a8f2e6d4c1b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d7c",
      .nonce      = "8c5a7d3f9b1e6c4a2f8d5b9e3c7a1f6d",
      .ad         = "95a6b7c8d9eafb0c1d2e3f5061728394"
                    "a5b6c7d8e9fa0b1c2d3e4f60718293a4"
                    "b5c6d7e8f90a1b2c3d4e5f708192a3b4"
                    "c5d6e7f8091a2b3c4d5e6f8091a2b3c4",
      .plaintext  = "32e14453e7a776781d4c4e2c3b23bca2"
                    "441ee4213bc3df25021b5106c22c98e8"
                    "a7b310142252c8dcff70a91d55cdc910"
                    "3c1eccd9b5309ef21793a664e0d4b63c"
                    "83530dcd1a6ad0feda6ff19153e9ee62"
                    "0325c1cb979d7b32e54f41da3af1c169"
                    "a24c47c1f6673e115f0cb73e8c507f15"
                    "eedf155261962f2d175c9ba3832f4933"
                    "fb330d28ad6aae787f12788706f45c92"
                    "e72aea146959d2d4fa01869f7d072a7b"
                    "f43b2e75265e1a000dde451b64658919"
                    "e93143d2781955fb4ca2a38076ac9eb4"
                    "9adc2b92b05f0ec7",
      .ciphertext = "aa0455f15376f488ba37554fe3070ed1"
                    "55fe44ebaa73193174fbd2e372efc902"
                    "ca6c305f458ead0017e1af4e6a83271f"
                    "90e350df7c65074a0a239e7f8aa254b3"
                    "9c72012738f00f60efe89e36791214e9"
                    "df302fa93962554b6a0db0d4aad9ee76"
                    "0e164b7e331ea05ccea0ac870c59ab73"
                    "0226cb3fc9011a922c67ee7cc304a7d9"
                    "b63fb185f05b3d6c4c2899e41f8bef9a"
                    "2a83d2ef50d949647c419819880bee34"
                    "8008a4e3e8a18d08995c6a8ef1d30ac4"
                    "b0e6895f9f647b6bdb402074ae440041"
                    "092055562485b80c",
      .tag        = "e93686b266c481196d44536eb51b5f2d" },
    // Test Vector 8 - Single byte plaintext
    { .name       = "Test Vector 8",
      .key        = "7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a",
      .nonce      = "2e7c9f5d3b8a4c6f1e9b5d7a3f8c2e4a",
      .ad         = "",
      .plaintext  = "ff",
      .ciphertext = "3c",
      .tag        = "3cf9020bd1cc59cc5f2f6ce19f7cbf68" },
    // Test Vector 9 - Two blocks plaintext
    { .name       = "Test Vector 9",
      .key        = "4c8b7a9f3e5d2c6b1a8f9e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b",
      .nonce      = "7e3c9a5f1d8b4e6c2a9f5d7b3e8c1a4f",
      .ad         = "c3d4e5f60718293a4b5c6d7e8fa0b1c2"
                    "d3e4f5061728394a5b6c7d8e9fb0c1d2"
                    "e3f405162738495a6b7c8d9eafc0d1e2",
      .plaintext  = "aa55f00fcc339669aa55f00fcc339669"
                    "aa55f00fcc339669aa55f00fcc339669",
      .ciphertext = "e84ffe403b6a5b911d86b7eeedba7297"
                    "8346c5bca093798f69daf5d3e5a00ea3",
      .tag        = "7aea3fbce699ceb1d0737e0483217745" },
    // Test Vector 10 - All zeros plaintext
    { .name       = "Test Vector 10",
      .key        = "9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d",
      .nonce      = "5f9d3b7e2c8a4f6d1b9e5c7a3d8f2b6e",
      .ad         = "daebfc0d1e2f405162738495a6b7c8d9",
      .plaintext  = "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000"
                    "00000000000000000000000000000000",
      .ciphertext = "e51ed24dbbbb638fa9ed6eecf1f116f0"
                    "6e25543a2b3dd6598ed4e716555e65ca"
                    "b6307276b405ff60071b892685608278"
                    "2e0dcc8a60ee6067c209d2e0ca8c11cd"
                    "0f3bfc8413971cc341393e981fd289ff"
                    "65ed27d03d65d46661ed284cea0b3a44"
                    "8837802a7bab70b66b54f57939221bdd"
                    "410120ea1403444b4788272db01f39f7",
      .tag        = "ad0b841c3d145a6ee86dc7b67338f113" },
    // Test Vector 11 - Partial-block AD and plaintext
    { .name       = "Test Vector 11",
      .key        = "1122334455667788112233445566778811223344556677881122334455667788",
      .nonce      = "aabbccddeeff0011aabbccddeeff0011",
      .ad         = "0102030405060708090a0b0c0d",
      .plaintext  = "48656c6c6f576f726c64",
      .ciphertext = "750dca7cc9737f0aa154",
      .tag        = "7d292173b55ba02dae56ac1224b7e775" }
};

static const size_t num_test_vectors = sizeof(test_vectors) / sizeof(test_vectors[0]);

// Run a single test vector
static int
run_test_vector(const TestVector *tv)
{
    uint8_t key[HIAE_KEYBYTES], nonce[HIAE_NONCEBYTES], tag[HIAE_MACBYTES];
    uint8_t ad[2048], plaintext[2048], ciphertext[2048];
    uint8_t computed_ciphertext[2048], computed_tag[HIAE_MACBYTES];
    uint8_t decrypted[2048], forged_tag[HIAE_MACBYTES];

    // Parse inputs
    if (hex_to_bytes(tv->key, key, sizeof(key)) != HIAE_KEYBYTES) {
        printf("  ERROR: Failed to parse key\n");
        return 0;
    }

    if (hex_to_bytes(tv->nonce, nonce, sizeof(nonce)) != HIAE_NONCEBYTES) {
        printf("  ERROR: Failed to parse nonce\n");
        return 0;
    }

    int ad_len = hex_to_bytes(tv->ad, ad, sizeof(ad));
    if (ad_len < 0) {
        printf("  ERROR: Failed to parse AD\n");
        return 0;
    }

    int pt_len = hex_to_bytes(tv->plaintext, plaintext, sizeof(plaintext));
    if (pt_len < 0) {
        printf("  ERROR: Failed to parse plaintext\n");
        return 0;
    }

    int ct_len = hex_to_bytes(tv->ciphertext, ciphertext, sizeof(ciphertext));
    if (ct_len < 0 || ct_len != pt_len) {
        printf("  ERROR: Failed to parse ciphertext or length mismatch\n");
        return 0;
    }

    if (hex_to_bytes(tv->tag, tag, sizeof(tag)) != HIAE_MACBYTES) {
        printf("  ERROR: Failed to parse tag\n");
        return 0;
    }

    // Test encryption
    HiAE_encrypt(key, nonce, plaintext, computed_ciphertext, pt_len, ad, ad_len, computed_tag);

    // Verify ciphertext
    if (memcmp(computed_ciphertext, ciphertext, ct_len) != 0) {
        printf("  ERROR: Ciphertext mismatch\n");
        printf("  Expected: ");
        print_hex("", ciphertext, ct_len > 32 ? 32 : ct_len);
        if (ct_len > 32)
            printf("  ...\n");
        printf("  Computed: ");
        print_hex("", computed_ciphertext, ct_len > 32 ? 32 : ct_len);
        if (ct_len > 32)
            printf("  ...\n");
        return 0;
    }

    // Verify tag
    if (memcmp(computed_tag, tag, HIAE_MACBYTES) != 0) {
        printf("  ERROR: Tag mismatch\n");
        print_hex("  Expected", tag, HIAE_MACBYTES);
        print_hex("  Computed", computed_tag, HIAE_MACBYTES);
        return 0;
    }

    // Test decryption
    int auth_result = HiAE_decrypt(key, nonce, decrypted, ciphertext, ct_len, ad, ad_len, tag);

    if (auth_result != 0) {
        printf("  ERROR: Authentication failed during decryption (returned %d)\n", auth_result);
        return 0;
    }

    if (memcmp(decrypted, plaintext, pt_len) != 0) {
        printf("  ERROR: Decrypted plaintext mismatch\n");
        return 0;
    }

    memcpy(forged_tag, tag, sizeof(forged_tag));
    forged_tag[0] ^= 1;
    auth_result = HiAE_decrypt(key, nonce, decrypted, ciphertext, ct_len, ad, ad_len, forged_tag);

    if (auth_result == 0) {
        printf("  ERROR: Forged tag was accepted\n");
        return 0;
    }

    return 1;
}

int
main(void)
{
    printf("========================================\n");
    printf("HiAE IETF Test Vector Validation\n");
    printf("Test vectors from draft-pham-cfrg-hiae.md\n");
    printf("========================================\n\n");

    int passed = 0;
    int failed = 0;

    for (size_t i = 0; i < num_test_vectors; i++) {
        const TestVector *tv = &test_vectors[i];
        printf("%s:\n", tv->name);
        printf("  AD length: %zu bytes\n", strlen(tv->ad) / 2);
        printf("  Message length: %zu bytes\n", strlen(tv->plaintext) / 2);

        if (run_test_vector(tv)) {
            printf("  PASSED\n");
            passed++;
        } else {
            printf("  FAILED\n");
            failed++;
        }
        printf("\n");
    }

    printf("========================================\n");
    printf("Summary: %d passed, %d failed\n", passed, failed);
    printf("========================================\n");

    return failed > 0 ? 1 : 0;
}
