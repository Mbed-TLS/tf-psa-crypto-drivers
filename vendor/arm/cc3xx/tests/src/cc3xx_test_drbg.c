/*
 * Copyright (c) 2025-2026, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "cc3xx_test_drbg.h"
#include "cc3xx_drbg.h"
#include "cc3xx_rng.h"
#ifndef CC3XX_CONFIG_FILE
#include "cc3xx_config.h"
#else
#include CC3XX_CONFIG_FILE
#endif
#include "cc3xx_test_assert.h"

#include "cc3xx_test_utils.h"

/* Test data are inspired from DRBGVS test framework */

#if defined(CC3XX_CONFIG_DRBG_HASH_ENABLE) || \
    defined(CC3XX_CONFIG_RNG_DRBG_HASH)
#define DRBG_HASH_RANDOM_BITS   1024
void drbg_hash_test(struct test_result_t *ret)
{
    cc3xx_err_t err;
    struct cc3xx_drbg_hash_state_t state;

    uint8_t readback[DRBG_HASH_RANDOM_BITS / 8];
    const uint8_t entropy[] = {
        0x63, 0x36, 0x33, 0x77, 0xe4, 0x1e, 0x86, 0x46, 0x8d, 0xeb,
        0x0a, 0xb4, 0xa8, 0xed, 0x68, 0x3f, 0x6a, 0x13, 0x4e, 0x47,
        0xe0, 0x14, 0xc7, 0000, 0x45, 0x4e, 0x81, 0xe9, 0x53, 0x58,
        0xa5, 0x69};
    const uint8_t nonce[] = {
        0x80, 0x8a, 0xa3, 0x8f, 0x2a, 0x72, 0xa6, 0x23, 0x59, 0x91,
        0x5a, 0x9f, 0x8a, 0x04, 0xca, 0x68};
    const uint8_t entropy_reseed[] = {
        0xe6, 0x2b, 0x8a, 0x8e, 0xe8, 0xf1, 0x41, 0xb6, 0x98, 0x05,
        0x66, 0xe3, 0xbf, 0xe3, 0xc0, 0x49, 0x03, 0xda, 0xd4, 0xac,
        0x2c, 0xdf, 0x9f, 0x22, 0x80, 0x01, 0x0a, 0x67, 0x39, 0xbc,
        0x83, 0xd3};
    const uint8_t expected[DRBG_HASH_RANDOM_BITS / 8] = {
        0x04, 0xee, 0xc6, 0x3b, 0xb2, 0x31, 0xdf, 0x2c, 0x63, 0x0a,
        0x1a, 0xfb, 0xe7, 0x24, 0x94, 0x9d, 0000, 0x5a, 0x58, 0x78,
        0x51, 0xe1, 0xaa, 0x79, 0x5e, 0x47, 0x73, 0x47, 0xc8, 0xb0,
        0x56, 0x62, 0x1c, 0x18, 0xbd, 0xdc, 0xdd, 0x8d, 0x99, 0xfc,
        0x5f, 0xc2, 0xb9, 0x20, 0x53, 0xd8, 0xcf, 0xac, 0xfb, 0x0b,
        0xb8, 0x83, 0x12, 0x05, 0xfa, 0xd1, 0xdd, 0xd6, 0xc0, 0x71,
        0x31, 0x8a, 0x60, 0x18, 0xf0, 0x3b, 0x73, 0xf5, 0xed, 0xe4,
        0xd4, 0xd0, 0x71, 0xf9, 0xde, 0x03, 0xfd, 0x7a, 0xea, 0x10,
        0x5d, 0x92, 0x99, 0xb8, 0xaf, 0x99, 0xaa, 0x07, 0x5b, 0xdb,
        0x4d, 0xb9, 0xaa, 0x28, 0xc1, 0x8d, 0x17, 0x4b, 0x56, 0xee,
        0x2a, 0x01, 0x4d, 0x09, 0x88, 0x96, 0xff, 0x22, 0x82, 0xc9,
        0x55, 0xa8, 0x19, 0x69, 0xe0, 0x69, 0xfa, 0x8c, 0xe0, 0x07,
        0xa1, 0x80, 0x18, 0x3a, 0x07, 0xdf, 0xae, 0x17};

    err = cc3xx_lowlevel_drbg_hash_init(&state,
                    (const uint8_t *)entropy, sizeof(entropy),
                    nonce, sizeof(nonce), NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "drbg hash init failed");

    err = cc3xx_lowlevel_drbg_hash_reseed(&state,
                    (const uint8_t *)entropy_reseed, sizeof(entropy), NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "drbg hash reseed failed");

    /* The DRBG requires the number of bits to generate, aligned to byte-sizes */
    err = cc3xx_lowlevel_drbg_hash_generate(&state,
                    DRBG_HASH_RANDOM_BITS, readback, NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "drbg hash generate failed");

    /* The DRBG requires the number of bits to generate, aligned to byte-sizes */
    err = cc3xx_lowlevel_drbg_hash_generate(&state,
                    DRBG_HASH_RANDOM_BITS, readback, NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "drbg hash generate failed");

    TEST_ASSERT(memcmp(readback, expected, DRBG_HASH_RANDOM_BITS / 8) == 0,
                    "random bits mismatch");

    ret->val = TEST_PASSED;

    cc3xx_lowlevel_drbg_hash_uninit(&state);

    return;
}
#endif /* CC3XX_CONFIG_DRBG_HASH_ENABLE || CC3XX_CONFIG_RNG_DRBG_HASH */

#if defined(CC3XX_CONFIG_DRBG_HMAC_ENABLE) || \
    defined(CC3XX_CONFIG_RNG_DRBG_HMAC)
#define DRBG_HMAC_RANDOM_BITS   1024
void drbg_hmac_test(struct test_result_t *ret)
{
    cc3xx_err_t err;
    struct cc3xx_drbg_hmac_state_t state;

    uint8_t readback[DRBG_HMAC_RANDOM_BITS / 8];
    const uint8_t entropy[] = {
        0x06, 0x03, 0x2c, 0xd5, 0xee, 0xd3, 0x3f, 0x39, 0x26, 0x5f,
        0x49, 0xec, 0xb1, 0x42, 0xc5, 0x11, 0xda, 0x9a, 0xff, 0x2a,
        0xf7, 0x12, 0x03, 0xbf, 0xfa, 0xf3, 0x4a, 0x9c, 0xa5, 0xbd,
        0x9c, 0x0d};
    const uint8_t nonce[] = {
        0x0e, 0x66, 0xf7, 0x1e, 0xdc, 0x43, 0xe4, 0x2a, 0x45, 0xad,
        0x3c, 0x6f, 0xc6, 0xcd, 0xc4, 0xdf};
    const uint8_t entropy_reseed[] = {
        0x01, 0x92, 0x0a, 0x4e, 0x66, 0x9e, 0xd3, 0xa8, 0x5a, 0xe8,
        0xa3, 0x3b, 0x35, 0xa7, 0x4a, 0xd7, 0xfb, 0x2a, 0x6b, 0xb4,
        0xcf, 0x39, 0x5c, 0xe0, 0x03, 0x34, 0xa9, 0xc9, 0xa5, 0xa5,
        0xd5, 0x52};
    const uint8_t expected[DRBG_HMAC_RANDOM_BITS / 8] = {
        0x76, 0xfc, 0x79, 0xfe, 0x9b, 0x50, 0xbe, 0xcc, 0xc9, 0x91,
        0xa1, 0x1b, 0x56, 0x35, 0x78, 0x3a, 0x83, 0x53, 0x6a, 0xdd,
        0x03, 0xc1, 0x57, 0xfb, 0x30, 0x64, 0x5e, 0x61, 0x1c, 0x28,
        0x98, 0xbb, 0x2b, 0x1b, 0xc2, 0x15, 0000, 0x02, 0x09, 0x20,
        0x8c, 0xd5, 0x06, 0xcb, 0x28, 0xda, 0x2a, 0x51, 0xbd, 0xb0,
        0x38, 0x26, 0xaa, 0xf2, 0xbd, 0x23, 0x35, 0xd5, 0x76, 0xd5,
        0x19, 0x16, 0x08, 0x42, 0xe7, 0x15, 0x8a, 0xd0, 0x94, 0x9d,
        0x1a, 0x9e, 0xc3, 0xe6, 0x6e, 0xa1, 0xb1, 0xa0, 0x64, 0xb0,
        0x05, 0xde, 0x91, 0x4e, 0xac, 0x2e, 0x9d, 0x4f, 0x2d, 0x72,
        0xa8, 0x61, 0x6a, 0x80, 0x22, 0x54, 0x22, 0x91, 0x82, 0x50,
        0xff, 0x66, 0xa4, 0x1b, 0xd2, 0xf8, 0x64, 0xa6, 0xa3, 0x8c,
        0xc5, 0xb6, 0x49, 0x9d, 0xc4, 0x3f, 0x7f, 0x2b, 0xd0, 0x9e,
        0x1e, 0x0f, 0x8f, 0x58, 0x85, 0x93, 0x51, 0x24};

    err = cc3xx_lowlevel_drbg_hmac_instantiate(&state,
                    (const uint8_t *)entropy, sizeof(entropy),
                    nonce, sizeof(nonce), NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "drbg hmac init failed");

    err = cc3xx_lowlevel_drbg_hmac_reseed(&state,
                    (const uint8_t *)entropy_reseed, sizeof(entropy), NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "drbg hmac reseed failed");

    /* The DRBG requires the number of bits to generate, aligned to byte-sizes */
    err = cc3xx_lowlevel_drbg_hmac_generate(&state,
                    DRBG_HMAC_RANDOM_BITS, readback, NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "drbg hmac generate failed");

    /* The DRBG requires the number of bits to generate, aligned to byte-sizes */
    err = cc3xx_lowlevel_drbg_hmac_generate(&state,
                    DRBG_HMAC_RANDOM_BITS, readback, NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "drbg hmac generate failed");

    TEST_ASSERT(memcmp(readback, expected, DRBG_HMAC_RANDOM_BITS / 8) == 0,
                    "random bits mismatch");

    ret->val = TEST_PASSED;

    cc3xx_lowlevel_drbg_hmac_uninit(&state);

    return;
}
#endif /* CC3XX_CONFIG_DRBG_HMAC_ENABLE || CC3XX_CONFIG_RNG_DRBG_HMAC */

#if defined(CC3XX_CONFIG_DRBG_CTR_ENABLE) || \
    defined(CC3XX_CONFIG_RNG_DRBG_CTR)
#define DRBG_CTR_RANDOM_BITS    512
#define DRBG_CTR_SHORT_BYTES    15
#define DRBG_CTR_FOLLOWUP_BYTES 16
void drbg_ctr_test(struct test_result_t *ret)
{
    cc3xx_err_t err;
    struct cc3xx_drbg_ctr_state_t state;
    uint8_t readback[DRBG_CTR_RANDOM_BITS / 8];
#if (CC3XX_CONFIG_DRBG_CTR_AES_KEYSIZE == 128)
    /* DRBGVS PR=false AES-128 use df test case (COUNT=0). */
    const uint8_t entropy[] = {
        0x0f, 0x65, 0xda, 0x13, 0xdc, 0xa4, 0x07, 0x99,
        0x9d, 0x47, 0x73, 0xc2, 0xb4, 0xa1, 0x1d, 0x85};
    const uint8_t nonce[] = {
        0x52, 0x09, 0xe5, 0xb4, 0xed, 0x82, 0xa2, 0x34};
    const uint8_t entropy_reseed[] = {
        0x1d, 0xea, 0x0a, 0x12, 0xc5, 0x2b, 0xf6, 0x43,
        0x39, 0xdd, 0x29, 0x1c, 0x80, 0xd8, 0xca, 0x89};
    const uint8_t expected[DRBG_CTR_RANDOM_BITS / 8] = {
        0x28, 0x59, 0xcc, 0x46, 0x8a, 0x76, 0xb0, 0x86,
        0x61, 0xff, 0xd2, 0x3b, 0x28, 0x54, 0x7f, 0xfd,
        0x09, 0x97, 0xad, 0x52, 0x6a, 0x0f, 0x51, 0x26,
        0x1b, 0x99, 0xed, 0x3a, 0x37, 0xbd, 0x40, 0x7b,
        0xf4, 0x18, 0xdb, 0xe6, 0xc6, 0xc3, 0xe2, 0x6e,
        0xd0, 0xdd, 0xef, 0xcb, 0x74, 0x74, 0xd8, 0x99,
        0xbd, 0x99, 0xf3, 0x65, 0x54, 0x27, 0x51, 0x9f,
        0xc5, 0xb4, 0x05, 0x7b, 0xca, 0xf3, 0x06, 0xd4};
    const uint8_t expected_followup[DRBG_CTR_FOLLOWUP_BYTES] = {
        0x50, 0x94, 0x88, 0xb1, 0x85, 0x4a, 0xda, 0xd1,
        0xd7, 0x0e, 0xbd, 0x62, 0x9c, 0x05, 0x2a, 0xab};
#elif (CC3XX_CONFIG_DRBG_CTR_AES_KEYSIZE == 256)
    /* DRBGVS PR=false AES-256 use df test case (COUNT=0). */
    const uint8_t entropy[] = {
        0x2d, 0x4c, 0x9f, 0x46, 0xb9, 0x81, 0xc6, 0xa0,
        0xb2, 0xb5, 0xd8, 0xc6, 0x93, 0x91, 0xe5, 0x69,
        0xff, 0x13, 0x85, 0x14, 0x37, 0xeb, 0xc0, 0xfc,
        0x00, 0xd6, 0x16, 0x34, 0x02, 0x52, 0xfe, 0xd5};
    const uint8_t nonce[] = {
        0x0b, 0xf8, 0x14, 0xb4, 0x11, 0xf6, 0x5e, 0xc4,
        0x86, 0x6b, 0xe1, 0xab, 0xb5, 0x9d, 0x3c, 0x32};
    const uint8_t entropy_reseed[] = {
        0x93, 0x50, 0x0f, 0xae, 0x4f, 0xa3, 0x2b, 0x86,
        0x03, 0x3b, 0x7a, 0x7b, 0xac, 0x9d, 0x37, 0xe7,
        0x10, 0xdc, 0xc6, 0x7c, 0xa2, 0x66, 0xbc, 0x86,
        0x07, 0xd6, 0x65, 0x93, 0x77, 0x66, 0xd2, 0x07};
    const uint8_t expected[DRBG_CTR_RANDOM_BITS / 8] = {
        0x32, 0x2d, 0xd2, 0x86, 0x70, 0xe7, 0x5c, 0x0e,
        0xa6, 0x38, 0xf3, 0xcb, 0x68, 0xd6, 0xa9, 0xd6,
        0xe5, 0x0d, 0xdf, 0xd0, 0x52, 0xb7, 0x72, 0xa7,
        0xb1, 0xd7, 0x82, 0x63, 0xa7, 0xb8, 0x97, 0x8b,
        0x67, 0x40, 0xc2, 0xb6, 0x5a, 0x95, 0x50, 0xc3,
        0xa7, 0x63, 0x25, 0x86, 0x6f, 0xa9, 0x7e, 0x16,
        0xd7, 0x40, 0x06, 0xbc, 0x96, 0xf2, 0x62, 0x49,
        0xb9, 0xf0, 0xa9, 0x0d, 0x07, 0x6f, 0x08, 0xe5};
    const uint8_t expected_followup[DRBG_CTR_FOLLOWUP_BYTES] = {
        0xfa, 0x72, 0x37, 0x60, 0x8f, 0x6f, 0xa3, 0x1f,
        0xe1, 0xec, 0xb3, 0x07, 0x50, 0x47, 0x61, 0x3e};
#else
#error "cc3xx_config: CTR_DRBG AES key size must be 128 or 256"
#endif /* CC3XX_CONFIG_DRBG_CTR_AES_KEYSIZE */

    err = cc3xx_lowlevel_drbg_ctr_init(&state, entropy, sizeof(entropy),
                                       nonce, sizeof(nonce), NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "drbg ctr init failed");

    err = cc3xx_lowlevel_drbg_ctr_reseed(&state, entropy_reseed,
                                         sizeof(entropy_reseed), NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "drbg ctr reseed failed");

    /* The DRBG requires the number of bits to generate, aligned to byte-sizes */
    err = cc3xx_lowlevel_drbg_ctr_generate(&state,
                    DRBG_CTR_RANDOM_BITS, readback, NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "drbg ctr generate failed");

    err = cc3xx_lowlevel_drbg_ctr_generate(&state,
                    DRBG_CTR_RANDOM_BITS, readback, NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "drbg ctr generate failed");

    TEST_ASSERT(memcmp(readback, expected, DRBG_CTR_RANDOM_BITS / 8) == 0,
                    "random bits mismatch");

    err = cc3xx_lowlevel_drbg_ctr_generate(&state,
                                           DRBG_CTR_SHORT_BYTES * 8,
                                           readback, NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "drbg ctr generate failed");

    err = cc3xx_lowlevel_drbg_ctr_generate(&state,
                                           DRBG_CTR_FOLLOWUP_BYTES * 8,
                                           readback, NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "drbg ctr generate failed");
    TEST_ASSERT(memcmp(readback, expected_followup,
                       sizeof(expected_followup)) == 0,
                "random bits mismatch");

    ret->val = TEST_PASSED;

    cc3xx_lowlevel_drbg_ctr_uninit(&state);
}
#endif /* CC3XX_CONFIG_DRBG_CTR_ENABLE || CC3XX_CONFIG_RNG_DRBG_CTR */

/* The generic interface tests need a full-size output buffer. Keep them out
 * of RNG-only builds, which also use this suite in small boot test images.
 */
#if defined(CC3XX_CONFIG_DRBG_CTR_ENABLE) || \
    defined(CC3XX_CONFIG_DRBG_HMAC_ENABLE) || \
    defined(CC3XX_CONFIG_DRBG_HASH_ENABLE)
static uint32_t drbg_limit_output[(CC3XX_DRBG_MAX_REQUEST_BYTES + 24) / 4];

static uint32_t *drbg_reseed_counter(struct cc3xx_drbg_state_t *state)
{
    switch (state->id) {
    case CC3XX_DRBG_CTR:
        return &state->ctr.reseed_counter;
    case CC3XX_DRBG_HMAC:
        return &state->hmac.reseed_counter;
    case CC3XX_DRBG_HASH:
        return &state->hash.reseed_counter;
    default:
        return NULL;
    }
}

static void drbg_limits_test(struct test_result_t *ret, cc3xx_drbg_id_t id)
{
    struct cc3xx_drbg_state_t state = {0};
    struct cc3xx_drbg_state_t saved;
    /* Fixed test inputs, not an entropy source. */
    const uint8_t entropy[32] = {0x35};
    const uint8_t nonce[16] = {0x71};
    const uint8_t additional_input[] = {0x18, 0x54, 0x29};
    const size_t invalid_lengths[] = {
        CC3XX_DRBG_MAX_REQUEST_BITS + 8,
        CC3XX_DRBG_MAX_REQUEST_BITS + 1, 0, SIZE_MAX,
    };
    uint8_t *output = (uint8_t *)drbg_limit_output + 4;
    uint32_t *counter;
    cc3xx_err_t err;

    TEST_ASSERT(CC3XX_DRBG_MAX_REQUEST_BITS == 524288,
                "Unexpected SP 800-90A request limit");
    err = cc3xx_lowlevel_drbg_init(id, &state, entropy, sizeof(entropy),
                                 nonce, sizeof(nonce), NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "DRBG limits init failed");
    counter = drbg_reseed_counter(&state);
    TEST_ASSERT(counter != NULL && *counter == 1, "Invalid initial reseed counter");

    for (size_t i = 0; i < ARRAY_SIZE(invalid_lengths); i++) {
        memcpy(&saved, &state, sizeof(saved));
        memset(drbg_limit_output, 0xa5, sizeof(drbg_limit_output));
        err = cc3xx_lowlevel_drbg_generate(&state, invalid_lengths[i], output,
                                         additional_input, sizeof(additional_input));
        TEST_ASSERT(err == CC3XX_ERR_INVALID_INPUT_LENGTH,
                    "DRBG accepted an invalid request length");
        TEST_ASSERT(memcmp(&state, &saved, sizeof(state)) == 0,
                    "Rejected Generate changed the DRBG state");
        for (size_t j = 0; j < ARRAY_SIZE(drbg_limit_output); j++) {
            TEST_ASSERT(drbg_limit_output[j] == 0xa5a5a5a5,
                        "Rejected Generate changed the output");
        }
    }

    /* Immediately below and at the SP 800-90A per-request limit. */
    for (size_t bytes = CC3XX_DRBG_MAX_REQUEST_BYTES - 1;
         bytes <= CC3XX_DRBG_MAX_REQUEST_BYTES; bytes++) {
        const uint32_t previous_counter = *counter;

        memset(drbg_limit_output, 0xa5, sizeof(drbg_limit_output));
        err = cc3xx_lowlevel_drbg_generate(&state, bytes * 8, output, NULL, 0);
        TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "DRBG rejected an allowed request length");
        TEST_ASSERT(*counter == previous_counter + 1, "Generate counter did not advance once");
        TEST_ASSERT(drbg_limit_output[0] == 0xa5a5a5a5 && output[bytes] == 0xa5,
                    "Generate wrote outside the requested output");
    }

    /* HMAC_DRBG also supports partial-byte requests, used by ECDSA. */
    err = cc3xx_lowlevel_drbg_generate(&state, 9, output, NULL, 0);
    if (id == CC3XX_DRBG_HMAC) {
        TEST_ASSERT(err == CC3XX_ERR_SUCCESS && (output[1] & 0x7f) == 0,
                    "HMAC_DRBG partial-byte request failed");
    } else {
        TEST_ASSERT(err == CC3XX_ERR_INVALID_INPUT_LENGTH,
                    "DRBG accepted a non-byte-aligned request");
    }

    /* Reach the boundary without generating billions of requests. */
    *counter = CC3XX_DRBG_RESEED_INTERVAL;
    err = cc3xx_lowlevel_drbg_generate(&state, 8, output, NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS && *counter == UINT32_MAX,
                "Last Generate before reseeding failed");
    memcpy(&saved, &state, sizeof(saved));
    memset(drbg_limit_output, 0xa5, sizeof(drbg_limit_output));
    err = cc3xx_lowlevel_drbg_generate(&state, 8, output,
                                     additional_input, sizeof(additional_input));
    TEST_ASSERT(err == CC3XX_ERR_DRBG_RESEED_REQUIRED, "DRBG did not require reseeding");
    TEST_ASSERT(memcmp(&state, &saved, sizeof(state)) == 0 && output[0] == 0xa5,
                "Reseed-required Generate changed state or output");

    err = cc3xx_lowlevel_drbg_reseed(&state, entropy, sizeof(entropy), NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS && *counter == 1, "Reseed did not reset the counter");
    err = cc3xx_lowlevel_drbg_generate(&state, 8, output, NULL, 0);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS && *counter == 2, "Generate after reseed failed");
    cc3xx_lowlevel_drbg_uninit(&state);
    ret->val = TEST_PASSED;
}

#ifdef CC3XX_CONFIG_DRBG_CTR_ENABLE
static void drbg_ctr_limits_test(struct test_result_t *ret)
{
    drbg_limits_test(ret, CC3XX_DRBG_CTR);
}
#endif

#ifdef CC3XX_CONFIG_DRBG_HASH_ENABLE
static void drbg_hash_limits_test(struct test_result_t *ret)
{
    drbg_limits_test(ret, CC3XX_DRBG_HASH);
}
#endif

#ifdef CC3XX_CONFIG_DRBG_HMAC_ENABLE
static void drbg_hmac_limits_test(struct test_result_t *ret)
{
    drbg_limits_test(ret, CC3XX_DRBG_HMAC);
}
#endif

#ifdef CC3XX_CONFIG_RNG_ENABLE
static void drbg_rng_large_request_test(struct test_result_t *ret)
{
    uint8_t *output = (uint8_t *)drbg_limit_output + 4;
    const size_t bytes = CC3XX_DRBG_MAX_REQUEST_BYTES + 16;
    cc3xx_err_t err;

    memset(drbg_limit_output, 0xa5, sizeof(drbg_limit_output));
    err = cc3xx_lowlevel_rng_get_random(output, bytes, CC3XX_RNG_DRBG);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "RNG did not split a large DRBG request");
    TEST_ASSERT(drbg_limit_output[0] == 0xa5a5a5a5 && output[bytes] == 0xa5,
                "RNG wrote outside the requested output");
    err = cc3xx_lowlevel_rng_get_random(output, 0, CC3XX_RNG_DRBG);
    TEST_ASSERT(err == CC3XX_ERR_SUCCESS, "Empty RNG request failed");
    ret->val = TEST_PASSED;
}
#endif
#endif /* Generic DRBG interface enabled */

static struct test_t drbg_ctr_tests[] = {
    /* Large-buffer boundary tests for the generic DRBG interface. */
#ifdef CC3XX_CONFIG_DRBG_CTR_ENABLE
    {drbg_ctr_limits_test, "CC3XX_DRBG_CTR_LIMITS", "CTR_DRBG request and reseed limits"},
#endif
#ifdef CC3XX_CONFIG_DRBG_HASH_ENABLE
    {drbg_hash_limits_test, "CC3XX_DRBG_HASH_LIMITS", "Hash_DRBG request and reseed limits"},
#endif
#ifdef CC3XX_CONFIG_DRBG_HMAC_ENABLE
    {drbg_hmac_limits_test, "CC3XX_DRBG_HMAC_LIMITS", "HMAC_DRBG request and reseed limits"},
#endif
#if defined(CC3XX_CONFIG_RNG_ENABLE) && \
    (defined(CC3XX_CONFIG_DRBG_CTR_ENABLE) || \
     defined(CC3XX_CONFIG_DRBG_HMAC_ENABLE) || \
     defined(CC3XX_CONFIG_DRBG_HASH_ENABLE))
    {drbg_rng_large_request_test, "CC3XX_DRBG_RNG_LARGE_REQUEST", "RNG splits large requests"},
#endif
    /* df = derivative function, pr = prediction resistance */
#if defined(CC3XX_CONFIG_DRBG_HASH_ENABLE) || \
    defined(CC3XX_CONFIG_RNG_DRBG_HASH)
    {
        &drbg_hash_test,
        "CC3XX_DRBG_HASH_TEST",
        "CC3XX DRBG HASH test pr=False",
    },
#endif /* CC3XX_CONFIG_DRBG_HASH_ENABLE || CC3XX_CONFIG_RNG_DRBG_HASH */
#if defined(CC3XX_CONFIG_DRBG_HMAC_ENABLE) || \
    defined(CC3XX_CONFIG_RNG_DRBG_HMAC)
    {
        &drbg_hmac_test,
        "CC3XX_DRBG_HMAC_TEST",
        "CC3XX DRBG HMAC test pr=False",
    },
#endif /* CC3XX_CONFIG_DRBG_HMAC_ENABLE || CC3XX_CONFIG_RNG_DRBG_HMAC */
#if defined(CC3XX_CONFIG_DRBG_CTR_ENABLE) || \
    defined(CC3XX_CONFIG_RNG_DRBG_CTR)
    {
        &drbg_ctr_test,
        "CC3XX_DRBG_CTR_TEST",
        "CC3XX DRBG CTR test df=True pr=False",
    },
#endif /* CC3XX_CONFIG_DRBG_CTR_ENABLE || CC3XX_CONFIG_RNG_DRBG_CTR */
};

void add_cc3xx_drbg_tests_to_testsuite(struct test_suite_t *p_ts, uint32_t ts_size)
{
#if defined(CC3XX_CONFIG_DRBG_HASH_ENABLE) || \
    defined(CC3XX_CONFIG_RNG_DRBG_HASH) || \
    defined(CC3XX_CONFIG_DRBG_HMAC_ENABLE) || \
    defined(CC3XX_CONFIG_RNG_DRBG_HMAC) || \
    defined(CC3XX_CONFIG_DRBG_CTR_ENABLE) || \
    defined(CC3XX_CONFIG_RNG_DRBG_CTR)
    cc3xx_add_tests_to_testsuite(drbg_ctr_tests, ARRAY_SIZE(drbg_ctr_tests), p_ts, ts_size);
#endif
}
