/*
 * Copyright (c) 2026, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef CC3XX_DRBG_LIMITS_H
#define CC3XX_DRBG_LIMITS_H

#include <stdint.h>

/* SP 800-90A Rev. 1, Tables 2 and 3: SHA-256 Hash/HMAC_DRBG and AES
 * CTR_DRBG with a full-block counter allow at most 2^19 bits per Generate.
 */
#define CC3XX_DRBG_MAX_REQUEST_BITS (1UL << 19)
#define CC3XX_DRBG_MAX_REQUEST_BYTES (CC3XX_DRBG_MAX_REQUEST_BITS / 8)

/* The standard allows up to 2^48 requests between reseeds. cc3xx context
 * reseed counter is stored into a uint32_t variable so it is well below
 * that limit
 */
#define CC3XX_DRBG_RESEED_INTERVAL (UINT32_MAX - 1U)

#endif /* CC3XX_DRBG_LIMITS_H */
