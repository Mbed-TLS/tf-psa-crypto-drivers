#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

set(CC3XX_TARGET_NAME ${CC3XX_TARGET_PREFIX}cc3xx)

option(CC3XX_ENABLE_ASSERTIONS "Keep CC3XX assertions enabled in optimized builds" OFF)

add_subdirectory(low_level_driver)
add_subdirectory(psa_driver_api)

if(CC3XX_ENABLE_ASSERTIONS)
    # Override NDEBUG for the driver without changing its consumers' flags.
    target_compile_options(${CC3XX_TARGET_NAME} PRIVATE -UNDEBUG)
    target_compile_options(${CC3XX_TARGET_NAME}_psa_driver_api PRIVATE -UNDEBUG)
endif()

if (TEST_CC3XX AND
    (CC3XX_TARGET_NAME STREQUAL "crypto_service_cc3xx" OR
     CC3XX_TARGET_NAME STREQUAL "bl1_cc3xx"))
    add_subdirectory(tests)
endif()
