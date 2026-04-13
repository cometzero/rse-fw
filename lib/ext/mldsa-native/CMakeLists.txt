#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

set(MLDSA_NATIVE_PATH ${CMAKE_SOURCE_DIR}/lib/ext/mldsa-native/repo CACHE PATH "Path to MLDSA-Native")

file(GLOB MLDSA_SOURCES
    ${MLDSA_NATIVE_PATH}/mldsa_native.c    
    ${MLDSA_NATIVE_PATH}/mldsa/src/sign.c
    ${MLDSA_NATIVE_PATH}/mldsa/src/polyvec.c
    ${MLDSA_NATIVE_PATH}/mldsa/src/poly_kl.c
    ${MLDSA_NATIVE_PATH}/mldsa/src/poly.c
    ${MLDSA_NATIVE_PATH}/mldsa/src/packing.c
    ${MLDSA_NATIVE_PATH}/mldsa/src/fips202/fips202.c
    ${MLDSA_NATIVE_PATH}/mldsa/src/fips202/fips202x4.c
    ${MLDSA_NATIVE_PATH}/mldsa/src/fips202/keccakf1600.c
)

add_library(mldsa_native STATIC)

target_sources(mldsa_native PRIVATE
    ${MLDSA_SOURCES}
)

target_include_directories(mldsa_native
    PUBLIC
        ${MLDSA_NATIVE_PATH}/mldsa
        ${MLDSA_NATIVE_PATH}/mldsa/src
)

target_compile_definitions(mldsa_native
    PRIVATE
        $<$<BOOL:${RSE_BL1_TEST_BINARY}>:RSE_BL1_TEST_BINARY>
)
