#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

set(T_COSE_PATH ${CONFIG_TFM_SOURCE_PATH}/lib/ext/t_cose/repo CACHE PATH "Path to t_cose")

############################ Non Secure t_cose defs ############################
add_library(tfm_t_cose_ns_defs INTERFACE)

target_include_directories(tfm_t_cose_ns_defs
    INTERFACE
        $<BUILD_INTERFACE:${T_COSE_PATH}/inc>
        $<BUILD_INTERFACE:${T_COSE_PATH}/src>
)

target_compile_definitions(tfm_t_cose_ns_defs
    INTERFACE
        T_COSE_USE_PSA_CRYPTO
        T_COSE_DISABLE_CONTENT_TYPE
        T_COSE_DISABLE_COSE_SIGN
        T_COSE_DISABLE_KEYWRAP
        T_COSE_DISABLE_PS256
        T_COSE_DISABLE_PS384
        T_COSE_DISABLE_PS512
        T_COSE_DISABLE_SHORT_CIRCUIT_SIGN
        $<$<OR:$<NOT:$<STREQUAL:${ATTEST_KEY_BITS},384>>,$<BOOL:${SYMMETRIC_INITIAL_ATTESTATION}>>:T_COSE_DISABLE_ES384>
        $<$<OR:$<NOT:$<STREQUAL:${ATTEST_KEY_BITS},521>>,$<BOOL:${SYMMETRIC_INITIAL_ATTESTATION}>>:T_COSE_DISABLE_ES512>
        $<$<BOOL:${SYMMETRIC_INITIAL_ATTESTATION}>:T_COSE_DISABLE_SIGN_VERIFY_TESTS>
)

############################ Non Secure t_cose #################################

add_library(tfm_t_cose_ns STATIC EXCLUDE_FROM_ALL)

target_sources(tfm_t_cose_ns
    PRIVATE
        ${T_COSE_PATH}/src/t_cose_mac_compute.c
        ${T_COSE_PATH}/src/t_cose_mac_validate.c
        ${T_COSE_PATH}/src/t_cose_sign_sign.c
        ${T_COSE_PATH}/src/t_cose_sign1_sign.c
        ${T_COSE_PATH}/src/t_cose_signature_sign_main.c
        ${T_COSE_PATH}/src/t_cose_sign_verify.c
        ${T_COSE_PATH}/src/t_cose_sign1_verify.c
        ${T_COSE_PATH}/src/t_cose_signature_verify_main.c
        ${T_COSE_PATH}/crypto_adapters/t_cose_psa_crypto.c
        ${T_COSE_PATH}/src/t_cose_key.c
        ${T_COSE_PATH}/src/t_cose_parameters.c
        ${T_COSE_PATH}/src/t_cose_util.c
)

target_link_libraries(tfm_t_cose_ns
    PUBLIC
        tfm_t_cose_ns_defs
    PRIVATE
        tfm_api_ns
        tfm_qcbor_ns
)
