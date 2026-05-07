#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

find_package(Python3)
find_program(COCLI_EXECUTABLE NAMES cocli)

set(GENERATE_CORIM_SCRIPT
    ${CMAKE_CURRENT_SOURCE_DIR}/generate_corim.py
)

set(CORIM_PLATFORM_TEMPLATE_FILE
    ${CMAKE_CURRENT_SOURCE_DIR}/templates/corim/corim-cca-platform.json.template
)
set(COMID_PLATFORM_TEMPLATE_FILE
    ${CMAKE_CURRENT_SOURCE_DIR}/templates/comid/comid-cca-platform.json.template
)
set(RSE_OTP_CONFIG_FILE
    ${RSE_SUBPLATFORM_PAL_CONFIG_DIR}/rse_otp_config.h
)
set(RSE_IMPLEMENTATION_ID_FILE
    ${RSE_SUBPLATFORM_PAL_CONFIG_DIR}/rse_implementation_id.h
)

##################### Generate Corim and Comid JSON files ######################

get_target_property(BL1_MAIN_RUNTIME_OUTPUT_DIRECTORY bl1_main RUNTIME_OUTPUT_DIRECTORY)
if(BL2)
    get_target_property(BL2_RUNTIME_OUTPUT_DIRECTORY bl2 RUNTIME_OUTPUT_DIRECTORY)
endif()
get_target_property(TFM_S_RUNTIME_OUTPUT_DIRECTORY tfm_s RUNTIME_OUTPUT_DIRECTORY)

set(BL1_MAIN_HASH_FILE
    ${BL1_MAIN_RUNTIME_OUTPUT_DIRECTORY}/bl1_main_hash.bin
)
if(BL2)
    set(BL2_HASH_FILE
        ${BL2_RUNTIME_OUTPUT_DIRECTORY}/bl2_hash.bin
    )
    set(TFM_S_SIGNING_PUBLIC_KEY_FILE
        ${TFM_S_RUNTIME_OUTPUT_DIRECTORY}/image_s_signing_public_key.pem
    )
endif()
set(TFM_S_HASH_FILE
    ${TFM_S_RUNTIME_OUTPUT_DIRECTORY}/tfm_s_hash.bin
)

set(CORIM_PLATFORM_JSON_OUTPUT_FILE
    ${CMAKE_CURRENT_BINARY_DIR}/corim-cca-platform.json
)
set(COMID_PLATFORM_JSON_OUTPUT_FILE
    ${CMAKE_CURRENT_BINARY_DIR}/comid-cca-platform.json
)

add_custom_target(corim_json
    ALL
    SOURCES
        ${CORIM_PLATFORM_JSON_OUTPUT_FILE}
        ${COMID_PLATFORM_JSON_OUTPUT_FILE}
)

add_custom_command(
    OUTPUT
        ${CORIM_PLATFORM_JSON_OUTPUT_FILE}
        ${COMID_PLATFORM_JSON_OUTPUT_FILE}
    DEPENDS
        ${GENERATE_CORIM_SCRIPT}
        ${CORIM_PLATFORM_TEMPLATE_FILE}
        ${COMID_PLATFORM_TEMPLATE_FILE}
        ${RSE_OTP_CONFIG_FILE}
        ${RSE_IMPLEMENTATION_ID_FILE}
        ${TFM_BL1_MAIN_CM_SIGNING_KEY_PATH}
        ${TFM_S_SIGNING_PUBLIC_KEY_FILE}
        ${BL1_MAIN_HASH_FILE}
        bl1_main_hash_bin
        $<$<BOOL:${BL2}>:${BL2_HASH_FILE}>
        $<$<BOOL:${BL2}>:bl2_hash_bin>
        ${TFM_S_HASH_FILE}
        tfm_s_hash_bin
    COMMAND
        ${Python3_EXECUTABLE} ${GENERATE_CORIM_SCRIPT}
        --input_corim_file ${CORIM_PLATFORM_TEMPLATE_FILE}
        --output_corim_file ${CORIM_PLATFORM_JSON_OUTPUT_FILE}
        --input_comid_file ${COMID_PLATFORM_TEMPLATE_FILE}
        --output_comid_file ${COMID_PLATFORM_JSON_OUTPUT_FILE}
        --implementation_id_file ${RSE_IMPLEMENTATION_ID_FILE}
        --model ${TFM_PLATFORM}
        --bl1_version ${TFM_BL1_MAIN_VERSION_MAJOR}.${TFM_BL1_MAIN_VERSION_MINOR}.${TFM_BL1_MAIN_PATCH_VERSION}+0
        --bl1_main_hash_file ${BL1_MAIN_HASH_FILE}
        --bl1_main_otp_config_file ${RSE_OTP_CONFIG_FILE}
        $<$<BOOL:${BL2}>:--bl2_version=${TFM_BL1_IMAGE_VERSION_BL2}>
        $<$<BOOL:${BL2}>:--bl2_hash_file=${BL2_HASH_FILE}>
        $<$<BOOL:${BL2}>:--bl2_hash_alg=${TFM_BL1_MAIN_MEASUREMENT_HASH_ALG}>
        $<$<BOOL:${BL2}>:--bl2_sign_alg=${TFM_BL1_MAIN_CM_SIGNING_ALG}>
        $<$<BOOL:${BL2}>:--bl2_sign_key=${TFM_BL1_MAIN_CM_SIGNING_KEY_PATH}>
        --tfm_s_version ${TFM_VERSION}+0
        --tfm_s_hash_file ${TFM_S_HASH_FILE}
        --tfm_s_hash_alg $<IF:$<BOOL:${BL2}>,${MEASURED_BOOT_HASH_ALG},${TFM_BL1_MAIN_MEASUREMENT_HASH_ALG}>
        $<$<NOT:$<BOOL:${BL2}>>:--tfm_s_sign_alg=${TFM_BL1_MAIN_CM_SIGNING_ALG}>
        --tfm_s_sign_key $<IF:$<BOOL:${BL2}>,${TFM_S_SIGNING_PUBLIC_KEY_FILE},${TFM_BL1_MAIN_CM_SIGNING_KEY_PATH}>
)

##################### Generate Corim and Comid CBOR files ######################

set(CORIM_PLATFORM_CBOR_OUTPUT_FILE
    ${CMAKE_CURRENT_BINARY_DIR}/corim-cca-platform.cbor
)
set(COMID_PLATFORM_CBOR_OUTPUT_FILE
    ${CMAKE_CURRENT_BINARY_DIR}/comid-cca-platform.cbor
)
set(CORIM_PLATFORM_CBOR_BIN_FILE
    ${CMAKE_BINARY_DIR}/bin/corim-cca-platform.cbor
)
set(COMID_PLATFORM_CBOR_BIN_FILE
    ${CMAKE_BINARY_DIR}/bin/comid-cca-platform.cbor
)

add_custom_target(corim_cbor
    ALL
    SOURCES
        ${CORIM_PLATFORM_CBOR_OUTPUT_FILE}
        ${COMID_PLATFORM_CBOR_OUTPUT_FILE}
)

add_custom_command(
    OUTPUT
        ${CORIM_PLATFORM_CBOR_OUTPUT_FILE}
        ${CORIM_PLATFORM_CBOR_BIN_FILE}
        ${COMID_PLATFORM_CBOR_OUTPUT_FILE}
        ${COMID_PLATFORM_CBOR_BIN_FILE}
    DEPENDS
        ${CORIM_PLATFORM_JSON_OUTPUT_FILE}
        ${COMID_PLATFORM_JSON_OUTPUT_FILE}
        corim_json
    COMMAND ${COCLI_EXECUTABLE} comid create
        --template ${COMID_PLATFORM_JSON_OUTPUT_FILE}
        --output-dir ${CMAKE_CURRENT_BINARY_DIR}
    COMMAND ${COCLI_EXECUTABLE} corim create
        --template ${CORIM_PLATFORM_JSON_OUTPUT_FILE}
        --comid ${COMID_PLATFORM_CBOR_OUTPUT_FILE}
        --output ${CORIM_PLATFORM_CBOR_OUTPUT_FILE}
    COMMAND
        ${CMAKE_COMMAND} -E copy
        ${CORIM_PLATFORM_CBOR_OUTPUT_FILE}
        ${CORIM_PLATFORM_CBOR_BIN_FILE}
    COMMAND
        ${CMAKE_COMMAND} -E copy
        ${COMID_PLATFORM_CBOR_OUTPUT_FILE}
        ${COMID_PLATFORM_CBOR_BIN_FILE}
)
