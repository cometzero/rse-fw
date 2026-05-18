#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

find_package(Python3)

set (ENV{PYTHONPATH} ${CMAKE_SOURCE_DIR}/tools/modules)

file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/config)

add_custom_target(provisioning_tooling_message_config
    ALL
    SOURCES ${CMAKE_CURRENT_BINARY_DIR}/config/message_config.pickle
)

add_custom_target(provisioning_tooling_provisioning_config
    ALL
    SOURCES ${CMAKE_CURRENT_BINARY_DIR}/config/provisioning_config.pickle
)

add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/config/message_config.pickle
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/../../scripts/modules/provisioning_message_config.py
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/../../rse_otp_layout.h
    DEPENDS ${RSE_SUBPLATFORM_PAL_CONFIG_DIR}/rse_provisioning_config.h
    COMMAND ${CMAKE_COMMAND} -E env PYTHONPATH=${CMAKE_SOURCE_DIR}/tools/modules
            ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/../../scripts/modules/provisioning_message_config.py
        --rse_provisioning_message_h_file=${CMAKE_CURRENT_SOURCE_DIR}/../../rse_provisioning_message.h
        --compile_commands_file=${CMAKE_BINARY_DIR}/compile_commands.json
        --provisioning_message_config_output_file=${CMAKE_CURRENT_BINARY_DIR}/config/message_config.pickle
)

add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/config/provisioning_config.pickle
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/../../scripts/modules/provisioning_config.py
    DEPENDS ${RSE_SUBPLATFORM_PAL_CONFIG_DIR}/rse_provisioning_config.h
    COMMAND ${CMAKE_COMMAND} -E env PYTHONPATH=${CMAKE_SOURCE_DIR}/tools/modules
            ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/../../scripts/modules/provisioning_config.py
        --rse_provisioning_layout_h_file=${CMAKE_CURRENT_SOURCE_DIR}/../rse_provisioning_values.h
        --rse_rotpk_policy_h_file=${CMAKE_CURRENT_SOURCE_DIR}/../../rse_rotpk_policy.h
        --compile_commands_file=${CMAKE_BINARY_DIR}/compile_commands.json
        --provisioning_config_output_file=${CMAKE_CURRENT_BINARY_DIR}/config/provisioning_config.pickle
)

install(FILES       ${CMAKE_CURRENT_BINARY_DIR}/config/message_config.pickle
        DESTINATION ${INSTALL_PLATFORM_NS_DIR}/provisioning/config)

install(FILES       ${CMAKE_CURRENT_BINARY_DIR}/config/provisioning_config.pickle
        DESTINATION ${INSTALL_PLATFORM_NS_DIR}/provisioning/config)

# Helper functions to convert numbers to the memory layout expected by the OTP map
function(_byte_to_hex2 BYTE OUT_VAR)
    # BYTE must be 0..255
    set(_hex "0123456789ABCDEF")
    math(EXPR _hi "(${BYTE} >> 4) & 0xF")
    math(EXPR _lo "(${BYTE}) & 0xF")
    string(SUBSTRING "${_hex}" ${_hi} 1 _h)
    string(SUBSTRING "${_hex}" ${_lo} 1 _l)
    set(${OUT_VAR} "${_h}${_l}" PARENT_SCOPE)
endfunction()

function(u32_to_hex_bytes_le VALUE OUT_VAR)
    math(EXPR B0 "(${VALUE} >> 24) & 0xFF")
    math(EXPR B1 "(${VALUE} >> 16) & 0xFF")
    math(EXPR B2 "(${VALUE} >> 8)  & 0xFF")
    math(EXPR B3 "(${VALUE})       & 0xFF")

    _byte_to_hex2(${B3} H0)
    _byte_to_hex2(${B2} H1)
    _byte_to_hex2(${B1} H2)
    _byte_to_hex2(${B0} H3)

    set(${OUT_VAR} "${H0}${H1}${H2}${H3}" PARENT_SCOPE)
endfunction()

function(create_provisioning_code_target target linker_script entry_point
        sources defs)
    set(TARGET_NAME ${target}_provisioning_code)

    add_executable(${TARGET_NAME})

    set_target_properties(${TARGET_NAME}
        PROPERTIES
            SUFFIX ".axf"
            RUNTIME_OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/bin
    )

    target_link_options(${TARGET_NAME}
        PRIVATE
        $<$<C_COMPILER_ID:GNU>:-Wl,-Map=${CMAKE_CURRENT_BINARY_DIR}/bin/${target}_provisioning_code.map>
            $<$<C_COMPILER_ID:ARMClang>:--map>
            $<$<C_COMPILER_ID:IAR>:--map\;${CMAKE_CURRENT_BINARY_DIR}/bin/${target}_provisioning_code.map>
    )

    target_sources(${TARGET_NAME}
        PRIVATE
            $<$<BOOL:${CONFIG_GNU_SYSCALL_STUB_ENABLED}>:${CMAKE_SOURCE_DIR}/platform/ext/common/syscalls_stub.c>
            ${CMAKE_SOURCE_DIR}/secure_fw/shared/crt_memcpy.c
    )

    target_include_directories(${TARGET_NAME}
        PRIVATE
            ..
    )

    target_link_libraries(${TARGET_NAME}
        PRIVATE
            platform_bl1_main_interface
            bl1_main_shared_lib_interface
    )

    add_dependencies(${TARGET_NAME}
        bl1_main
    )

    if (RSE_PROV_BLOB_DEBUG_SHARED_SYMBOLS)
        target_link_options(${TARGET_NAME}
            PRIVATE
                LINKER:--just-symbols ${CMAKE_BINARY_DIR}/bin/bl1_main_prov_blob_shared_symbols.axf
        )
        add_dependencies(${TARGET_NAME} bl1_main_prov_blob_shared_symbols)
    else()
        # The provisioning code should link the ROM lib from ROM, not from SRAM.
        set(CODE_SHARING_INPUT_FILE_SUFFIX ${CODE_SHARING_OUTPUT_FILE_SUFFIX})
        target_link_shared_code(${TARGET_NAME}
            bl1_main
        )
    endif()

    target_add_scatter_file(${TARGET_NAME}
        $<$<C_COMPILER_ID:ARMClang>:${CMAKE_CURRENT_SOURCE_DIR}/${linker_script}.sct>
        $<$<C_COMPILER_ID:GNU,Clang>:${CMAKE_CURRENT_SOURCE_DIR}/${linker_script}.ld>
    )

    target_link_options(${TARGET_NAME}
        PRIVATE
            --entry=${entry_point}
    )

    target_sources(${TARGET_NAME}
        PRIVATE
            ${sources}
    )

    target_compile_definitions(${TARGET_NAME}
        PRIVATE
            ${defs}
    )
endfunction()

function(generate_provisioning_bundle bundle_type script exe_target blob_version valid_lcses
         symmetric_provisioning signature_config sign_key encrypt_key non_rom_pk_config sign_key_cm_rotpk
         encrypt_code_data encrypt_secret_values sp_mode_required
         additional_bundle_args additional_bundle_deps)
    set(GENERATED_FILE_NAME ${CMAKE_BINARY_DIR}/bin/provisioning/${bundle_type}_message.bin)
    set(ELF_FILE_NAME ${CMAKE_CURRENT_BINARY_DIR}/bin/${exe_target}.axf)
    list(TRANSFORM valid_lcses PREPEND "--valid_lcs=RSE_PROVISIONING_AUTH_MSG_VALID_IN_")
    list(TRANSFORM valid_lcses APPEND "_LCS")

    set(CUSTOM_COMMAND_DEPENDENCIES
        ${script}
        provisioning_tooling_message_config
        ${CMAKE_CURRENT_BINARY_DIR}/config/message_config.pickle
        ${exe_target}
        ${ELF_FILE_NAME}
        ${encrypt_key}
        $<$<NOT:$<BOOL:${symmetric_provisioning}>>:${sign_key}>
        ${additional_bundle_deps}
    )

    set(CREATE_BUNDLE_SCRIPT_ARGS
        --provisioning_message_config=${CMAKE_CURRENT_BINARY_DIR}/config/message_config.pickle
        --provisioning_code_elf=${ELF_FILE_NAME}
        --bundle_output_file ${GENERATED_FILE_NAME}
        --tp_mode=RSE_PROVISIONING_AUTH_MSG_REQUIRES_TP_MODE_${RSE_TP_MODE}
        --version=${blob_version}
        --signature_config=RSE_PROVISIONING_AUTH_MSG_SIGNATURE_${signature_config}
        ${valid_lcses}
    )

    if (NOT "${additional_bundle_args}" STREQUAL "")
        set(CUSTOM_COMMAND_DEPENDENCIES
            ${CUSTOM_COMMAND_DEPENDENCIES}
            otp_config
            ${CMAKE_CURRENT_BINARY_DIR}/../../config/otp_config.pickle
            provisioning_tooling_provisioning_config
            ${CMAKE_CURRENT_BINARY_DIR}/config/provisioning_config.pickle
        )

        set(CREATE_BUNDLE_SCRIPT_ARGS
            ${CREATE_BUNDLE_SCRIPT_ARGS}
            --otp_config=${CMAKE_CURRENT_BINARY_DIR}/../../config/otp_config.pickle
            --provisioning_config=${CMAKE_CURRENT_BINARY_DIR}/config/provisioning_config.pickle
        )
    endif()

    if (${signature_config} STREQUAL "ROTPK_NOT_IN_ROM")
        set(CREATE_BUNDLE_SCRIPT_ARGS
            ${CREATE_BUNDLE_SCRIPT_ARGS}
            --non_rom_pk_config=RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_${non_rom_pk_config}
        )
        if (${non_rom_pk_config} STREQUAL "CM_ROTPK")
            set(CREATE_BUNDLE_SCRIPT_ARGS
                ${CREATE_BUNDLE_SCRIPT_ARGS}
                --sign_key_cm_rotpk=${sign_key_cm_rotpk}
            )
        endif()
    endif()

    if (${symmetric_provisioning})
        set(CREATE_BUNDLE_SCRIPT_ARGS
            ${CREATE_BUNDLE_SCRIPT_ARGS}
            --sign_and_encrypt_key=${encrypt_key}
            --sign_and_encrypt_alg=${RSE_PROVISIONING_SIGN_ALG}
        )
    else()
        set(CREATE_BUNDLE_SCRIPT_ARGS
            ${CREATE_BUNDLE_SCRIPT_ARGS}
            --sign_key=${sign_key}
            --sign_alg=${RSE_PROVISIONING_SIGN_ALG}
            --sign_hash_alg=${RSE_PROVISIONING_HASH_ALG}
            --encrypt_key=${encrypt_key}
            --encrypt_alg=${RSE_PROVISIONING_ENCRYPTION_ALG}
        )
    endif()

    if (${encrypt_code_data})
        set(CODE_DATA_ENCRYPT_ARG AES)
    else()
        set(CODE_DATA_ENCRYPT_ARG NONE)
    endif()

    if (${encrypt_secret_values})
        set(SECRET_VALUES_ENCRYPT_ARG AES)
    else()
        set(SECRET_VALUES_ENCRYPT_ARG BY_MESSAGE)
    endif()

    set(CREATE_BUNDLE_SCRIPT_ARGS
        ${CREATE_BUNDLE_SCRIPT_ARGS}
        --encrypt_code_and_data=RSE_PROVISIONING_AUTH_MSG_CODE_DATA_DECRYPTION_${CODE_DATA_ENCRYPT_ARG}
        --encrypt_secret_values=RSE_PROVISIONING_AUTH_MSG_SECRET_VALUES_DECRYPTION_${SECRET_VALUES_ENCRYPT_ARG}
        ${additional_bundle_args}
    )

    if (sp_mode_required)
        set(CREATE_BUNDLE_SCRIPT_ARGS
            ${CREATE_BUNDLE_SCRIPT_ARGS}
            --sp_mode RSE_PROVISIONING_AUTH_MSG_REQUIRES_SP_MODE_ENABLED
        )
    else()
        set(CREATE_BUNDLE_SCRIPT_ARGS
            ${CREATE_BUNDLE_SCRIPT_ARGS}
            --sp_mode RSE_PROVISIONING_AUTH_MSG_REQUIRES_SP_MODE_DISABLED
        )
    endif()

    add_custom_target(${bundle_type}_message
        ALL
        SOURCES ${GENERATED_FILE_NAME}
    )

    add_custom_command(OUTPUT ${GENERATED_FILE_NAME}
        DEPENDS ${CUSTOM_COMMAND_DEPENDENCIES}
        COMMAND ${CMAKE_COMMAND} -E env PYTHONPATH=${CMAKE_SOURCE_DIR}/tools/modules
            ${Python3_EXECUTABLE} ${script}
            ${CREATE_BUNDLE_SCRIPT_ARGS}
    )
endfunction()

create_provisioning_code_target(cm
    provisioning_code # cmake target
    do_provision # entrypoint
    "./cm_provisioning_code.c" # sources
    "" # additional macros
)

create_provisioning_code_target(dm
    provisioning_code # cmake target
    do_provision # entrypoint
    "./dm_provisioning_code.c" # sources
    "" # additional macros
)

create_provisioning_code_target(combined
    provisioning_code # cmake target
    do_provision # entrypoint
    "./combined_provisioning_code.c;./cm_provisioning_code.c;./dm_provisioning_code.c" # sources
    "RSE_COMBINED_PROVISIONING_BUNDLES" # additional macros
)

create_provisioning_code_target(tp_mode
    provisioning_code # cmake target
    do_provision # entrypoint
    "./tp_mode_provisioning_code.c" # sources
    "" # additional macros
)

if (RSE_NON_ENDORSED_DM_PROVISIONING OR RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING)
    set(PLAIN_DATA_HANDLER_SOURCES
            ./plain_data_handler_provisioning_code.c
            ./../rse_provisioning_message_handler.c
            ./../rse_provisioning_plain_data_handler.c
            ./../../rse_soc_info_reg_stub.c
            ${CMAKE_SOURCE_DIR}/secure_fw/shared/crt_memset.c
            ${CMAKE_SOURCE_DIR}/secure_fw/shared/crt_memcpy.c
        )

    create_provisioning_code_target(plain_data_handler
        provisioning_code # cmake target
        do_provision # entrypoint
        "${PLAIN_DATA_HANDLER_SOURCES}" # sources
        "" # additional macros
    )
endif()

if (RSE_DM_CHAINED_PROVISIONING)
    create_provisioning_code_target(dm_chained
        dm_chained_provisioning_code # cmake target
        do_jump # entrypoint
        "./dm_chained_provisioning_code.c;./../rse_provisioning_tci_key.c" # sources
        "" # additional macros
    )
endif()

file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/bin/provisioning)

STRING(REGEX REPLACE "-.*$" "" MCUBOOT_ROTPK_TYPE ${MCUBOOT_SIGNATURE_TYPE})
STRING(REGEX REPLACE "EC" "ECDSA" MCUBOOT_ROTPK_TYPE ${MCUBOOT_ROTPK_TYPE})

math(EXPR RSE_OTP_CM_POLICIES "${RSE_OTP_CM_POLICIES_FEATURE_CONTROL_BITS} << 8")
if(RSE_NON_ENDORSED_DM_PROVISIONING)
    math(EXPR RSE_OTP_CM_POLICIES "${RSE_OTP_CM_POLICIES} | 1 << 4")
endif()

# Platforms can predefine the bundle inputs when they need a different ROTPK layout.
if (NOT DEFINED CM_BUNDLE_SCRIPT_ARGS)
    set(CM_BUNDLE_SCRIPT_ARGS
        --secret_cm:guk=${TFM_GUK_PATH}
        --non_secret_cm:otp_dma_ics=${CMAKE_BINARY_DIR}/bin/otp_dma_ics.bin
        $<$<OR:$<BOOL:${TFM_BL1_MAIN_IMAGE_ENCRYPTION}>,$<BOOL:${MCUBOOT_ENCRYPT_KW}>>:--secret_cm:secret_keys.image_encryption_key=${RSE_CM_IMAGE_ENCRYPTION_KEY_PATH}>

        --non_secret_cm:cm.cm_policies=${RSE_OTP_CM_POLICIES}

        --non_secret_cm:cm.rotpk_areas_0.rotpk_0=${TFM_BL1_MAIN_CM_SIGNING_KEY_PATH}
        --non_secret_cm:cm.rotpk_areas_0.rotpk_policy_0 RSE_ROTPK_POLICY_SIG_REQUIRED
        --non_secret_cm:cm.rotpk_areas_0.rotpk_type_0 RSE_ROTPK_TYPE_${TFM_BL1_MAIN_CM_SIGNING_ALG}
        --non_secret_cm:cm.rotpk_areas_0.rotpk_hash_alg_0 RSE_ROTPK_HASH_ALG_${TFM_BL1_MAIN_ROTPK_HASH_ALG}

        --non_secret_cm:cm.rotpk_areas_0.rotpk_1=${MCUBOOT_KEY_S}
        --non_secret_cm:cm.rotpk_areas_0.rotpk_policy_1 RSE_ROTPK_POLICY_SIG_REQUIRED
        --non_secret_cm:cm.rotpk_areas_0.rotpk_type_1 RSE_ROTPK_TYPE_${MCUBOOT_ROTPK_TYPE}
        --non_secret_cm:cm.rotpk_areas_0.rotpk_hash_alg_1 RSE_ROTPK_HASH_ALG_${MCUBOOT_ROTPK_HASH_ALG}
    )

    if (DEFINED TFA_ROTPK_HASH_PATH)
        list(APPEND CM_BUNDLE_SCRIPT_ARGS
            # TF-A ROTPK hash
            # Either the public key or the hash of the public key can be passed to TFA_ROTPK_HASH_PATH in a raw binary file.
            --non_secret_cm:cm.rotpk_areas_0.rotpk_2=${TFA_ROTPK_HASH_PATH}
            --non_secret_cm:cm.rotpk_areas_0.rotpk_hash_alg_2 RSE_ROTPK_HASH_ALG_${MCUBOOT_ROTPK_HASH_ALG}
            # Unused parameters for simply exporting ROPTK hash
            --non_secret_cm:cm.rotpk_areas_0.rotpk_policy_2 RSE_ROTPK_POLICY_SIG_REQUIRED
            --non_secret_cm:cm.rotpk_areas_0.rotpk_type_2 RSE_ROTPK_TYPE_ECDSA
        )
    endif()

    if (DEFINED SECURE_DEBUG_ROTPK_HASH_PATH)
        list(APPEND CM_BUNDLE_SCRIPT_ARGS
            --non_secret_cm:cm.rotpk_areas_0.rotpk_3=${SECURE_DEBUG_ROTPK_HASH_PATH}
            --non_secret_cm:cm.rotpk_areas_0.rotpk_hash_alg_3 RSE_ROTPK_HASH_ALG_${SECURE_DEBUG_ROTPK_HASH_ALG}
            --non_secret_cm:cm.rotpk_areas_0.rotpk_policy_3 RSE_ROTPK_POLICY_SIG_REQUIRED
            --non_secret_cm:cm.rotpk_areas_0.rotpk_type_3 RSE_ROTPK_TYPE_ECDSA
        )
    endif()

    if (RSE_OTP_HAS_BL1_MAIN_HASH)
        list(APPEND CM_BUNDLE_SCRIPT_ARGS
            --non_secret_cm:bl1_patch.bl1_main_hash=${CMAKE_BINARY_DIR}/bin/bl1_main_hash.bin
            --non_secret_cm:bl1_patch.patch_version=${TFM_BL1_MAIN_PATCH_VERSION}
        )
    endif()

    if (${RSE_PROVISIONING_DM_SIGNATURE_CONFIG} STREQUAL "ROTPK_NOT_IN_ROM"
        OR RSE_NON_ENDORSED_DM_PROVISIONING OR RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING)
        list(APPEND CM_BUNDLE_SCRIPT_ARGS
            --non_secret_cm:cm.rotpk_areas_0.rotpk_${RSE_PROVISIONING_DM_SIGN_KEY_CM_ROTPK_IDX}=${RSE_CM_PROVISIONING_SIGNING_KEY}
            --non_secret_cm:cm.rotpk_areas_0.rotpk_policy_${RSE_PROVISIONING_DM_SIGN_KEY_CM_ROTPK_IDX} RSE_ROTPK_POLICY_SIG_REQUIRED
            --non_secret_cm:cm.rotpk_areas_0.rotpk_type_${RSE_PROVISIONING_DM_SIGN_KEY_CM_ROTPK_IDX} RSE_ROTPK_TYPE_${RSE_PROVISIONING_SIGN_ALG}
            --non_secret_cm:cm.rotpk_areas_0.rotpk_hash_alg_${RSE_PROVISIONING_DM_SIGN_KEY_CM_ROTPK_IDX} RSE_ROTPK_HASH_ALG_${RSE_PROVISIONING_DM_SIGN_KEY_CM_ROTPK_HASH_ALG}
        )
    endif()

    if (RSE_HAS_CALIPTRA)
        list(APPEND CM_BUNDLE_SCRIPT_ARGS
            ${RSE_CM_PROVISIONING_CALIPTRA_ARGS}
        )
    endif()
endif()

set(CM_BUNDLE_SCRIPT_DEPS
    dma_icses
    ${CMAKE_BINARY_DIR}/bin/otp_dma_ics.bin
    $<$<BOOL:${RSE_PROVISION_ROUTING_TABLES}>:routing_tables_pickle>
    $<$<BOOL:${RSE_PROVISION_ROUTING_TABLES}>:${CMAKE_CURRENT_BINARY_DIR}/../../config/routing_tables.pickle>
    ${RSE_CM_IMAGE_ENCRYPTION_KEY_PATH}
)
if (RSE_OTP_HAS_BL1_MAIN_HASH)
    list(APPEND CM_BUNDLE_SCRIPT_DEPS
        bl1_main_hash_bin
        ${CMAKE_BINARY_DIR}/bin/bl1_main_hash.bin
    )
endif()

set(DM_BUNDLE_SCRIPT_DEPS
    ${RSE_DM_IMAGE_ENCRYPTION_KEY_PATH}
)

if (NOT DEFINED DM_BUNDLE_SCRIPT_ARGS)
    set(DM_BUNDLE_SCRIPT_ARGS
        $<$<EQUAL:${TFM_BL1_MAIN_SIGNER_AMOUNT},2>:--non_secret_dm:dm.rotpk_areas_0.rotpk_0=${TFM_BL1_MAIN_DM_SIGNING_KEY_PATH}>
        $<$<EQUAL:${TFM_BL1_MAIN_SIGNER_AMOUNT},2>:--non_secret_dm:dm.rotpk_areas_0.rotpk_policy_0=RSE_ROTPK_POLICY_SIG_OPTIONAL>
        $<$<EQUAL:${TFM_BL1_MAIN_SIGNER_AMOUNT},2>:--non_secret_dm:dm.rotpk_areas_0.rotpk_type_0=RSE_ROTPK_TYPE_${TFM_BL1_MAIN_DM_SIGNING_ALG}>
        $<$<EQUAL:${TFM_BL1_MAIN_SIGNER_AMOUNT},2>:--non_secret_dm:dm.rotpk_areas_0.rotpk_hash_alg_0=RSE_ROTPK_HASH_ALG_${TFM_BL1_MAIN_ROTPK_HASH_ALG}>

        --non_secret_dm:dm.rotpk_areas_0.rotpk_1=${MCUBOOT_KEY_NS}
        --non_secret_dm:dm.rotpk_areas_0.rotpk_policy_1 RSE_ROTPK_POLICY_SIG_REQUIRED
        --non_secret_dm:dm.rotpk_areas_0.rotpk_type_1 RSE_ROTPK_TYPE_${MCUBOOT_ROTPK_TYPE}
        --non_secret_dm:dm.rotpk_areas_0.rotpk_hash_alg_1 RSE_ROTPK_HASH_ALG_${MCUBOOT_ROTPK_HASH_ALG}
        $<$<OR:$<BOOL:${TFM_BL1_MAIN_IMAGE_ENCRYPTION}>,$<BOOL:${MCUBOOT_ENCRYPT_KW}>>:--secret_dm:secret_keys.image_encryption_key=${RSE_DM_IMAGE_ENCRYPTION_KEY_PATH}>
    )
endif()

if (RSE_DM_CHAINED_PROVISIONING)
    set(MAIN_DM_BUNDLE_SIGNATURE_CONFIG ROTPK_NOT_IN_ROM)
    set(MAIN_DM_BUNDLE_NOT_IN_ROM_SIGNATURE_CONFIG PREVIOUS_MESSAGE)
else()
    set(MAIN_DM_BUNDLE_SIGNATURE_CONFIG ${RSE_PROVISIONING_DM_SIGNATURE_CONFIG})
    if (MAIN_DM_BUNDLE_SIGNATURE_CONFIG STREQUAL "ROTPK_NOT_IN_ROM")
        set(MAIN_DM_BUNDLE_NOT_IN_ROM_SIGNATURE_CONFIG CM_ROTPK)
    endif()
endif()

if (NOT RSE_PROVISION_RSE_ID AND NOT RSE_PROVISION_ROUTING_TABLES)
    set(RSE_REQUIRES_UNIQUE_BUNDLES OFF)
    set(RSE_AMOUNT_LOOP_RANGE 0)
else()
    set(RSE_REQUIRES_UNIQUE_BUNDLES ON)
    math(EXPR RSE_AMOUNT_LOOP_RANGE "${RSE_AMOUNT} - 1")
endif()

foreach(RSE_ID RANGE ${RSE_AMOUNT_LOOP_RANGE})
    if (RSE_REQUIRES_UNIQUE_BUNDLES)
        set(BUNDLE_SUFFIX "_${RSE_ID}")
    else()
        set(BUNDLE_SUFFIX "")
    endif()

    if (RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS)
        list(LENGTH RSE_PLATFORM_DEBUG_STATE_OVERRIDE _debug_override_len)
        if (NOT _debug_override_len EQUAL 4)
            message(FATAL_ERROR
                "RSE_PLATFORM_DEBUG_STATE_OVERRIDE must contain exactly 4 integers "
                "(one per LCM DCU word), got ${_debug_override_len}"
            )
        endif()

        set(RSE_PLATFORM_DEBUG_STATE_OVERRIDE_BYTES "")
        foreach(_idx RANGE 0 3)
            list(GET RSE_PLATFORM_DEBUG_STATE_OVERRIDE ${_idx} _debug_override_word)
            u32_to_hex_bytes_le(${_debug_override_word} _debug_override_word_le)
            string(APPEND RSE_PLATFORM_DEBUG_STATE_OVERRIDE_BYTES "${_debug_override_word_le}")
        endforeach()
    else()
        unset(RSE_PLATFORM_DEBUG_STATE_OVERRIDE_BYTES)
    endif()

    if (RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION)
        list(LENGTH RSE_HIGH_VALUE_DCU_MASK _high_value_debug_vector_len)
        if (NOT _high_value_debug_vector_len EQUAL 4)
            message(FATAL_ERROR
                "RSE_HIGH_VALUE_DCU_MASK must contain exactly 4 integers "
                "(one per LCM DCU word), got ${_high_value_debug_vector_len}"
            )
        endif()

        set(RSE_HIGH_VALUE_DCU_MASK_BYTES "")
        foreach(_idx RANGE 0 3)
            list(GET RSE_HIGH_VALUE_DCU_MASK ${_idx}
                 _high_value_debug_vector_word)
            u32_to_hex_bytes_le(${_high_value_debug_vector_word} _high_value_debug_vector_word_le)
            string(APPEND RSE_HIGH_VALUE_DCU_MASK_BYTES
                   "${_high_value_debug_vector_word_le}")
        endforeach()
    else()
        unset(RSE_HIGH_VALUE_DCU_MASK_BYTES)
    endif()

    # Extract TRNG config
    if(RSE_PROVISION_TRNG_CONFIG)
        list(LENGTH RSE_TRNG_CONFIG _len)
        if(NOT _len EQUAL 5)
            message(FATAL_ERROR
                "RSE_TRNG_CONFIG must contain exactly 5 integers "
                "(trng_in_use + 4 subsample counts), got ${_len}"
            )
        endif()
        list(GET RSE_TRNG_CONFIG 0 RSE_TRNG_ROSC_IN_USE)
        list(GET RSE_TRNG_CONFIG 1 RSE_TRNG_SUBSAMPLE_COUNT_0)
        list(GET RSE_TRNG_CONFIG 2 RSE_TRNG_SUBSAMPLE_COUNT_1)
        list(GET RSE_TRNG_CONFIG 3 RSE_TRNG_SUBSAMPLE_COUNT_2)
        list(GET RSE_TRNG_CONFIG 4 RSE_TRNG_SUBSAMPLE_COUNT_3)

        u32_to_hex_bytes_le(${RSE_TRNG_SUBSAMPLE_COUNT_0} _hex_sc_0)
        u32_to_hex_bytes_le(${RSE_TRNG_SUBSAMPLE_COUNT_1} _hex_sc_1)
        u32_to_hex_bytes_le(${RSE_TRNG_SUBSAMPLE_COUNT_2} _hex_sc_2)
        u32_to_hex_bytes_le(${RSE_TRNG_SUBSAMPLE_COUNT_3} _hex_sc_3)

        set(RSE_TRNG_SUBSAMPLE_COUNT "${_hex_sc_0}${_hex_sc_1}${_hex_sc_2}${_hex_sc_3}")
    endif()

    # Extract SP800-90B entropy test parameters
    if(RSE_PROVISION_SP800_90B_ENTROPY_PARAMS)
        list(LENGTH RSE_ENTROPY_PARAMS _len)
        if(NOT _len EQUAL 2)
            message(FATAL_ERROR
                "RSE_ENTROPY_PARAMS must contain exactly 2 integers "
                "(high_threshold and repetition_count), got ${_len}"
            )
        endif()
        list(GET RSE_ENTROPY_PARAMS 0 RSE_ENTROPY_SP800_90B_HIGH_THRESHOLD)
        list(GET RSE_ENTROPY_PARAMS 1 RSE_ENTROPY_SP800_90B_REPETITION_COUNT)
    endif()

    set(CM_BUNDLE_SCRIPT_ARGS_TEMP
        ${CM_BUNDLE_SCRIPT_ARGS}
        $<$<BOOL:${RSE_PROVISION_RSE_ID}>:--non_secret_cm:cm.rse_id=${RSE_ID}>
        $<$<BOOL:${RSE_PROVISION_ROUTING_TABLES}>:--routing_tables=${CMAKE_CURRENT_BINARY_DIR}/../../config/routing_tables.pickle>
        $<$<BOOL:${RSE_PROVISION_ROUTING_TABLES}>:--routing_tables_idx=${RSE_ID}>
        $<$<BOOL:${RSE_PROVISION_TRNG_CONFIG}>:--non_secret_cm:cm.security_characterization.trng_in_use=${RSE_TRNG_ROSC_IN_USE}>
        $<$<BOOL:${RSE_PROVISION_TRNG_CONFIG}>:--non_secret_cm:cm.security_characterization.trng_rosc_sc=${RSE_TRNG_SUBSAMPLE_COUNT}>
        $<$<BOOL:${RSE_PROVISION_SP800_90B_ENTROPY_PARAMS}>:--non_secret_cm:cm.security_characterization.trng_nist_param.high_threshold=${RSE_ENTROPY_SP800_90B_HIGH_THRESHOLD}>
        $<$<BOOL:${RSE_PROVISION_SP800_90B_ENTROPY_PARAMS}>:--non_secret_cm:cm.security_characterization.trng_nist_param.repetition_count=${RSE_ENTROPY_SP800_90B_REPETITION_COUNT}>
        $<$<BOOL:${RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS}>:--non_secret_cm:platform_debug_state_override=${RSE_PLATFORM_DEBUG_STATE_OVERRIDE_BYTES}>
        $<$<BOOL:${RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION}>:--non_secret_cm:high_value_dcu_mask=${RSE_HIGH_VALUE_DCU_MASK_BYTES}>
    )

    set(DM_BUNDLE_SCRIPT_ARGS_TEMP
        ${DM_BUNDLE_SCRIPT_ARGS}
    )

    generate_provisioning_bundle(
        "cm_provisioning${BUNDLE_SUFFIX}" # bundle type
        ${CMAKE_CURRENT_SOURCE_DIR}/../../scripts/create_cm_provisioning_bundle.py # script
        cm_provisioning_code # cmake executable target
        "${RSE_CM_BLOB_VERSION}" # blob version
        "CM" # valid LCS states
        "${RSE_SYMMETRIC_PROVISIONING}" # symmetric provisioning enabled
        "${RSE_PROVISIONING_CM_SIGNATURE_CONFIG}" # signature config
        "${RSE_CM_PROVISIONING_SIGNING_KEY}" # signature key (if asymmetric)
        ${CMAKE_BINARY_DIR}/bin/keys/kprov_cm.bin # encryption key
        "" # PK not in ROM configuration (not for CM)
        "" # CM ROTPK index if PK not in ROM == CM_ROTPK (not for CM)
        "${RSE_PROVISIONING_CM_ENCRYPT_CODE_DATA}" # encrypt code and data
        ON # encrypt secret values
        ON # sp mode required
        "${CM_BUNDLE_SCRIPT_ARGS_TEMP}" # OTP values args
        "${CM_BUNDLE_SCRIPT_DEPS}" # script specific CMake dependencies
    )

    generate_provisioning_bundle(
        "dm_provisioning${BUNDLE_SUFFIX}" # bundle type
        ${CMAKE_CURRENT_SOURCE_DIR}/../../scripts/create_dm_provisioning_bundle.py # script
        dm_provisioning_code # cmake executable target
        "${RSE_DM_BLOB_VERSION}" # blob version
        "DM" # valid LCS states
        "${RSE_SYMMETRIC_PROVISIONING}" # symmetric provisioning enabled
        "${MAIN_DM_BUNDLE_SIGNATURE_CONFIG}" # signature config
        "${RSE_CM_PROVISIONING_SIGNING_KEY}" # signature key (if asymmetric)
        ${CMAKE_BINARY_DIR}/bin/keys/kprov_dm.bin # encryption key
        "${MAIN_DM_BUNDLE_NOT_IN_ROM_SIGNATURE_CONFIG}" # PK not in ROM configuration
        "${RSE_PROVISIONING_DM_SIGN_KEY_CM_ROTPK_IDX}" # CM ROTPK index if PK not in ROM == CM_ROTPK
        "${RSE_PROVISIONING_DM_ENCRYPT_CODE_DATA}" # encrypt code and data
        ON # encrypt secret values
        ON # sp mode required
        "${DM_BUNDLE_SCRIPT_ARGS_TEMP}" # OTP values args
        "" # No additional dependencies
    )

    generate_provisioning_bundle(
        "combined_provisioning${BUNDLE_SUFFIX}" # bundle type
        ${CMAKE_CURRENT_SOURCE_DIR}/../../scripts/create_combined_provisioning_bundle.py # script
        combined_provisioning_code # cmake executable target
        "${RSE_CM_BLOB_VERSION}" # blob version
        "CM;DM" # valid LCS states
        "${RSE_SYMMETRIC_PROVISIONING}" # symmetric provisioning enabled
        "${RSE_PROVISIONING_DM_SIGNATURE_CONFIG}" # signature config
        "${RSE_CM_PROVISIONING_SIGNING_KEY}" # signature key (if asymmetric)
        ${CMAKE_BINARY_DIR}/bin/keys/kprov_cm.bin # encryption key
        "CM_ROTPK" # PK not in ROM configuration
        "${RSE_PROVISIONING_DM_SIGN_KEY_CM_ROTPK_IDX}" # CM ROTPK index if PK not in ROM == CM_ROTPK
        "${RSE_PROVISIONING_CM_ENCRYPT_CODE_DATA}" # encrypt code and data
        ON # encrypt secret values
        ON # sp mode required
        "${CM_BUNDLE_SCRIPT_ARGS_TEMP};${DM_BUNDLE_SCRIPT_ARGS_TEMP}" # OTP values args
        "${CM_BUNDLE_SCRIPT_DEPS}" # script specific CMake dependencies
    )
endforeach()

if (RSE_DM_CHAINED_PROVISIONING)
    generate_provisioning_bundle(
        dm_chained_provisioning # bundle type
        ${CMAKE_CURRENT_SOURCE_DIR}/../../scripts/create_dm_chained_provisioning_bundle.py # script
        dm_chained_provisioning_code # cmake executable target
        "${RSE_DM_BLOB_VERSION}" # blob version
        "DM" # valid LCS states
        "${RSE_SYMMETRIC_PROVISIONING}" # symmetric provisioning enabled
        "${RSE_PROVISIONING_DM_SIGNATURE_CONFIG}" # signature config
        "${RSE_CM_PROVISIONING_SIGNING_KEY}" # signature key (if asymmetric)
        ${CMAKE_BINARY_DIR}/bin/keys/kprov_dm.bin # encryption key
        "CM_ROTPK" # PK not in ROM configuration
        "${RSE_PROVISIONING_DM_SIGN_KEY_CM_ROTPK_IDX}" # CM ROTPK index if PK not in ROM == CM_ROTPK
        "${RSE_PROVISIONING_DM_ENCRYPT_CODE_DATA}" # encrypt code and data
        OFF  # No secret values in chained blob to encrypt
        ON # sp mode required
        "" # No provisioning values
        "" # No additional dependencies
    )
endif()

if (RSE_NON_ENDORSED_DM_PROVISIONING OR RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING)
    set(VALID_LCS_STATES)
    list(APPEND VALID_LCS_STATES SE)
    if (RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING)
        list(APPEND VALID_LCS_STATES DM)
    endif()

    # In SE LCS or in DM LCS when performing endorsement cert provisioning we do not need to be in secure provisioning
    generate_provisioning_bundle(
        plain_data_handler_provisioning # bundle type
        ${CMAKE_CURRENT_SOURCE_DIR}/../../scripts/create_plain_data_handler_provisioning_bundle.py # script
        plain_data_handler_provisioning_code # cmake executable target
        "${RSE_CM_BLOB_VERSION}" # blob version
        "${VALID_LCS_STATES}" # valid LCS states
        OFF # symmetric provisioning enabled
        "ROTPK_NOT_IN_ROM" # signature config
        "${RSE_CM_PROVISIONING_SIGNING_KEY}" # signature key (if asymmetric)
        ${CMAKE_BINARY_DIR}/bin/keys/kprov_dm.bin # encryption key
        "CM_ROTPK" # PK not in ROM configuration
        "${RSE_PROVISIONING_DM_SIGN_KEY_CM_ROTPK_IDX}" # CM ROTPK index if PK not in ROM == CM_ROTPK
        OFF # encrypt code and data
        OFF # sp mode required
        OFF # No secret values in blob to ecrypt
        "" # No provisioning values
        "" # No additional dependencies
    )
endif()

set(TP_MODE_BUNDLE_FILE_NAME
    ${CMAKE_BINARY_DIR}/bin/provisioning/tp_mode_provisioning_message.bin)

add_custom_target(tp_mode_provisioning_message
    ALL
    SOURCES ${TP_MODE_BUNDLE_FILE_NAME}
)

set(TP_MODE_BUNDLE_DEPENDENCIES
    ${CMAKE_CURRENT_SOURCE_DIR}/../../scripts/create_tp_mode_provisioning_bundle.py
    provisioning_tooling_message_config
    ${CMAKE_CURRENT_BINARY_DIR}/config/message_config.pickle
    tp_mode_provisioning_code
    ${CMAKE_CURRENT_BINARY_DIR}/bin/tp_mode_provisioning_code.axf
    ${CMAKE_BINARY_DIR}/bin/keys/kprov_cm.bin
)

if (RSE_SYMMETRIC_PROVISIONING)
    set(TP_MODE_BUNDLE_SCRIPT_ARGS
        --sign_and_encrypt_key=${CMAKE_BINARY_DIR}/bin/keys/kprov_cm.bin
        --sign_and_encrypt_alg=${RSE_PROVISIONING_SIGN_ALG}
    )
else()
    list(APPEND TP_MODE_BUNDLE_DEPENDENCIES ${RSE_CM_PROVISIONING_SIGNING_KEY})
    set(TP_MODE_BUNDLE_SCRIPT_ARGS
        --sign_key=${RSE_CM_PROVISIONING_SIGNING_KEY}
        --sign_alg=${RSE_PROVISIONING_SIGN_ALG}
        --sign_hash_alg=${RSE_PROVISIONING_HASH_ALG}
        --encrypt_key=${CMAKE_BINARY_DIR}/bin/keys/kprov_cm.bin
        --encrypt_alg=${RSE_PROVISIONING_ENCRYPTION_ALG}
    )
endif()

add_custom_command(OUTPUT ${TP_MODE_BUNDLE_FILE_NAME}
    DEPENDS ${TP_MODE_BUNDLE_DEPENDENCIES}
    COMMAND ${CMAKE_COMMAND} -E env PYTHONPATH=${CMAKE_SOURCE_DIR}/tools/modules
        ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/../../scripts/create_tp_mode_provisioning_bundle.py
        --provisioning_message_config=${CMAKE_CURRENT_BINARY_DIR}/config/message_config.pickle
        --provisioning_code_elf=${CMAKE_CURRENT_BINARY_DIR}/bin/tp_mode_provisioning_code.axf
        --bundle_output_file ${TP_MODE_BUNDLE_FILE_NAME}
        --tp_mode=RSE_PROVISIONING_AUTH_MSG_REQUIRES_TP_MODE_${RSE_TP_MODE}
        --sp_mode RSE_PROVISIONING_AUTH_MSG_REQUIRES_SP_MODE_DISABLED
        --valid_lcs=RSE_PROVISIONING_AUTH_MSG_VALID_IN_CM_LCS
        --version=${RSE_TP_MODE_BLOB_VERSION}
        --signature_config=RSE_PROVISIONING_AUTH_MSG_SIGNATURE_${RSE_PROVISIONING_CM_SIGNATURE_CONFIG}
        --encrypt_code_and_data=RSE_PROVISIONING_AUTH_MSG_CODE_DATA_DECRYPTION_NONE
        --encrypt_secret_values=RSE_PROVISIONING_AUTH_MSG_SECRET_VALUES_DECRYPTION_BY_MESSAGE
        ${TP_MODE_BUNDLE_SCRIPT_ARGS}
)
