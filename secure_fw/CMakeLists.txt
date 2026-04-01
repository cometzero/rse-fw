#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# Copyright (c) 2021-2024 Cypress Semiconductor Corporation (an Infineon
# company) or an affiliate of Cypress Semiconductor Corporation. All rights
# reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

cmake_minimum_required(VERSION 3.21)

add_executable(tfm_s)
add_library(secure_fw INTERFACE)

add_subdirectory(spm)
add_subdirectory(partitions)

target_include_directories(tfm_config
    INTERFACE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/partitions/crypto>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/partitions/firmware_update>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/partitions/initial_attestation>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/partitions/internal_trusted_storage>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/partitions/platform>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/partitions/protected_storage>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/spm/include>
        $<BUILD_INTERFACE:${CMAKE_BINARY_DIR}/generated/interface/include>
)

target_compile_definitions(tfm_config
    INTERFACE
        $<$<STREQUAL:${PS_CRYPTO_AEAD_ALG},PSA_ALG_GCM>:PS_CRYPTO_AEAD_ALG_GCM>
        $<$<STREQUAL:${PS_CRYPTO_AEAD_ALG},PSA_ALG_CCM>:PS_CRYPTO_AEAD_ALG_CCM>
        $<$<AND:$<BOOL:${INTERNAL_FLASH_AVAILABLE}>,$<BOOL:${PS_ENCRYPTION}>>:PS_ENCRYPTION>
        $<$<AND:$<BOOL:${INTERNAL_FLASH_AVAILABLE}>,$<BOOL:${PS_ROLLBACK_PROTECTION}>>:PS_ROLLBACK_PROTECTION=1>
        $<$<AND:$<BOOL:${INTERNAL_FLASH_AVAILABLE}>,$<NOT:$<BOOL:${PS_ROLLBACK_PROTECTION}>>>:PS_ROLLBACK_PROTECTION=0>
        $<$<BOOL:${PS_SUPPORT_FORMAT_TRANSITION}>:PS_SUPPORT_FORMAT_TRANSITION>
        $<$<BOOL:${PLATFORM_RAM_FS}>:ITS_RAM_FS=1>
        $<$<BOOL:${PLATFORM_RAM_FS}>:PS_RAM_FS=1>
        PS_AES_KEY_USAGE_LIMIT=${PS_AES_KEY_USAGE_LIMIT}
        $<$<STREQUAL:${PS_CRYPTO_KEY_DERIVATION_ALG},PSA_ALG_HKDF>:PS_CRYPTO_KEY_DERIVATION_ALG_HKDF>
        $<$<STREQUAL:${PS_CRYPTO_KEY_DERIVATION_ALG},PSA_ALG_SP800_108_COUNTER_CMAC>:PS_CRYPTO_KEY_DERIVATION_ALG_CMAC>
        $<$<BOOL:${INTERNAL_FLASH_AVAILABLE}>:INTERNAL_FLASH_AVAILABLE>
)

target_include_directories(secure_fw
    INTERFACE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/partitions>
)

target_link_libraries(secure_fw
    INTERFACE
        tfm_spm
        tfm_partitions
)

target_link_libraries(tfm_s
    PRIVATE
        secure_fw
        platform_s
        psa_interface
        tfm_sprt
)

set_target_properties(tfm_s
    PROPERTIES
        SUFFIX ".axf"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
        ADDITIONAL_CLEAN_FILES "${CMAKE_BINARY_DIR}/generated;${CMAKE_BINARY_DIR}/bin/tfm_s.map"
)

target_compile_options(tfm_s
    PUBLIC
        ${COMPILER_CP_FLAG}
)

target_link_options(tfm_s
    PRIVATE
        $<$<C_COMPILER_ID:GNU,Clang>:LINKER:-Map=${CMAKE_BINARY_DIR}/bin/tfm_s.map -Wl,--undefined=_exit>
        $<$<C_COMPILER_ID:ARMClang>:--map>
        $<$<C_COMPILER_ID:IAR>:--map\;${CMAKE_BINARY_DIR}/bin/tfm_s.map>
    PUBLIC
        ${LINKER_CP_OPTION}
)

add_convert_to_bin_target(tfm_s)

############################ Secure API ########################################

set_source_files_properties(
    ${CMAKE_SOURCE_DIR}/secure_fw/spm/core/psa_interface_svc.c
    ${CMAKE_SOURCE_DIR}/secure_fw/spm/core/psa_interface_thread_fn_call.c
    ${CMAKE_SOURCE_DIR}/secure_fw/spm/core/psa_interface_sfn.c
    PROPERTIES
    COMPILE_FLAGS $<$<C_COMPILER_ID:GNU>:-Wno-unused-parameter>
    COMPILE_FLAGS $<$<C_COMPILER_ID:ARMClang>:-Wno-unused-parameter>
    COMPILE_FLAGS $<$<C_COMPILER_ID:Clang>:-Wno-unused-parameter>
)

target_sources(tfm_sprt
    PRIVATE
        $<$<BOOL:$<VERSION_GREATER:${TFM_ISOLATION_LEVEL},1>>:${CMAKE_SOURCE_DIR}/secure_fw/spm/core/psa_interface_svc.c>
        $<$<BOOL:${CONFIG_TFM_SPM_BACKEND_IPC}>:${CMAKE_SOURCE_DIR}/secure_fw/spm/core/psa_interface_thread_fn_call.c>
        $<$<BOOL:${CONFIG_TFM_SPM_BACKEND_SFN}>:${CMAKE_SOURCE_DIR}/secure_fw/spm/core/psa_interface_sfn.c>
)

############################# Secure veneers ###################################

if(CONFIG_TFM_USE_TRUSTZONE)
    add_library(tfm_s_veneers STATIC)

    target_sources(tfm_s_veneers
        PRIVATE
            ${CMAKE_CURRENT_BINARY_DIR}/s_veneers.o
    )

    # Since s_veneers.o doesn't exist when this is evaluated by cmake we need to
    # explicitly specify what language it will use.
    set_target_properties(tfm_s_veneers
        PROPERTIES
            LINKER_LANGUAGE C
    )

    # Pretend we have a command to generate the veneers, when in reality all
    # that's needed is the dependency on tfm_s. This is required for the ninja
    # build system
    add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/s_veneers.o
        COMMAND
        DEPENDS tfm_s
    )

    target_link_options(tfm_s
        PRIVATE
            ${LINKER_VENEER_OUTPUT_FLAG}${CMAKE_CURRENT_BINARY_DIR}/s_veneers.o
    )
endif()

target_link_libraries(tfm_s PRIVATE tfm_s_build_flags)

############################### CODE SHARING ###################################
if (TFM_CODE_SHARING)
    target_link_shared_code(tfm_s
        bl2
    )

    # mbedtls is build outside of tree, so we have to use the _from_dependency
    # version of this function to attach the custom_command to the tfm_s target.
    # It's also picky about stripping the symbols, so we just make them weak
    # instead.
    target_weaken_symbols_from_dependency(tfm_s crypto_service_tfpsacrypto
        mbedtls_asn1*
        mbedtls_mpi*
        mbedtls_platform*
        mbedtls_rsa*

        #This group is only relevant if BL2 image encryption is on
        mbedtls_md*

        #This group has two functions that cause runtime errors when shared, so the
        #error-free ones are listed piece by piece
        mbedtls_internal_sha256*
        mbedtls_sha256_free
        mbedtls_sha256_init
        mbedtls_sha256_finish
        mbedtls_sha256_starts

        #Symbols necessary to make sharing additional functions possible
        mbedtls_calloc*
        mbedtls_free*

        #Miscellaneous functions
        mbedtls_exit*
        memset_func*
    )

endif()

############################### IMAGE SIGNING ##################################

if (PLATFORM_DEFAULT_IMAGE_SIGNING)
    find_package(Python3)
    if(MCUBOOT_GENERATE_SIGNING_KEYPAIR)
        string(REGEX MATCH "[0-9]*$" SIG_LEN ${MCUBOOT_SIGNATURE_TYPE})
        string(REGEX MATCH "^[A-Z]*" SIG_TYPE ${MCUBOOT_SIGNATURE_TYPE})
        add_custom_target(generated_private_key
            SOURCES
                generated_private_key_s.pem
                generated_private_key_ns.pem
        )

        # The imgtool.py has different name styles for the keys
        # so we have to use that.
        if(${SIG_TYPE} STREQUAL RSA)
            set(MCUBOOT_KEY_TYPE_NAME rsa-${SIG_LEN})
        elseif(${SIG_TYPE} STREQUAL EC)
            set(MCUBOOT_KEY_TYPE_NAME ecdsa-p${SIG_LEN})
        endif()

        add_custom_command(OUTPUT generated_private_key_s.pem
            COMMAND ${Python3_EXECUTABLE} ${MCUBOOT_PATH}/scripts/imgtool.py
                keygen
                -k generated_private_key_s.pem
                -t ${MCUBOOT_KEY_TYPE_NAME}
            COMMAND ${CMAKE_COMMAND} -E copy generated_private_key_s.pem $<TARGET_FILE_DIR:tfm_s>
        )
        add_custom_command(OUTPUT generated_private_key_ns.pem
            COMMAND ${Python3_EXECUTABLE} ${MCUBOOT_PATH}/scripts/imgtool.py
                keygen
                -k generated_private_key_ns.pem
                -t ${MCUBOOT_KEY_TYPE_NAME}
            COMMAND ${CMAKE_COMMAND} -E copy generated_private_key_ns.pem $<TARGET_FILE_DIR:tfm_s>
        )
        set(MCUBOOT_KEY_S $<TARGET_FILE_DIR:tfm_s>/generated_private_key_s.pem CACHE FILEPATH "" FORCE)
        set(MCUBOOT_KEY_NS $<TARGET_FILE_DIR:tfm_s>/generated_private_key_ns.pem CACHE FILEPATH "" FORCE)
    endif()

    add_custom_target(public_key ALL
        SOURCES
            image_s_signing_public_key.pem
            image_ns_signing_public_key.pem
    )
    add_custom_command(OUTPUT image_s_signing_public_key.pem
        # If MCUBOOT_GENERATE_SIGNING_KEYPAIR=ON then the command should depend on that
        # to make sure that the key is generated and copied to the MCUBOOT_KEY_S path.
        DEPENDS $<IF:$<BOOL:${MCUBOOT_GENERATE_SIGNING_KEYPAIR}>,generated_private_key,>
        COMMAND ${Python3_EXECUTABLE} ${MCUBOOT_PATH}/scripts/imgtool.py
            getpub
            -k ${MCUBOOT_KEY_S}
            -e pem
            -o image_s_signing_public_key.pem
        COMMAND ${CMAKE_COMMAND} -E copy image_s_signing_public_key.pem $<TARGET_FILE_DIR:tfm_s>
    )
    add_custom_command(OUTPUT image_ns_signing_public_key.pem
        # If MCUBOOT_GENERATE_SIGNING_KEYPAIR=ON then the command should depend on that
        # to make sure that the key is generated and copied to the MCUBOOT_KEY_NS path.
        DEPENDS $<IF:$<BOOL:${MCUBOOT_GENERATE_SIGNING_KEYPAIR}>,generated_private_key,>
        COMMAND ${Python3_EXECUTABLE} ${MCUBOOT_PATH}/scripts/imgtool.py
            getpub
            -k ${MCUBOOT_KEY_NS}
            -e pem
            -o image_ns_signing_public_key.pem
        COMMAND ${CMAKE_COMMAND} -E copy image_ns_signing_public_key.pem $<TARGET_FILE_DIR:tfm_s>
    )

    set(IMAGE_TYPE "S_IMAGE")
    set(FLASH_AREA_NUM ${MCUBOOT_S_IMAGE_FLASH_AREA_NUM})
    if (MCUBOOT_IMAGE_NUMBER GREATER 1)
        configure_file(signing_layout.c.in signing_layout_s.c @ONLY)
        add_library(signing_layout_s OBJECT ${CMAKE_CURRENT_BINARY_DIR}/signing_layout_s.c)
    else()
        # Imgtool script requires the s_ns sufix. Since only one sigining layout is
        # used in this mode the signing_layout_s target's source file is renamed.
        configure_file(signing_layout.c.in signing_layout_s_ns.c @ONLY)
        add_library(signing_layout_s OBJECT ${CMAKE_CURRENT_BINARY_DIR}/signing_layout_s_ns.c)
    endif()

    target_compile_options(signing_layout_s
        PRIVATE
            $<$<C_COMPILER_ID:GNU>:-E\;-xc>
            $<$<C_COMPILER_ID:ARMClang>:-E\;-xc>
            $<$<C_COMPILER_ID:IAR>:--preprocess=ns\;$<TARGET_OBJECTS:signing_layout_s>>
            $<$<C_COMPILER_ID:Clang>:-E\;-xc>
    )
    target_compile_definitions(signing_layout_s
        PRIVATE
            $<$<BOOL:${BL2}>:BL2>
            $<$<BOOL:${MCUBOOT_IMAGE_NUMBER}>:MCUBOOT_IMAGE_NUMBER=${MCUBOOT_IMAGE_NUMBER}>
            $<$<STREQUAL:${MCUBOOT_UPGRADE_STRATEGY},DIRECT_XIP>:IMAGE_ROM_FIXED>
    )
    target_link_libraries(signing_layout_s
        PRIVATE
            # Needed for region_defs.h
            platform_s
    )

    get_target_property(bin_dir tfm_s RUNTIME_OUTPUT_DIRECTORY)

    if (BL2)
        set(wrapper_args
            --layout $<TARGET_OBJECTS:signing_layout_s>
            -k ${MCUBOOT_KEY_S}
            --public-key-format $<IF:$<BOOL:${MCUBOOT_HW_KEY}>,full,hash>
            --align ${MCUBOOT_ALIGN_VAL}
            --pad
            --pad-header
            -H ${BL2_HEADER_SIZE}
            -L ${MCUBOOT_ENC_KEY_LEN}
            -d \"\(1,${MCUBOOT_NS_IMAGE_MIN_VER}\)\"
            $<$<STREQUAL:${MCUBOOT_UPGRADE_STRATEGY},OVERWRITE_ONLY>:--overwrite-only>
            $<$<BOOL:${MCUBOOT_CONFIRM_IMAGE}>:--confirm>
            $<$<BOOL:${MCUBOOT_ENC_IMAGES}>:-E${MCUBOOT_KEY_ENC}>
            $<$<BOOL:${MCUBOOT_MEASURED_BOOT}>:--measured-boot-record>
            $<TARGET_FILE_DIR:tfm_s>/tfm_s.bin
        )

        if(MCUBOOT_IMAGE_BINDING)
            list(APPEND wrapper_args
                --extra-tlv ${TLV_METADATA}
                --extra-tlv ${TLV_BINDING_TAG}
            )
        endif()

        if(MCUBOOT_BUILTIN_KEY)
            set(wrapper_args ${wrapper_args} --psa-key-ids ${TFM_S_KEY_ID})
            if(MCUBOOT_IMAGE_MULTI_SIG_SUPPORT AND PLATFORM_DEFAULT_ROTPK)
                set(wrapper_args ${wrapper_args} --psa-key-ids ${TFM_NS_KEY_ID})
            endif()
        endif()

        if(MCUBOOT_IMAGE_MULTI_SIG_SUPPORT)
            set(wrapper_args ${wrapper_args} -k ${MCUBOOT_KEY_NS})
        endif()

        set(wrapper_depends
            DEPENDS ${bin_dir}/tfm_s.bin tfm_s_bin signing_layout_s
            DEPENDS $<IF:$<BOOL:${MCUBOOT_GENERATE_SIGNING_KEYPAIR}>,generated_private_key,>
            DEPENDS $<$<BOOL:${MCUBOOT_ENC_IMAGES}>:${MCUBOOT_KEY_ENC_NS}>
            WORKING_DIRECTORY ${MCUBOOT_PATH}/scripts
        )

        add_custom_target(tfm_s_signed_bin
            SOURCES tfm_s_signed.bin
        )

        add_custom_command(OUTPUT tfm_s_signed.bin
            OUTPUT ${bin_dir}/tfm_s_signed.bin
            ${wrapper_depends}

            #Sign secure binary image with provided secret key
            COMMAND  mcuboot_imagesign_wrapper ${wrapper_args}
                                               ${CMAKE_CURRENT_BINARY_DIR}/tfm_s_signed.bin
                                               -v ${MCUBOOT_IMAGE_VERSION_S}
                                               -s ${MCUBOOT_SECURITY_COUNTER_S}
            COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_CURRENT_BINARY_DIR}/tfm_s_signed.bin ${bin_dir}
        )

        if(TFM_GENERATE_CORIM_REFERENCE_VALUES)
            add_custom_target(tfm_s_hash_bin
                ALL
                SOURCES tfm_s_hash.bin
            )

            add_custom_command(OUTPUT tfm_s_hash.bin
                OUTPUT ${bin_dir}/tfm_s_hash.bin
                OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/signed_s_data.yaml
                DEPENDS ${bin_dir}/tfm_s_signed.bin tfm_s_signed_bin
                COMMAND ${Python3_EXECUTABLE} ${MCUBOOT_PATH}/scripts/imgtool.py dumpinfo
                    -s
                    -o ${CMAKE_CURRENT_BINARY_DIR}/signed_s_data.yaml
                    ${bin_dir}/tfm_s_signed.bin
                COMMAND mcuboot_create_image_measurement_hash
                    --input_file ${CMAKE_CURRENT_BINARY_DIR}/signed_s_data.yaml
                    --hash_output_file ${CMAKE_CURRENT_BINARY_DIR}/tfm_s_hash.bin
                COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_CURRENT_BINARY_DIR}/tfm_s_hash.bin ${bin_dir}
            )
        endif()

        if (CONFIG_TFM_FWU_GEN_TEST_IMAGES)
            add_custom_target(${CONFIG_TFM_FWU_TEST_IMAGE_PREFIX}_tfm_s_signed_bin
                SOURCES ${CONFIG_TFM_FWU_TEST_IMAGE_PREFIX}_tfm_s_signed.bin
            )

            string(REGEX MATCH "^([0-9]+)\\.([0-9]+)(\\.[0-9]+)?(\\+.*)?$" _
                   "${MCUBOOT_IMAGE_VERSION_S}")
            math(EXPR _NEW_MINOR "${CMAKE_MATCH_2} + 1")
            set(FAKE_NEW_TFM_S_IMAGE_VERSION
                "${CMAKE_MATCH_1}.${_NEW_MINOR}${CMAKE_MATCH_3}${CMAKE_MATCH_4}")

            if (CONFIG_TFM_FWU_INC_TEST_SEC_CNT)
                math(EXPR FAKE_TFM_S_SECURITY_COUNTER "${MCUBOOT_SECURITY_COUNTER_S} + 1")
            else()
                set(FAKE_TFM_S_SECURITY_COUNTER ${MCUBOOT_SECURITY_COUNTER_S})
            endif()

            add_custom_command(OUTPUT ${CONFIG_TFM_FWU_TEST_IMAGE_PREFIX}_tfm_s_signed.bin
                OUTPUT ${bin_dir}/${CONFIG_TFM_FWU_TEST_IMAGE_PREFIX}_tfm_s_signed.bin
                ${wrapper_depends}

                #Sign secure binary image with provided secret key
                COMMAND  mcuboot_imagesign_wrapper ${wrapper_args}
                                                   ${CMAKE_CURRENT_BINARY_DIR}/${CONFIG_TFM_FWU_TEST_IMAGE_PREFIX}_tfm_s_signed.bin
                                                   -v ${FAKE_NEW_TFM_S_IMAGE_VERSION}
                                                   -s ${FAKE_TFM_S_SECURITY_COUNTER}
                COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_CURRENT_BINARY_DIR}/${CONFIG_TFM_FWU_TEST_IMAGE_PREFIX}_tfm_s_signed.bin
                                                 ${bin_dir}
            )
        endif()
    endif()

    set(IMAGE_TYPE "NS_IMAGE")
    set(FLASH_AREA_NUM ${MCUBOOT_NS_IMAGE_FLASH_AREA_NUM})
    configure_file(signing_layout.c.in signing_layout_ns.c @ONLY)

    add_library(signing_layout_ns OBJECT ${CMAKE_CURRENT_BINARY_DIR}/signing_layout_ns.c)
    target_compile_options(signing_layout_ns
        PRIVATE
            $<$<C_COMPILER_ID:GNU>:-E\;-xc>
            $<$<C_COMPILER_ID:ARMClang>:-E\;-xc>
            $<$<C_COMPILER_ID:IAR>:--preprocess=ns\;$<TARGET_OBJECTS:signing_layout_ns>>
            $<$<C_COMPILER_ID:Clang>:-E\;-xc>
    )
    target_compile_definitions(signing_layout_ns
        PRIVATE
            $<$<BOOL:${BL2}>:BL2>
            $<$<BOOL:${MCUBOOT_IMAGE_NUMBER}>:MCUBOOT_IMAGE_NUMBER=${MCUBOOT_IMAGE_NUMBER}>
            $<$<STREQUAL:${MCUBOOT_UPGRADE_STRATEGY},DIRECT_XIP>:IMAGE_ROM_FIXED>
    )
    target_link_libraries(signing_layout_ns
        PRIVATE
            # Needed for region_defs.h
            platform_s
    )

    if (BL2)
        add_custom_target(signed_images
            ALL
            DEPENDS tfm_s_signed_bin
        )

        if (CONFIG_TFM_FWU_GEN_TEST_IMAGES)
            add_dependencies(signed_images ${CONFIG_TFM_FWU_TEST_IMAGE_PREFIX}_tfm_s_signed_bin)
        endif()

        add_convert_to_offset_hex_target(tfm_s_signed
            INPUT_FILE          ${bin_dir}/tfm_s_signed.bin
            OFFSET_MACRO_NAME   S_CODE_START
            INCLUDE_BL2_HEADER  TRUE
            MIRROR_FILE         $<TARGET_PROPERTY:tfm_s,LINK_DEPENDS>
            OUTPUT_FILE         ${bin_dir}/tfm_s_signed.hex
        )
    endif()
endif()
