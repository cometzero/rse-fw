#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

find_package(Python3)

set(CMAKE_BUILD_TYPE ${BL1_MAIN_BUILD_TYPE})

add_subdirectory(lib)
add_subdirectory(shared_lib)

add_executable(bl1_main)

set_target_properties(bl1_main
    PROPERTIES
        SUFFIX ".axf"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

set(BL1_MAIN_COMMON_SOURCES
    bl1_image_boot_keys.c
    main.c
    $<$<BOOL:${TFM_BL1_MAIN_IMAGE_BINDING}>:bl1_main_image_binding.c>
    $<$<BOOL:${CONFIG_GNU_SYSCALL_STUB_ENABLED}>:${CMAKE_SOURCE_DIR}/platform/ext/common/syscalls_stub.c>
    ${CMAKE_SOURCE_DIR}/secure_fw/partitions/lib/runtime/crt_memcmp.c
    ${CMAKE_SOURCE_DIR}/secure_fw/shared/crt_memset.c
    ${CMAKE_SOURCE_DIR}/secure_fw/shared/crt_memcpy.c
    $<$<C_COMPILER_ID:GNU,Clang>:${CMAKE_SOURCE_DIR}/secure_fw/partitions/lib/runtime/crt_start.c>
)

set(BL1_MAIN_COMMON_LINK_LIBS
    bl1_main_image_lib
    bl1_main_shared_lib
    $<$<BOOL:${RSE_ROM_BL1_LOGGING}>:tfm_log>
    $<$<BOOL:${RSE_ROM_BL1_LOGGING}>:tfm_vprintf>
    $<$<NOT:$<BOOL:${RSE_ROM_BL1_LOGGING}>>:tfm_log_headers>
    bl1_build_flags
    $<$<TARGET_EXISTS:bl1_cc3xx>:bl1_cc3xx>
)

set(BL1_MAIN_COMMON_COMPILE_DEFS
    BL1_MAIN
    $<$<BOOL:${TEST_BL1_MAIN}>:TEST_BL1_MAIN>
    $<$<BOOL:${RSE_BL1_FAULT_LOG}>:RSE_BL1_FAULT_LOG>
    $<$<BOOL:${TFM_BL1_MEMORY_MAPPED_FLASH}>:TFM_BL1_MEMORY_MAPPED_FLASH>
    TFM_BL1_MAIN_VERSION_MAJOR=${TFM_BL1_MAIN_VERSION_MAJOR}
    TFM_BL1_MAIN_VERSION_MINOR=${TFM_BL1_MAIN_VERSION_MINOR}
    TFM_BL1_MAIN_PATCH_VERSION=${TFM_BL1_MAIN_PATCH_VERSION}
    $<$<BOOL:${TFM_BL1_MAIN_ENABLE_LMS}>:TFM_BL1_MAIN_ENABLE_LMS>
    $<$<BOOL:${TFM_BL1_MAIN_ENABLE_ECDSA}>:TFM_BL1_MAIN_ENABLE_ECDSA>
    $<$<BOOL:${TFM_BL1_MAIN_ENABLE_MLDSA}>:TFM_BL1_MAIN_ENABLE_MLDSA>
    $<$<AND:$<BOOL:${CONFIG_TFM_BOOT_STORE_MEASUREMENTS}>,$<NOT:$<BOOL:${CONFIG_TFM_BOOT_STORE_ENCODED_MEASUREMENTS}>>>:TFM_MEASURED_BOOT_API>
    $<$<BOOL:${RSE_ENABLE_ROM_SELF_TESTS}>:RSE_ENABLE_ROM_SELF_TESTS>
)

function(rse_setup_bl1_main_target target_name platform_lib map_file)
    target_link_options(${target_name}
        PRIVATE
            $<$<C_COMPILER_ID:GNU>:-Wl,-Map=${map_file}>
            $<$<C_COMPILER_ID:ARMClang>:--map>
            $<$<C_COMPILER_ID:IAR>:--map\;${map_file}>
            $<$<C_COMPILER_ID:Clang>:-Wl,-Map=${map_file}>
        PUBLIC
            ${BL1_LINKER_CP_OPTION}
    )

    target_compile_options(${target_name}
        PUBLIC
            ${BL1_COMPILER_CP_FLAG}
    )

    target_sources(${target_name}
        PRIVATE
            ${BL1_MAIN_COMMON_SOURCES}
    )

    target_link_libraries(${target_name}
        PRIVATE
            ${BL1_MAIN_COMMON_LINK_LIBS}
            ${platform_lib}
    )

    target_include_directories(${target_name}
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
            ${PLATFORM_DIR}/ext/target/arm/rse/common/bl1
            ${PLATFORM_DIR}/ext/target/arm/rse/common/bl1/cc3xx
            ${TFM_EXTRAS_REPO_PATH}/partitions/measured_boot/interface/include
    )

    target_compile_definitions(${target_name}
        PRIVATE
            ${BL1_MAIN_COMMON_COMPILE_DEFS}
    )
endfunction()

rse_setup_bl1_main_target(bl1_main platform_bl1_main ${CMAKE_BINARY_DIR}/bin/bl1_main.map)
add_executable(bl1_main_unpatchable)

set_target_properties(bl1_main_unpatchable
    PROPERTIES
        SUFFIX ".axf"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

rse_setup_bl1_main_target(bl1_main_unpatchable platform_bl1_main_unpatchable
    ${CMAKE_BINARY_DIR}/bin/bl1_main_unpatchable.map)

add_convert_to_bin_target(bl1_main)

get_target_property(bin_dir bl1_main RUNTIME_OUTPUT_DIRECTORY)

add_custom_target(bl1_main_hash_bin
    ALL
    SOURCES bl1_main_hash.bin ${bin_dir}/bl1_main_hash.bin
)

add_custom_command(OUTPUT bl1_main_hash.bin
    OUTPUT ${bin_dir}/bl1_main_hash.bin
    DEPENDS ${bin_dir}/bl1_main.bin bl1_main_bin
            ${RSE_SUBPLATFORM_PAL_CONFIG_DIR}/rse_otp_config.h
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/create_bl1_main_hash.py
                    --input_file ${bin_dir}/bl1_main.bin
                    --otp_config_file ${RSE_SUBPLATFORM_PAL_CONFIG_DIR}/rse_otp_config.h
                    --compile_commands_file ${CMAKE_BINARY_DIR}/compile_commands.json
                    --hash_output_file bl1_main_hash.bin
    COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_CURRENT_BINARY_DIR}/bl1_main_hash.bin ${bin_dir}
)

if (BL1_MAIN_SHARED_SYMBOLS_PATH)
    target_share_symbols(bl1_main
        ${BL1_MAIN_SHARED_SYMBOLS_PATH}
    )
endif()

################################################################################

file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/config)

add_custom_target(bl1_main_load_image_config
    ALL
    SOURCES ${CMAKE_CURRENT_BINARY_DIR}/config/bl1_main_load_image_config.pickle
)

add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/config/bl1_main_load_image_config.pickle
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/scripts/modules/bl1_main_load_image_config.py
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/lib/interface/image_layout_bl1_main.h
    DEPENDS ${BL1_MAIN_CONFIG_DIR}/bl1_main_config.h
    COMMAND ${CMAKE_COMMAND} -E env PYTHONPATH=${CMAKE_SOURCE_DIR}/tools/modules
            ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/modules/bl1_main_load_image_config.py
        --bl1_main_load_image_layout_h_file=${CMAKE_CURRENT_SOURCE_DIR}/lib/interface/image_layout_bl1_main.h
        --compile_commands_file=${CMAKE_BINARY_DIR}/compile_commands.json
        --bl1_main_load_image_config_output_file=${CMAKE_CURRENT_BINARY_DIR}/config/bl1_main_load_image_config.pickle
)

foreach(manufacturer "cm" "dm")
    string(TOUPPER "${manufacturer}" MANUFACTURER)
    if(TFM_GENERATE_BL1_MAIN_${MANUFACTURER}_SIGNING_KEY)
        set(GENERATED_BL1_MAIN_SIGNING_KEY_TARGET bl1_generated_${manufacturer}_signing_key)
        set(SIGNING_ALG ${TFM_BL1_MAIN_${MANUFACTURER}_SIGNING_ALG})

        if ("${SIGNING_ALG}" STREQUAL "LMS")
            add_custom_target(${GENERATED_BL1_MAIN_SIGNING_KEY_TARGET}
                SOURCES
                    bl1_generated_rotpk_${manufacturer}.pub
                    bl1_generated_rotpk_${manufacturer}.prv
            )

            add_custom_command(
                OUTPUT
                    bl1_generated_rotpk_${manufacturer}.pub
                    bl1_generated_rotpk_${manufacturer}.prv
                COMMAND hsslms
                    genkey bl1_generated_rotpk_${manufacturer}
                    --levels 1 --lms 10 --lmots 8 --alg sha256 --trunc 32
                COMMAND ${CMAKE_COMMAND} -E echo "Generating BL1 main LMS key command"
                COMMAND ${CMAKE_COMMAND} -E copy
                    bl1_generated_rotpk_${manufacturer}.pub
                    bl1_generated_rotpk_${manufacturer}.prv
                    $<TARGET_FILE_DIR:bl1_main>
            )

            set(TFM_BL1_MAIN_${MANUFACTURER}_SIGNING_KEY_PATH "$<TARGET_FILE_DIR:bl1_main>/bl1_generated_rotpk_${manufacturer}.pub" CACHE FILEPATH "" FORCE)
        else()
            add_custom_target(${GENERATED_BL1_MAIN_SIGNING_KEY_TARGET}
                SOURCES
                    generated-EC-${TFM_BL1_MAIN_ECDSA_CURVE}_${manufacturer}.pem
            )

            add_custom_command(
                OUTPUT generated-EC-${TFM_BL1_MAIN_ECDSA_CURVE}_${manufacturer}.pem
                COMMAND ${CMAKE_COMMAND} -E echo "Generating BL1 main ECDSA key command"
                COMMAND ${Python3_EXECUTABLE} ${MCUBOOT_PATH}/scripts/imgtool.py
                    keygen
                    -k generated-EC-${TFM_BL1_MAIN_ECDSA_CURVE}_${manufacturer}.pem
                    -t ecdsa-$<LOWER_CASE:${TFM_BL1_MAIN_ECDSA_CURVE}>
                COMMAND ${CMAKE_COMMAND} -E copy
                    generated-EC-${TFM_BL1_MAIN_ECDSA_CURVE}_${manufacturer}.pem
                    $<TARGET_FILE_DIR:bl1_main>
            )

            set(TFM_BL1_MAIN_${MANUFACTURER}_SIGNING_KEY_PATH "$<TARGET_FILE_DIR:bl1_main>/generated-EC-${TFM_BL1_MAIN_ECDSA_CURVE}_${manufacturer}.pem" CACHE FILEPATH "" FORCE)
        endif()
    endif()
endforeach()

if (BL2)
    set(BL1_MAIN_SIGNING_TARGET_NAME bl2)
else()
    set(BL1_MAIN_SIGNING_TARGET_NAME tfm_s)
endif()

set(BL1_MAIN_INPUT_BIN ${BL1_MAIN_SIGNING_TARGET_NAME}.bin)
set(BL1_MAIN_OUTPUT_SIGNED_BIN ${BL1_MAIN_SIGNING_TARGET_NAME}_signed.bin)
set(BL1_MAIN_IMAGE_FLAGS 0)

if (RSE_BL1_LOAD_IMAGE_INSECURE)
    set(BL1_MAIN_IMAGE_FLAGS 1)
endif()

get_target_property(bin_dir ${BL1_MAIN_SIGNING_TARGET_NAME} RUNTIME_OUTPUT_DIRECTORY)

add_custom_target(${BL1_MAIN_SIGNING_TARGET_NAME}_signed_bin
    ALL
    SOURCES ${BL1_MAIN_OUTPUT_SIGNED_BIN}
    SOURCES ${bin_dir}/${BL1_MAIN_OUTPUT_SIGNED_BIN}
)

set(BL1_MAIN_OUTPUT_HASH_BIN ${BL1_MAIN_SIGNING_TARGET_NAME}_hash.bin)

add_custom_target(${BL1_MAIN_SIGNING_TARGET_NAME}_hash_bin
    ALL
    SOURCES ${BL1_MAIN_OUTPUT_HASH_BIN}
    SOURCES ${bin_dir}/${BL1_MAIN_OUTPUT_HASH_BIN}
)

add_dependencies(${BL1_MAIN_SIGNING_TARGET_NAME}_hash_bin
    ${BL1_MAIN_SIGNING_TARGET_NAME}_signed_bin
)

set(bl1_main_signing_args
    --bl1_main_load_image_config ${CMAKE_CURRENT_BINARY_DIR}/config/bl1_main_load_image_config.pickle
    --bl1_main_load_image_bin ${bin_dir}/${BL1_MAIN_INPUT_BIN}
    --signer_0:sign_alg ${TFM_BL1_MAIN_CM_SIGNING_ALG}
    --signer_0:sign_key ${TFM_BL1_MAIN_CM_SIGNING_KEY_PATH}
    --signer_0:sign_hash_alg ${TFM_BL1_MAIN_MEASUREMENT_HASH_ALG}
    $<$<EQUAL:${TFM_BL1_MAIN_SIGNER_AMOUNT},2>:--signer_1:sign_alg=${TFM_BL1_MAIN_DM_SIGNING_ALG}>
    $<$<EQUAL:${TFM_BL1_MAIN_SIGNER_AMOUNT},2>:--signer_1:sign_key=${TFM_BL1_MAIN_DM_SIGNING_KEY_PATH}>
    $<$<EQUAL:${TFM_BL1_MAIN_SIGNER_AMOUNT},2>:--signer_1:sign_hash_alg=${TFM_BL1_MAIN_MEASUREMENT_HASH_ALG}>
    $<$<BOOL:${TFM_BL1_MAIN_IMAGE_ENCRYPTION}>:--encrypt_key=${TFM_BL2_ENCRYPTION_KEY_PATH}>
    $<$<BOOL:${TFM_BL1_MAIN_IMAGE_ENCRYPTION}>:--encrypt_alg=AES_CTR>
    $<$<BOOL:${TFM_BL1_MAIN_IMAGE_ENCRYPTION}>:--kdf_alg=sp800-108_cmac>
)

set(bl1_main_signing_depends
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/scripts/create_bl1_main_load_img.py
    DEPENDS bl1_main_load_image_config
    DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/config/bl1_main_load_image_config.pickle
    DEPENDS $<$<BOOL:${TFM_GENERATE_BL1_MAIN_CM_SIGNING_KEY}>:bl1_generated_cm_signing_key>
    DEPENDS $<$<AND:$<EQUAL:${TFM_BL1_MAIN_SIGNER_AMOUNT},2>,$<BOOL:${TFM_GENERATE_BL1_MAIN_DM_SIGNING_KEY}>>:bl1_generated_dm_signing_key>
    DEPENDS ${bin_dir}/${BL1_MAIN_INPUT_BIN} ${BL1_MAIN_SIGNING_TARGET_NAME}_bin
)

add_custom_command(OUTPUT ${BL1_MAIN_OUTPUT_SIGNED_BIN}
    OUTPUT ${bin_dir}/${BL1_MAIN_OUTPUT_SIGNED_BIN}
    ${BL1_MAIN_OUTPUT_HASH_BIN}
    ${bin_dir}/${BL1_MAIN_OUTPUT_HASH_BIN}
    ${bl1_main_signing_depends}
    COMMAND ${CMAKE_COMMAND} -E env PYTHONPATH=${CMAKE_SOURCE_DIR}/tools/modules
            ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/create_bl1_main_load_img.py
                    ${bl1_main_signing_args}
                    --image_output_file ${BL1_MAIN_OUTPUT_SIGNED_BIN}
                    --hash_output_file=${BL1_MAIN_OUTPUT_HASH_BIN}
                    --image_version ${TFM_BL1_IMAGE_VERSION_BL2}
                    --image_security_counter ${TFM_BL1_IMAGE_SECURITY_COUNTER_BL2}
                    --image_flags ${BL1_MAIN_IMAGE_FLAGS}
    COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_CURRENT_BINARY_DIR}/${BL1_MAIN_OUTPUT_SIGNED_BIN} ${bin_dir}
    COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_CURRENT_BINARY_DIR}/${BL1_MAIN_OUTPUT_HASH_BIN} ${bin_dir}
)

if (BL2 AND CONFIG_TFM_FWU_GEN_TEST_IMAGES)
    string(REGEX MATCH "^([0-9]+)\\.([0-9]+)(\\.[0-9]+)?(\\+.*)?$" _
           "${TFM_BL1_IMAGE_VERSION_BL2}")
    math(EXPR _NEW_MINOR "${CMAKE_MATCH_2} + 1")
    set(FAKE_NEW_BL2_IMAGE_VERSION
        "${CMAKE_MATCH_1}.${_NEW_MINOR}${CMAKE_MATCH_3}${CMAKE_MATCH_4}")

    if (CONFIG_TFM_FWU_INC_TEST_SEC_CNT)
        math(EXPR FAKE_BL2_SECURITY_COUNTER "${TFM_BL1_IMAGE_SECURITY_COUNTER_BL2} + 1")
    else()
        set(FAKE_BL2_SECURITY_COUNTER ${TFM_BL1_IMAGE_SECURITY_COUNTER_BL2})
    endif()

    set(BL1_MAIN_TEST_OUTPUT_SIGNED_BIN
        "${CONFIG_TFM_FWU_TEST_IMAGE_PREFIX}_${BL1_MAIN_OUTPUT_SIGNED_BIN}")

    set_property(TARGET ${BL1_MAIN_SIGNING_TARGET_NAME}_signed_bin APPEND PROPERTY
        SOURCES ${bin_dir}/${BL1_MAIN_TEST_OUTPUT_SIGNED_BIN}
    )

    add_custom_command(OUTPUT ${BL1_MAIN_TEST_OUTPUT_SIGNED_BIN}
        OUTPUT ${bin_dir}/${BL1_MAIN_TEST_OUTPUT_SIGNED_BIN}
        ${bl1_main_signing_depends}
        COMMAND ${CMAKE_COMMAND} -E env PYTHONPATH=${CMAKE_SOURCE_DIR}/tools/modules
                ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/create_bl1_main_load_img.py
                        ${bl1_main_signing_args}
                        --image_output_file ${BL1_MAIN_TEST_OUTPUT_SIGNED_BIN}
                        --image_version ${FAKE_NEW_BL2_IMAGE_VERSION}
                        --image_security_counter ${FAKE_BL2_SECURITY_COUNTER}
                        --image_flags ${BL1_MAIN_IMAGE_FLAGS}
        COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_CURRENT_BINARY_DIR}/${BL1_MAIN_TEST_OUTPUT_SIGNED_BIN}
                                         ${bin_dir}
    )
endif()

if (BL2)
    add_convert_to_offset_hex_target(bl2_signed
            INPUT_FILE          ${bin_dir}/bl2_signed.bin
            OFFSET_MACRO_NAME   BL2_IMAGE_LOAD_ADDRESS
            INCLUDE_BL2_HEADER  FALSE
            MIRROR_FILE         $<TARGET_PROPERTY:bl2,LINK_DEPENDS>
            OUTPUT_FILE         ${bin_dir}/bl2_signed.hex
    )
endif()
