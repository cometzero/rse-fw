#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

find_package(Python3)

set(CMAKE_BUILD_TYPE ${BL1_2_BUILD_TYPE})

add_subdirectory(lib)
add_subdirectory(shared_lib)

add_executable(bl1_main)

set_target_properties(bl1_main
    PROPERTIES
        SUFFIX ".axf"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

set(BL1_MAIN_COMMON_SOURCES
    main.c
    $<$<BOOL:${TFM_BL1_2_IMAGE_BINDING}>:bl1_main_image_binding.c>
    $<$<BOOL:${CONFIG_GNU_SYSCALL_STUB_ENABLED}>:${CMAKE_SOURCE_DIR}/platform/ext/common/syscalls_stub.c>
    ${CMAKE_SOURCE_DIR}/secure_fw/partitions/lib/runtime/crt_memcmp.c
    ${CMAKE_SOURCE_DIR}/secure_fw/shared/crt_memset.c
    ${CMAKE_SOURCE_DIR}/secure_fw/shared/crt_memcpy.c
    $<$<C_COMPILER_ID:GNU,Clang>:${CMAKE_SOURCE_DIR}/secure_fw/partitions/lib/runtime/crt_start.c>
)

set(BL1_MAIN_COMMON_LINK_LIBS
    bl1_main_image_lib
    bl1_main_shared_lib
    tfm_log
    tfm_vprintf
    bl1_build_flags
    $<$<TARGET_EXISTS:bl1_cc3xx>:bl1_cc3xx>
)

set(BL1_MAIN_COMMON_COMPILE_DEFS
    BL1_MAIN
    $<$<BOOL:${TEST_BL1_MAIN}>:TEST_BL1_MAIN>
    $<$<BOOL:${RSE_BL1_FAULT_LOG}>:RSE_BL1_FAULT_LOG>
    $<$<BOOL:${TFM_BL1_MEMORY_MAPPED_FLASH}>:TFM_BL1_MEMORY_MAPPED_FLASH>
    $<$<BOOL:${TFM_BL1_2_IMAGE_BINDING}>:RSE_BOOT_KEYS_BINDING>
    $<$<BOOL:${TFM_BL1_2_ENABLE_LMS}>:TFM_BL1_2_ENABLE_LMS>
    $<$<BOOL:${TFM_BL1_2_ENABLE_ECDSA}>:TFM_BL1_2_ENABLE_ECDSA>
    $<$<AND:$<BOOL:${CONFIG_TFM_BOOT_STORE_MEASUREMENTS}>,$<NOT:$<BOOL:${CONFIG_TFM_BOOT_STORE_ENCODED_MEASUREMENTS}>>>:TFM_MEASURED_BOOT_API>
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
    )

    target_compile_definitions(${target_name}
        PRIVATE
            ${BL1_MAIN_COMMON_COMPILE_DEFS}
    )
endfunction()

rse_setup_bl1_main_target(bl1_main platform_bl1_main ${CMAKE_BINARY_DIR}/bin/bl1_main.map)
if (RSE_BL1_LOADER)
    add_executable(bl1_main_unpatchable)

    set_target_properties(bl1_main_unpatchable
        PROPERTIES
            SUFFIX ".axf"
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )

    rse_setup_bl1_main_target(bl1_main_unpatchable platform_bl1_main_unpatchable
        ${CMAKE_BINARY_DIR}/bin/bl1_main_unpatchable.map)
endif()

add_convert_to_bin_target(bl1_main)

################################################################################
# Calculate ROM padding size and generate bl1_main hash binary
################################################################################
get_target_property(bin_dir bl1_main RUNTIME_OUTPUT_DIRECTORY)

set(BL1_MAIN_ROM_PAD_SIZE "")
file(READ ${CMAKE_SOURCE_DIR}/platform/ext/target/arm/rse/common/partition/platform_base_address.h _rse_base_addr)
file(READ ${CMAKE_SOURCE_DIR}/platform/ext/target/arm/rse/common/partition/rse_memory_sizes_common.h _rse_mem_sizes)

string(REGEX MATCH "#define ROM_SIZE[^\n]*0x[0-9A-Fa-f]+" _rom_size_line "${_rse_base_addr}")
string(REGEX MATCH "#define ROM_DMA_ICS_SIZE[^\n]*0x[0-9A-Fa-f]+" _rom_dma_ics_line "${_rse_mem_sizes}")
string(REGEX MATCH "#define ROM_BL1_LOADER_CODE_SIZE[^\n]*0x[0-9A-Fa-f]+" _rom_bl1_loader_line "${_rse_mem_sizes}")

string(REGEX REPLACE ".*0x([0-9A-Fa-f]+).*" "0x\\1" ROM_SIZE_HEX "${_rom_size_line}")
string(REGEX REPLACE ".*0x([0-9A-Fa-f]+).*" "0x\\1" ROM_DMA_ICS_HEX "${_rom_dma_ics_line}")
string(REGEX REPLACE ".*0x([0-9A-Fa-f]+).*" "0x\\1" ROM_BL1_LOADER_HEX "${_rom_bl1_loader_line}")

if (RSE_BL1_LOADER)
    math(EXPR BL1_MAIN_ROM_PAD_SIZE "${ROM_SIZE_HEX} - ${ROM_DMA_ICS_HEX} - ${ROM_BL1_LOADER_HEX}")
else()
    math(EXPR BL1_MAIN_ROM_PAD_SIZE "${ROM_SIZE_HEX} - ${ROM_DMA_ICS_HEX}")
endif()

add_custom_target(bl1_main_hash_bin
    ALL
    SOURCES bl1_main_hash.bin ${bin_dir}/bl1_main_hash.bin
)

add_custom_command(OUTPUT bl1_main_hash.bin
    OUTPUT ${bin_dir}/bl1_main_hash.bin
    DEPENDS ${bin_dir}/bl1_main.bin bl1_main_bin
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/create_bl1_main_hash.py
                    --input_file ${bin_dir}/bl1_main.bin
                    --hash_alg SHA384
                    $<$<BOOL:${BL1_MAIN_ROM_PAD_SIZE}>:--pad_to> $<$<BOOL:${BL1_MAIN_ROM_PAD_SIZE}>:${BL1_MAIN_ROM_PAD_SIZE}>
                    --hash_output_file bl1_main_hash.bin
    COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_CURRENT_BINARY_DIR}/bl1_main_hash.bin ${bin_dir}
)
################################################################################
# End of ROM padding and hash generation setup
################################################################################

if (BL1_MAIN_SHARED_SYMBOLS_PATH)
    target_share_symbols(bl1_main
        ${BL1_MAIN_SHARED_SYMBOLS_PATH}
    )
endif()

################################################################################

file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/config)

add_custom_target(bl2_image_config
    ALL
    SOURCES ${CMAKE_CURRENT_BINARY_DIR}/config/bl2_image_config.pickle
)

add_custom_command(OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/config/bl2_image_config.pickle
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/scripts/modules/bl2_image_config.py
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/lib/interface/image_layout_bl1_2.h
    DEPENDS ${BL1_2_CONFIG_DIR}/bl1_2_config.h
    COMMAND ${CMAKE_COMMAND} -E env PYTHONPATH=${CMAKE_SOURCE_DIR}/tools/modules
            ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/modules/bl2_image_config.py
        --bl2_image_layout_h_file=${CMAKE_CURRENT_SOURCE_DIR}/lib/interface/image_layout_bl1_2.h
        --compile_commands_file=${CMAKE_BINARY_DIR}/compile_commands.json
        --bl2_image_config_output_file=${CMAKE_CURRENT_BINARY_DIR}/config/bl2_image_config.pickle
)

foreach(manufacturer "cm" "dm")
    string(TOUPPER "${manufacturer}" MANUFACTURER)
    if(TFM_GENERATE_BL1_2_${MANUFACTURER}_SIGNING_KEY)
        set(GENERATED_BL1_2_SIGNING_KEY_TARGET bl1_generated_${manufacturer}_signing_key)
        set(SIGNING_ALG ${TFM_BL1_2_${MANUFACTURER}_SIGNING_ALG})

        if ("${SIGNING_ALG}" STREQUAL "LMS")
            add_custom_target(${GENERATED_BL1_2_SIGNING_KEY_TARGET}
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
                COMMAND ${CMAKE_COMMAND} -E echo "Generating bl1_2 lms key command"
                COMMAND ${CMAKE_COMMAND} -E copy
                    bl1_generated_rotpk_${manufacturer}.pub
                    bl1_generated_rotpk_${manufacturer}.prv
                    $<TARGET_FILE_DIR:bl1_main>
            )

            set(TFM_BL1_2_${MANUFACTURER}_SIGNING_KEY_PATH "$<TARGET_FILE_DIR:bl1_main>/bl1_generated_rotpk_${manufacturer}.pub" CACHE FILEPATH "" FORCE)
        else()
            add_custom_target(${GENERATED_BL1_2_SIGNING_KEY_TARGET}
                SOURCES
                    generated-EC-${TFM_BL1_2_ECDSA_CURVE}_${manufacturer}.pem
            )

            add_custom_command(
                OUTPUT generated-EC-${TFM_BL1_2_ECDSA_CURVE}_${manufacturer}.pem
                COMMAND ${CMAKE_COMMAND} -E echo "Generating bl1_2 ecdsa key command"
                COMMAND ${Python3_EXECUTABLE} ${MCUBOOT_PATH}/scripts/imgtool.py
                    keygen
                    -k generated-EC-${TFM_BL1_2_ECDSA_CURVE}_${manufacturer}.pem
                    -t ecdsa-$<LOWER_CASE:${TFM_BL1_2_ECDSA_CURVE}>
                COMMAND ${CMAKE_COMMAND} -E copy
                    generated-EC-${TFM_BL1_2_ECDSA_CURVE}_${manufacturer}.pem
                    $<TARGET_FILE_DIR:bl1_main>
            )

            set(TFM_BL1_2_${MANUFACTURER}_SIGNING_KEY_PATH "$<TARGET_FILE_DIR:bl1_main>/generated-EC-${TFM_BL1_2_ECDSA_CURVE}_${manufacturer}.pem" CACHE FILEPATH "" FORCE)
        endif()
    endif()
endforeach()

get_target_property(bin_dir bl2 RUNTIME_OUTPUT_DIRECTORY)

add_custom_target(bl2_signed_bin
    ALL
    SOURCES bl2_signed.bin
    SOURCES ${bin_dir}/bl2_signed.bin
)

add_custom_command(OUTPUT bl2_signed.bin
    OUTPUT ${bin_dir}/bl2_signed.bin
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/scripts/create_bl2_img.py
    DEPENDS bl2_image_config
    DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/config/bl2_image_config.pickle
    DEPENDS $<$<BOOL:${TFM_GENERATE_BL1_2_CM_SIGNING_KEY}>:bl1_generated_cm_signing_key>
    DEPENDS $<$<AND:$<EQUAL:${TFM_BL1_2_SIGNER_AMOUNT},2>,$<BOOL:${TFM_GENERATE_BL1_2_DM_SIGNING_KEY}>>:bl1_generated_dm_signing_key>
    DEPENDS ${bin_dir}/bl2.bin bl2_bin
    COMMAND ${CMAKE_COMMAND} -E env PYTHONPATH=${CMAKE_SOURCE_DIR}/tools/modules
            ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/create_bl2_img.py
                    --bl2_image_config ${CMAKE_CURRENT_BINARY_DIR}/config/bl2_image_config.pickle
                    --bl2_bin ${bin_dir}/bl2.bin
                    --image_output_file bl2_signed.bin
                    --signer_0:sign_alg ${TFM_BL1_2_CM_SIGNING_ALG}
                    --signer_0:sign_key ${TFM_BL1_2_CM_SIGNING_KEY_PATH}
                    --signer_0:sign_hash_alg ${TFM_BL1_2_MEASUREMENT_HASH_ALG}
                    $<$<EQUAL:${TFM_BL1_2_SIGNER_AMOUNT},2>:--signer_1:sign_alg=${TFM_BL1_2_DM_SIGNING_ALG}>
                    $<$<EQUAL:${TFM_BL1_2_SIGNER_AMOUNT},2>:--signer_1:sign_key=${TFM_BL1_2_DM_SIGNING_KEY_PATH}>
                    $<$<EQUAL:${TFM_BL1_2_SIGNER_AMOUNT},2>:--signer_1:sign_hash_alg=${TFM_BL1_2_MEASUREMENT_HASH_ALG}>
                    --image_version ${TFM_BL1_IMAGE_VERSION_BL2}
                    --image_security_counter ${TFM_BL1_IMAGE_SECURITY_COUNTER_BL2}
                    $<$<BOOL:${TFM_BL1_2_IMAGE_ENCRYPTION}>:--encrypt_key=${TFM_BL2_ENCRYPTION_KEY_PATH}>
                    $<$<BOOL:${TFM_BL1_2_IMAGE_ENCRYPTION}>:--encrypt_alg=AES_CTR>
                    $<$<BOOL:${TFM_BL1_2_IMAGE_ENCRYPTION}>:--kdf_alg=$<IF:$<BOOL:${TFM_BL1_SOFTWARE_CRYPTO}>,hkdf,sp800-108_cmac>>
    COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_CURRENT_BINARY_DIR}/bl2_signed.bin ${bin_dir}
)

add_convert_to_offset_hex_target(bl2_signed
        INPUT_FILE          ${bin_dir}/bl2_signed.bin
        OFFSET_MACRO_NAME   BL2_IMAGE_LOAD_ADDRESS
        INCLUDE_BL2_HEADER  FALSE
        MIRROR_FILE         $<TARGET_PROPERTY:bl2,LINK_DEPENDS>
        OUTPUT_FILE         ${bin_dir}/bl2_signed.hex
)
