#!/bin/bash

#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

set -eo pipefail

first_existing_path() {
    local candidate
    for candidate in "$@"
    do
        if test -e "${candidate}"
        then
            printf '%s\n' "${candidate}"
            return 0
        fi
    done

    printf '%s\n' "$1"
}

# Calculate 16 alignment for an argument
calc_alignment16() {
    local USER_VALUE=$1
    local ALIGNMENT_FACTOR=16
    echo "$(( ((USER_VALUE + (ALIGNMENT_FACTOR-1)) & ~(ALIGNMENT_FACTOR-1)) ))"
}

update_fip_entry() {
    fiptool update --align 8192 "$1" "$2" "$3"
}

update_fip_entry_if_present() {
    if test -e "$2"
    then
        update_fip_entry "$1" "$2" "$3"
    fi
}

is_gpt_image() {
    local sgdisk_output

    if ! sgdisk_output=$(sgdisk -p "$1" 2>&1)
    then
        return 1
    fi

    if printf '%s\n' "$sgdisk_output" | grep -q "Creating new GPT entries in memory"
    then
        return 1
    fi

    return 0
}

is_fip_image() {
    fiptool info "$1" >/dev/null 2>&1
}

list_gpt_partition_ids() {
    sgdisk -p "$1" | awk '$1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ { print $1 }'
}

gpt_find_partition_id_by_name() {
    local disk_image="$1"
    local partition_name="$2"

    sgdisk -p "$disk_image" \
        | awk -v name="$partition_name" '
            $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $0 ~ ("[[:space:]]" name "$") {
                print $1
                found=1
                exit
            }
            END {
                if (!found) {
                    exit 1
                }
            }
        '
}

gpt_partition_first_sector() {
    local first_sector

    first_sector=$(sgdisk -i "$2" "$1" | awk -F': ' '/^First sector:/ { print $2 }' | awk '{ print $1 }')
    if ! [[ "$first_sector" =~ ^[0-9]+$ ]]
    then
        echo "Failed to read first sector for GPT partition ${2} in ${1}" >&2
        return 1
    fi

    printf '%s\n' "$first_sector"
}

gpt_partition_last_sector() {
    local last_sector

    last_sector=$(sgdisk -i "$2" "$1" | awk -F': ' '/^Last sector:/ { print $2 }' | awk '{ print $1 }')
    if ! [[ "$last_sector" =~ ^[0-9]+$ ]]
    then
        echo "Failed to read last sector for GPT partition ${2} in ${1}" >&2
        return 1
    fi

    printf '%s\n' "$last_sector"
}

gpt_partition_sector_count() {
    local first_sector="$1"
    local last_sector="$2"

    echo $((last_sector - first_sector + 1))
}

extract_gpt_partition() {
    local disk_image="$1"
    local partition_id="$2"
    local output_file="$3"
    local first_sector
    local last_sector
    local sector_count

    first_sector=$(gpt_partition_first_sector "$disk_image" "$partition_id")
    last_sector=$(gpt_partition_last_sector "$disk_image" "$partition_id")
    sector_count=$(gpt_partition_sector_count "$first_sector" "$last_sector")

    dd if="$disk_image" of="$output_file" bs="$sector_size" skip="$first_sector" count="$sector_count" status=none
}

write_gpt_partition() {
    local disk_image="$1"
    local partition_id="$2"
    local payload_file="$3"
    local first_sector
    local last_sector
    local sector_count
    local partition_size
    local payload_size
    local padded_payload

    first_sector=$(gpt_partition_first_sector "$disk_image" "$partition_id")
    last_sector=$(gpt_partition_last_sector "$disk_image" "$partition_id")
    sector_count=$(gpt_partition_sector_count "$first_sector" "$last_sector")
    partition_size=$((sector_count * sector_size))
    payload_size=$(stat -c '%s' "$payload_file")

    if test "$payload_size" -gt "$partition_size"
    then
        echo "Payload ${payload_file} (${payload_size} bytes) does not fit in GPT partition ${partition_id} (${partition_size} bytes)" >&2
        return 1
    fi

    padded_payload=$(mktemp)
    cp "$payload_file" "$padded_payload"
    truncate -s "$partition_size" "$padded_payload"
    dd if="$padded_payload" of="$disk_image" bs="$sector_size" seek="$first_sector" count="$sector_count" conv=notrunc status=none
    rm -f "$padded_payload"
}

write_gpt_partition_by_name() {
    local disk_image="$1"
    local partition_name="$2"
    local payload_file="$3"
    local partition_id

    partition_id=$(gpt_find_partition_id_by_name "$disk_image" "$partition_name")
    if ! [[ "$partition_id" =~ ^[0-9]+$ ]]
    then
        echo "Failed to find GPT partition named ${partition_name} in ${disk_image}" >&2
        return 1
    fi

    write_gpt_partition "$disk_image" "$partition_id" "$payload_file"
}

write_gpt_partition_by_name_if_present() {
    local disk_image="$1"
    local partition_name="$2"
    local payload_file="$3"
    local partition_id

    if partition_id=$(gpt_find_partition_id_by_name "$disk_image" "$partition_name")
    then
        write_gpt_partition "$disk_image" "$partition_id" "$payload_file"
    fi
}

gpt_find_fip_partition_ids() {
    local disk_image="$1"
    local temp_dir
    local partition_id
    local partition_image

    temp_dir=$(mktemp -d)
    for partition_id in $(list_gpt_partition_ids "$disk_image")
    do
        partition_image="${temp_dir}/partition_${partition_id}.bin"
        extract_gpt_partition "$disk_image" "$partition_id" "$partition_image"
        if is_fip_image "$partition_image"
        then
            printf '%s\n' "$partition_id"
        fi
    done
    rm -rf "$temp_dir"
}

gpt_contains_fip_partition() {
    local disk_image="$1"
    local temp_dir
    local partition_id
    local partition_image

    temp_dir=$(mktemp -d)
    for partition_id in $(list_gpt_partition_ids "$disk_image")
    do
        partition_image="${temp_dir}/partition_${partition_id}.bin"
        extract_gpt_partition "$disk_image" "$partition_id" "$partition_image"
        if is_fip_image "$partition_image"
        then
            rm -rf "$temp_dir"
            return 0
        fi
    done
    rm -rf "$temp_dir"
    return 1
}

detect_flash_image_type() {
    local flash_image="$1"

    if test -z "$flash_image"
    then
        printf 'raw-binary\n'
        return 0
    fi

    if ! test -e "$flash_image"
    then
        echo "Base flash image does not exist: ${flash_image}" >&2
        return 1
    fi

    if is_gpt_image "$flash_image"
    then
        if gpt_contains_fip_partition "$flash_image"
        then
            printf 'gpt-fip\n'
        else
            printf 'gpt-raw\n'
        fi
        return 0
    fi

    if is_fip_image "$flash_image"
    then
        printf 'fip\n'
    else
        printf 'raw-binary\n'
    fi
}

update_rse_fip_payloads() {
    local fip_bin="$1"
    local host_binding_tmp_dir=
    local -a host_binding_images=()

    if test "$(parse_from_cmakecache "MCUBOOT_IMAGE_BINDING")" = "ON"
    then
        host_binding_tmp_dir=$(mktemp -d)
        fiptool unpack "${fip_bin}" --out "${host_binding_tmp_dir}"
        if test -e "${host_binding_tmp_dir}/rse-scp-bl1.bin"
        then
            host_binding_images+=("${host_binding_tmp_dir}/rse-scp-bl1.bin")
        fi
        if test -e "${host_binding_tmp_dir}/rse-ap-bl1.bin"
        then
            host_binding_images+=("${host_binding_tmp_dir}/rse-ap-bl1.bin")
        fi
        if test ${#host_binding_images[@]} -gt 0
        then
            python3 ${SOURCE_DIR}/scripts/build/add_mcuboot_binding_placeholders.py \
                "${host_binding_images[@]}"
            update_fip_entry_if_present --rse-scp-bl1 "${host_binding_tmp_dir}/rse-scp-bl1.bin" "${fip_bin}"
            update_fip_entry_if_present --rse-ap-bl1 "${host_binding_tmp_dir}/rse-ap-bl1.bin" "${fip_bin}"
        fi
        rm -rf "${host_binding_tmp_dir}"
    fi

    if test "$SIC" == "encrypted"
    then
        update_fip_entry_if_present --rse-bl2 "${BL2_SIGNED}" "${fip_bin}"
        update_fip_entry --rse-s "${TFM_S_ENCRYPTED}" "${fip_bin}"
        update_fip_entry --rse-sic-tables-s "${TFM_S_SIC_TABLES_SIGNED}" "${fip_bin}"
        update_fip_entry_if_present --rse-ns "${TFM_NS_ENCRYPTED}" "${fip_bin}"
        update_fip_entry_if_present --rse-sic-tables-ns "${TFM_NS_SIC_TABLES_SIGNED}" "${fip_bin}"
    elif test "$SIC" != "OFF"
    then
        update_fip_entry_if_present --rse-bl2 "${BL2_SIGNED}" "${fip_bin}"
        update_fip_entry --rse-s "${TFM_S}" "${fip_bin}"
        update_fip_entry --rse-sic-tables-s "${TFM_S_SIC_TABLES_SIGNED}" "${fip_bin}"
        update_fip_entry_if_present --rse-ns "${TFM_NS}" "${fip_bin}"
        update_fip_entry_if_present --rse-sic-tables-ns "${TFM_NS_SIC_TABLES_SIGNED}" "${fip_bin}"
    else
        update_fip_entry_if_present --rse-bl2 "${BL2_SIGNED}" "${fip_bin}"
        update_fip_entry --rse-s "${TFM_S_SIGNED}" "${fip_bin}"
        update_fip_entry_if_present --rse-ns "${TFM_NS_SIGNED}" "${fip_bin}"
    fi
}

do_generate_gpt() {
    local fip_bin="$1"
    local gpt_image="$2"
    local fip_type_uuid="2451cd6e-90fe-4b15-bf10-a69bce2d4486"
    local metadata_type_uuid="8a7a84a0-8387-40f6-ab41-a8b9a5a60d23"
    local location_uuid
    local FIP_A_uuid
    local FIP_B_uuid
    local private_mdata_type_uuid="ecb55dc3-8ab7-4a84-56ab-42db74990aeb"
    local fwu_enabled
    local fip_bin_size
    local metadata_max_size
    local metadata_file
    local private_metadata_max_size
    local gpt_header_size
    local num_sectors_metadata
    local num_sectors_private_metadata
    local start_sector_1
    local start_sector_2
    local start_sector_3
    local start_sector_4
    local start_sector_5
    local num_sectors_gpt
    local gpt_size
    local fwu_partition=

    location_uuid=$(uuidgen)
    FIP_A_uuid=$(uuidgen)
    FIP_B_uuid=$(uuidgen)

    fwu_enabled=0
    if [ "$(parse_from_cmakecache "TFM_PARTITION_FIRMWARE_UPDATE")" = "ON" ]
    then
        fwu_enabled=1
    fi

    sync
    fip_bin_size=$(stat -c '%s' "$fip_bin")

    metadata_max_size=4096
    metadata_file=$METADATA_BIN
    private_metadata_max_size=512

    gpt_header_size=33
    num_sectors_fip=$(((fip_bin_size + sector_size - 1) / sector_size))
    num_sectors_metadata=$(((metadata_max_size + sector_size - 1) / sector_size))
    num_sectors_private_metadata=$(((private_metadata_max_size + sector_size - 1) / sector_size))
    start_sector_1=$(calc_alignment16 "$(expr 1 + "$gpt_header_size")")
    start_sector_2=$(calc_alignment16 "$(expr "$start_sector_1" + "$num_sectors_fip")")
    start_sector_3=$(calc_alignment16 $(("$start_sector_2" + ("$num_sectors_fip" * "$fwu_enabled"))))
    start_sector_4=$(calc_alignment16 "$(expr "$start_sector_3" + "$num_sectors_metadata")")
    start_sector_5=$(calc_alignment16 "$(expr "$start_sector_4" + "$num_sectors_metadata")")
    num_sectors_gpt=$(calc_alignment16 "$(expr "$start_sector_5" + "$num_sectors_private_metadata" + "$gpt_header_size")")
    gpt_size=$(expr "$num_sectors_gpt" \* "$sector_size")

    if [[ $fwu_enabled -eq 1 ]]
    then
        fwu_partition="--new 2:$start_sector_2:+$num_sectors_fip \
               --change-name 2:FIP_B \
               --typecode 2:$fip_type_uuid \
               --partition-guid 2:$FIP_B_uuid"
    fi

    dd if=/dev/zero of="$gpt_image" bs="$gpt_size" count=1

    sync
    sgdisk \
           --set-alignment 16 \
           --disk-guid "$location_uuid" \
           \
           --new 1:$start_sector_1:+$num_sectors_fip \
           --change-name 1:FIP_A \
           --typecode 1:$fip_type_uuid \
           --partition-guid 1:$FIP_A_uuid \
           \
           ${fwu_partition} \
           \
           --new 3:$start_sector_3:+$num_sectors_metadata \
           --change-name 3:FWU-Metadata \
           --typecode 3:$metadata_type_uuid \
           \
           --new 4:$start_sector_4:+$num_sectors_metadata \
           --change-name 4:Bkup-FWU-Metadata \
           --typecode 4:$metadata_type_uuid \
           \
           --new 5:$start_sector_5:+$num_sectors_private_metadata \
           --change-name 5:private_metadata_1 \
           --typecode 5:$private_mdata_type_uuid \
           "$gpt_image"

    write_gpt_partition_by_name "$gpt_image" FIP_A "$fip_bin"
    if [[ $fwu_enabled -eq 1 ]]
    then
        write_gpt_partition_by_name "$gpt_image" FIP_B "$fip_bin"
    fi
    write_gpt_partition_by_name "$gpt_image" FWU-Metadata "$metadata_file"
    write_gpt_partition_by_name "$gpt_image" Bkup-FWU-Metadata "$metadata_file"
}

package_fip_image() {
    local base_flash_image="$1"
    local fip_bin

    fip_bin="${flash_image_dir}/fip.bin"
    cp "$base_flash_image" "$fip_bin"
    update_rse_fip_payloads "$fip_bin"

    if [ "$(parse_from_cmakecache RSE_GPT_SUPPORT)" = "ON" ]
    then
        do_generate_gpt "$fip_bin" "$FLASH_IMAGE"
    else
        cp "$fip_bin" "$FLASH_IMAGE"
    fi
}

package_gpt_fip_image() {
    local base_flash_image="$1"
    local temp_dir
    local fip_bin
    local partition_id
    local -a fip_partition_ids=()

    cp "$base_flash_image" "$FLASH_IMAGE"

    while IFS= read -r partition_id
    do
        fip_partition_ids+=("$partition_id")
    done < <(gpt_find_fip_partition_ids "$FLASH_IMAGE")

    if test ${#fip_partition_ids[@]} -eq 0
    then
        echo "No FIP partitions found in GPT image ${base_flash_image}" >&2
        return 1
    fi

    temp_dir=$(mktemp -d)
    fip_bin="${temp_dir}/fip.bin"
    extract_gpt_partition "$FLASH_IMAGE" "${fip_partition_ids[0]}" "$fip_bin"
    update_rse_fip_payloads "$fip_bin"

    for partition_id in "${fip_partition_ids[@]}"
    do
        write_gpt_partition "$FLASH_IMAGE" "$partition_id" "$fip_bin"
    done

    rm -rf "$temp_dir"
}

package_gpt_raw_image() {
    local base_flash_image="$1"

    cp "$base_flash_image" "$FLASH_IMAGE"
    write_gpt_partition_by_name_if_present "$FLASH_IMAGE" "$GPT_RAW_BL2_PRIMARY_PARTITION_NAME" "$BL2_SIGNED"
    write_gpt_partition_by_name_if_present "$FLASH_IMAGE" "$GPT_RAW_BL2_SECONDARY_PARTITION_NAME" "$BL2_SIGNED"
    write_gpt_partition_by_name_if_present "$FLASH_IMAGE" "$GPT_RAW_TFM_S_PRIMARY_PARTITION_NAME" "$TFM_S_SIGNED"
    write_gpt_partition_by_name_if_present "$FLASH_IMAGE" "$GPT_RAW_TFM_S_SECONDARY_PARTITION_NAME" "$TFM_S_SIGNED"
}

package_raw_binary_image() {
    if test -n "${BASE_FLASH_IMAGE}"
    then
        cp "${BASE_FLASH_IMAGE}" "${FLASH_IMAGE}"
        srec_cat \
            "${FLASH_IMAGE}" -Binary -redundant-bytes=ignore -contradictory-bytes=ignore \
            "${BL2_SIGNED}" -Binary -offset 0x0 \
            "${BL2_SIGNED}" -Binary -offset 0x20000 \
            "${TFM_S_SIGNED}" -Binary -offset 0x40000 \
            "${TFM_S_SIGNED}" -Binary -offset 0x100000 \
            -o "${FLASH_IMAGE}" -Binary
    else
        srec_cat \
            "${BL2_SIGNED}" -Binary -offset 0x0 \
            "${BL2_SIGNED}" -Binary -offset 0x20000 \
            "${TFM_S_SIGNED}" -Binary -offset 0x40000 \
            "${TFM_S_SIGNED}" -Binary -offset 0x100000 \
            -o "${FLASH_IMAGE}" -Binary
    fi
}

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/.."})
unset CLEAN
source ${SOURCE_DIR}/tools/util.sh

if test -e "${SOURCE_DIR}/platform/ext/target/${TFM_PLATFORM}/configure_flash_packaging.sh"
then
    source "${SOURCE_DIR}/platform/ext/target/${TFM_PLATFORM}/configure_flash_packaging.sh"
elif test -e "${SOURCE_DIR}/scripts/build/${TFM_PLATFORM}/configure_flash_packaging.sh"
then
    source "${SOURCE_DIR}/scripts/build/${TFM_PLATFORM}/configure_flash_packaging.sh"
fi

set_default FLASH_IMAGE ${BUILD_DIR}/bin/flash.bin
set_default BL2_SIGNED "$(first_existing_path "${BUILD_DIR}/bin/bl2_signed.bin" "${BUILD_DIR}/build-spe/bin/bl2_signed.bin")"
set_default TFM_S_SIGNED "$(first_existing_path "${BUILD_DIR}/bin/tfm_s_signed.bin" "${BUILD_DIR}/build-spe/bin/tfm_s_signed.bin")"
set_default TFM_NS_SIGNED ${NS_BUILD_DIR}/bin/tfm_ns_signed.bin
set_default TFM_S "$(first_existing_path "${BUILD_DIR}/bin/tfm_s.bin" "${BUILD_DIR}/build-spe/bin/tfm_s.bin")"
set_default TFM_NS ${NS_BUILD_DIR}/bin/tfm_ns.bin
set_default TFM_S_ENCRYPTED "$(first_existing_path "${BUILD_DIR}/bin/tfm_s_encrypted.bin" "${BUILD_DIR}/build-spe/bin/tfm_s_encrypted.bin")"
set_default TFM_NS_ENCRYPTED ${NS_BUILD_DIR}/bin/tfm_ns_encrypted.bin
set_default TFM_S_SIC_TABLES_SIGNED "$(first_existing_path "${BUILD_DIR}/bin/tfm_s_sic_tables_signed.bin" "${BUILD_DIR}/build-spe/bin/tfm_s_sic_tables_signed.bin")"
set_default TFM_NS_SIC_TABLES_SIGNED ${NS_BUILD_DIR}/bin/tfm_ns_sic_tables_signed.bin
set_default GPT_RAW_BL2_PRIMARY_PARTITION_NAME RSE_BL2_A
set_default GPT_RAW_BL2_SECONDARY_PARTITION_NAME RSE_BL2_B
set_default GPT_RAW_TFM_S_PRIMARY_PARTITION_NAME TFM_S_A
set_default GPT_RAW_TFM_S_SECONDARY_PARTITION_NAME TFM_S_B

flash_image_dir=$(dirname "${FLASH_IMAGE}")
mkdir -p "${flash_image_dir}"

sector_size=512

set_default SIC "$(parse_from_cmakecache RSE_XIP)"
flash_image_type=$(detect_flash_image_type "${BASE_FLASH_IMAGE:-}")

case "$flash_image_type" in
    gpt-fip)
        package_gpt_fip_image "${BASE_FLASH_IMAGE}"
        ;;
    gpt-raw)
        package_gpt_raw_image "${BASE_FLASH_IMAGE}"
        ;;
    fip)
        package_fip_image "${BASE_FLASH_IMAGE}"
        ;;
    raw-binary)
        package_raw_binary_image
        ;;
    *)
        echo "Unsupported flash image type: ${flash_image_type}" >&2
        exit 1
        ;;
esac

echo "Built ${FLASH_IMAGE}"
