echo "Running $FVP: $(${FVP} --version | head -n 2)"

set_default FLASHLOADER_COMPONENT board.flashloader0

RSE_PREFIXES=$($FVP --list-params | grep "\.rse\.CFGDTCMSZ" | sed 's/\.rse\..*/.rse/g')

for diag in $(${FVP} --list-params | awk '{print $1}' | grep "${rse_prefix}.*diagnostics=" | sed 's/=.*//g')
do
    d=$(echo $diag | sed "s/${rse_prefix}.//g" | tr '[:lower:]' '[:upper:]' | tr '.' '_')
    if ! test -z $d && ! test -z "$(eval echo '$'$d)"
    then
        FVP_ARGS="$FVP_ARGS \
            --parameter ${diag}=$(eval echo '$'$d) \
        "
    fi
done

set_default SIC $(parse_from_cmakecache RSE_XIP)
for rse_prefix in ${RSE_PREFIXES}
do
    PROV_BUNDLES=""
    if test "$SIC" != "OFF"
    then
        if test "$SIC" == "encrypted"
        then
            FVP_ARGS="$FVP_ARGS \
                --parameter ${rse_prefix}.sic.SIC_AUTH_ENABLE=1 \
                --parameter ${rse_prefix}.sic.SIC_DECRYPT_ENABLE=1 \
            "
        fi
        set_default VMADDRWIDTH 16
        FVP_ARGS="$FVP_ARGS \
            --parameter ${rse_prefix}.VMADDRWIDTH=16 \
        "
        PROV_BUNDLES="$PROV_BUNDLES \
            --data ${rse_prefix}.sram1=${BUILD_DIR}/bin/provisioning/combined_provisioning_message.bin@0x5000 \
        "
    else
        set_default VMADDRWIDTH 19
        PROV_BUNDLES="$PROV_BUNDLES \
            --data ${rse_prefix}.sram1=${BUILD_DIR}/bin/provisioning/combined_provisioning_message.bin@0x60000 \
        "
    fi

    FVP_ARGS="$FVP_ARGS \
        --parameter ${rse_prefix}.VMADDRWIDTH=${VMADDRWIDTH} \
    "

    if test -n "$OTP_FILE"
    then
        FVP_ARGS="$FVP_ARGS \
            --parameter ${rse_prefix}.lcm_nvm.raw_image=${OTP_FILE} \
            --parameter ${rse_prefix}.lcm_nvm.update_raw_image=1 \
            --parameter ${rse_prefix}.lcm_nvm.read_from_file=1 \
            --parameter ${rse_prefix}.lcm_nvm.use_image_file=1 \
        "
        echo "Using NVM image at $(pwd)/nvm_image.bin"
    else
        FVP_ARGS="$FVP_ARGS \
            --parameter ${rse_prefix}.lcm_nvm.use_image_file=0 \
        "
    fi

    if ! test -z ${ECC}
    then
        FVP_ARGS="$FVP_ARGS \
            --parameter ${rse_prefix}.cpu.rse_ecc_support=2 \
            --parameter ${rse_prefix}.ecc_checker_0.enable_ecc_check=1 \
            --parameter ${rse_prefix}.ecc_checker_1.enable_ecc_check=1 \
        "
    fi

    if test -e ${BUILD_DIR}/bin/rse_bl1_tests.bin && \
       test $(parse_from_cmakecache RSE_TEST_BINARY_IN_SRAM) != "ON"
    then
        FVP_ARGS="$FVP_ARGS \
            --data ${rse_prefix}.sram0=${BUILD_DIR}/bin/rse_bl1_tests.bin@0x400 \
        "
    fi


    FVP_ARGS="$FVP_ARGS \
        --parameter ${rse_prefix}.unmapped_range.warn_on_reads=1 \
        --parameter ${rse_prefix}.unmapped_range.warn_on_writes=1 \
        --parameter ${rse_prefix}.atu.ATUPAW=5 \
        --parameter ${rse_prefix}.atu.ATUPS=13 \
        --parameter ${rse_prefix}.cpu.ITGUMAXBLKS=5 \
        --parameter ${rse_prefix}.cpu.DTGUMAXBLKS=5 \
        --parameter ${rse_prefix}.intchecker.ICBC_RESET_VALUE=0x0000011B \
        --parameter ${rse_prefix}.ROM_SIZE=18 \
        --parameter ${rse_prefix}.CMU0_NUM_DB_CH=16 \
        --parameter ${rse_prefix}.CFGDTCMSZ=8 \
        --parameter ${rse_prefix}.CFGITCMSZ=8 \
        ${PROV_BUNDLES} \
        --parameter ${FLASHLOADER_COMPONENT}.fname=${FLASH_IMAGE} \
        --parameter ${rse_prefix}.rom.raw_image=${BUILD_DIR}/bin/rom.bin \
    "
done

UARTS=$(${FVP} --list-params | awk '{print $1}' | grep -i "uart.*out_file" | sed 's/.out_file=.*//g')

GRETREGS=$(${FVP} --list-params | awk '{print $1}' | grep -i "GRETREG_RESET" | sed 's/=.*//g') || true
for g in ${GRETREGS}
do
    FVP_ARGS="$FVP_ARGS \
        --parameter ${g}=0x2 \
    "
done

RESET_SYNDROME_INIT_VALS=$(${FVP} --list-params | awk '{print $1}' | grep -i "RESET_SYNDROME_INIT_VAL" | sed 's/=.*//g') || true
for v in ${RESET_SYNDROME_INIT_VALS}
do
    FVP_ARGS="$FVP_ARGS \
        --parameter ${v}=0x80000000 \
    "
done

TTY_PID=""
for uart in ${UARTS}
do
    FVP_ARGS="$FVP_ARGS \
        --parameter ${uart}.out_file=${LOG_DIR}/${uart}_output.txt \
        --parameter ${uart}.unbuffered_output=1 \
    "
    touch ${LOG_DIR}/${uart}_output.txt
    stdbuf -o L tail -f ${LOG_DIR}/${uart}_output.txt | stdbuf -o 0 awk "{print \"[${uart}]: \" \$0 }" | tee -a ${LOG_DIR}/uart.txt &
    TTY_PID="${TTY_PID} $!"
done

for terminal in $(${FVP} --list-params | awk '{print $1}' | grep "start_telnet=" | sed 's/.start_telnet=.*//g')
do
    FVP_ARGS="$FVP_ARGS \
        --parameter ${terminal}.quiet=1 \
        --parameter ${terminal}.start_telnet=0 \
    "
done

if test -z ${VISUALIZE}
then
    for vis in $(${FVP} --list-params | awk '{print $1}' | grep "disable[-_]visualisation=" | sed 's/=.*//g')
    do
        FVP_ARGS="$FVP_ARGS \
            --parameter ${vis}=1 \
        "
    done
fi

echo "====================== Starting output ======================"

stdbuf -o L ${FVP} ${FVP_ARGS} | stdbuf -o 0 awk '{print "\033[35m[FVP]: " $0 "\033[0m"}' &

wait_until_end ${LOG_DIR}/uart.txt

cat ${LOG_DIR}/uart.txt >> ${LOG_PATH}

printf "\e[0m"
echo "====================== Finished output ======================"

! grep FAIL ${LOG_DIR}/uart.sh &>/dev/null
