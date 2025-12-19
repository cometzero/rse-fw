set -eo pipefail

set_default()
{
    if test -z "$(eval echo '$'$1)"
    then
        eval $1='$2'
    fi
}

log_cmd()
{
    echo + $@ | tee -a ${LOG_PATH} 1>&2
    stdbuf -o L -e L $@ 2>&1 | tee -a ${LOG_PATH} 1>&2
}

run_tests()
{
    mkdir ${TEST_DIR}/passed -p
    mkdir ${TEST_DIR}/failed -p
    for c in "${TESTS[@]}"
    do
        cmd=$(echo "$c" | sed 's/ \+/ /g')
        echo "Running $cmd"
        BUILD_DIR=${TEST_DIR}/$(echo $c | sed "s/ \+/_/g" | sed "s/-D//g" | sed "s/[\/=]/_/g" | head -c 255)
        mkdir -p ${BUILD_DIR}

        echo "#!/bin/bash
        scripts/build.sh $c \
        " | sed 's/ \+/ /g' > ${BUILD_DIR}/repro.sh

        chmod +x ${BUILD_DIR}/repro.sh

        set +e
        env \
            BUILD_DIR=${BUILD_DIR} \
            CI_USE_HTTPS=${CI_USE_HTTPS} \
            SOURCE_DIR=${SOURCE_DIR} \
            LOG_PATH=${BUILD_DIR}/log.txt \
            BUILD_SCRIPT=${BUILD_DIR}/repro.sh \
            ${SOURCE_DIR}/scripts/build_in_docker.sh

        if test "$?" == 0
        then
            mv ${BUILD_DIR} ${TEST_DIR}/passed/$(basename ${BUILD_DIR})
        else
            mv ${BUILD_DIR} ${TEST_DIR}/failed/$(basename ${BUILD_DIR})
        fi
        set -e
    done

    if test -z "$(ls ${BUILD_DIR}/failed)"
    then
        exit 0
    else
        exit 1
    fi
}

parse_from_cmakecache()
{
    CMAKECACHE_PATH=${BUILD_DIR}/build-spe/CMakeCache.txt
    if test -e "${CMAKECACHE_PATH}"
    then
        grep "^$1:" ${CMAKECACHE_PATH} | cut -d'=' -f2
    fi
}

wait_until_end()
{
    if test "$(parse_from_cmakecache TEST_BL1_2)" == "ON"
    then
        ENDMARKER="*** End of BL1_2 test suites ***"
    elif test "$(parse_from_cmakecache TEST_BL1_1)" == "ON"
    then
        ENDMARKER="*** End of BL1_1 test suites ***"
    elif test "$(parse_from_cmakecache TEST_NS)" == "ON"
    then
        ENDMARKER="*** End of Non-secure test suites ***"
    elif test "$(parse_from_cmakecache TEST_S)" == "ON"
    then
        ENDMARKER="*** End of Secure test suites ***"
    else
        set_default ENDMARKER "Non-Secure system starting..."
    fi

    while (! grep "${ENDMARKER}" $1 &>/dev/null)
    do
        sleep 0.1
    done

    if ! grep "${ENDMARKER}" $1 &>/dev/null
    then
        warn "TIMEOUT"
    fi
}

get_unused_port()
{
    ruby -e 'require "socket"; puts Addrinfo.tcp("", 0).bind {|s| s.local_address.ip_port }'
}

set_default LOG_DIR $(mktemp -d)
mkdir -p ${LOG_DIR}
set_default LOG_PATH ${LOG_DIR}/log.txt
export LOG_PATH
if ! test -e ${LOG_PATH}
then
    log_cmd echo "Logging to ${LOG_PATH}"
fi

TESTS=()
set_default TEST_DIR $(mktemp -d)
set_default CACHE_DIR /tmp/tfm/cache
set_default FVP_BIN_DIR /opt/arm/fvp/bin

set_default BUILD_DIR ${SOURCE_DIR}/build
set_default NS_BUILD_DIR ${BUILD_DIR}/build_test

mkdir -p ${CACHE_DIR}
mkdir -p ${TEST_DIR}
mkdir -p ${SOURCE_DIR}
mkdir -p ${BUILD_DIR}
mkdir -p ${NS_BUILD_DIR}

CACHE_DIR=$(realpath ${CACHE_DIR})
TEST_DIR=$(realpath ${TEST_DIR})
SOURCE_DIR=$(realpath ${SOURCE_DIR})
BUILD_DIR=$(realpath ${BUILD_DIR})
NS_BUILD_DIR=$(realpath ${NS_BUILD_DIR})

export CACHE_DIR
export TEST_DIR
export SOURCE_DIR
export BUILD_DIR
export NS_BUILD_DIR
