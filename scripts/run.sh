#!/bin/bash

set -eo pipefail

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/.."})
source ${SOURCE_DIR}/tools/util.sh

if ! test -e ${BUILD_DIR}/bin
then
    ${SOURCE_DIR}/scripts/build.sh $@
fi

set_default RUN_PLATFORM fvp

if test -e "${SOURCE_DIR}/platform/ext/target/$(parse_from_cmakecache TFM_PLATFORM)/run/${RUN_PLATFORM}.sh"
then
    source "${SOURCE_DIR}/platform/ext/target/$(parse_from_cmakecache TFM_PLATFORM)/run/${RUN_PLATFORM}.sh"
else
    source $(find ${SOURCE_DIR}/scripts/run/${RUN_PLATFORM}/ -wholename "*$(parse_from_cmakecache TFM_PLATFORM).sh")
fi

source ${SOURCE_DIR}/scripts/run/${RUN_PLATFORM}/${RUN_PLATFORM}.sh
