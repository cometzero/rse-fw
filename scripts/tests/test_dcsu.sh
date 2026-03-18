#!/bin/bash

set -eo pipefail

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/../.."})
source ${SOURCE_DIR}/tools/util.sh

IRIS_PORT=$(get_unused_port)

COMPANION_SCRIPT="sleep 5; python3 ${SOURCE_DIR}/tests/dcsu/dcsu.py \
                  --backend iris \
                  --iris_rse_component_string socket0.css0.sysctrl.rse \
                  --iris_port ${IRIS_PORT}"

env -u CLEAN \
    IRIS=1 \
    IRIS_PORT=${IRIS_PORT} \
    COMPANION_SCRIPT="${COMPANION_SCRIPT}" ${SOURCE_DIR}/scripts/run.sh "$@"
