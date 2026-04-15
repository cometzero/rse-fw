#!/bin/bash

set -eo pipefail

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/../.."})
source ${SOURCE_DIR}/tools/util.sh

IRIS_PORT=$(get_unused_port)

python3 -m venv ${BUILD_DIR}/venv
${BUILD_DIR}/venv/bin/python3 -m pip install pyyaml

COMPANION_SCRIPT="sleep 5 && \
    ${BUILD_DIR}/venv/bin/python3 \
        ${SOURCE_DIR}/platform/ext/target/arm/drivers/dcsu/scripts/provisioning_flows.py \
        --iris_dcsu_component_string socket0.css0.sysctrl.dcsu \
        --iris_port ${IRIS_PORT} \
        ${SOURCE_DIR}/platform/ext/target/arm/drivers/dcsu/scripts/cm.yaml \
        ${BUILD_DIR}"

env -u CLEAN \
    NO_PROVISIONING_PRELOAD=1 \
    IRIS=1 \
    IRIS_PORT="${IRIS_PORT}" \
    COMPANION_SCRIPT="${COMPANION_SCRIPT}" \
    ${SOURCE_DIR}/scripts/run.sh "$@"
