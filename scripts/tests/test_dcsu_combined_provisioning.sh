#!/bin/bash

set -eo pipefail

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/../.."})
source ${SOURCE_DIR}/tools/util.sh

IRIS_PORT=$(get_unused_port)

# ppyaml required for provisioning_flows.py
COMPANION_SCRIPT="python3 -m venv ${BUILD_DIR}/venv && source ${BUILD_DIR}/venv/bin/activate && pip install pyyaml && \
                 sleep 5 && \
                 python3 ${SOURCE_DIR}/platform/ext/target/arm/drivers/dcsu/scripts/provisioning_flows.py \
                  --iris_dcsu_component_string socket0.css0.sysctrl.dcsu \
                  --iris_port ${IRIS_PORT} \
                  ${SOURCE_DIR}/platform/ext/target/arm/drivers/dcsu/scripts/comb.yaml \
                  ${BUILD_DIR}"

env -u CLEAN \
    IRIS=1 \
    IRIS_PORT=${IRIS_PORT} \
    COMPANION_SCRIPT="${COMPANION_SCRIPT}" ${SOURCE_DIR}/scripts/run.sh "$@"
