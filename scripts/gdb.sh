#!/bin/bash
#
# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

set -eo pipefail

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/../"})
source ${SOURCE_DIR}/tools/util.sh

: "${IRIS_PORT:=$(get_unused_port)}"
: "${GDB_PORT:=$(get_unused_port "$((IRIS_PORT + 1))")}"

export IRIS_PORT GDB_PORT

gen_workspace_subst() {
  local min_depth="${1:-1}"           # first ../ count to emit
  local max_depth="${2:-12}"          # last  ../ count to emit

  local d rel
  for d in $(seq "$min_depth" "$max_depth"); do
    rel="$(printf '../%.0s' $(seq 1 "$d"))workspace"
    printf 'set substitute-path %s %s\n' "$rel" "$SOURCE_DIR"
  done
}

GDB_PARAMS=$(
  cat <<"EOF"
set remotetimeout 60
set confirm off
set architecture armv8.1-m.main
set pagination off
EOF
  gen_workspace_subst 3 12   # example: generate ../../../workspace through ../../../../../../../../workspace
)

if ! test -z "${AXF}"
then
    for axf in $(echo "${AXF}" | tr ';' ' ')
    do
        AXF_PATH=$(find "${BUILD_DIR}" -type f -name "${axf}.axf" | head -n 1)
        if test -e "$AXF_PATH"
        then
            GDB_PARAMS="${GDB_PARAMS}
                        add-symbol-file $AXF_PATH"
            SET_ONE_FILE=1
        fi
    done
fi

if test "${SET_ONE_FILE}" != 1
then
    for axf in $(find ${BUILD_DIR} -type f -name "*.axf" | sort | uniq)
    do
        GDB_PARAMS="${GDB_PARAMS}
                    add-symbol-file ${axf}"
    done
fi

GDB_PARAMS="${GDB_PARAMS}
            set confirm on
            target remote ${HOST}:${GDB_PORT}"

GDB_CONFIG_FILE=$(mktemp)
echo "${GDB_PARAMS}" | sed 's/^ *//g' > "${GDB_CONFIG_FILE}"

if test -z "${EXTERNAL_GDB}"
then
    export COMPANION_SCRIPT="source ${SOURCE_DIR}/tools/util.sh &&
                             wait_for_gdb ${HOST} ${GDB_PORT} &&
                             gdb-multiarch -x ${GDB_CONFIG_FILE}"
else
    export COMPANION_SCRIPT="source ${SOURCE_DIR}/tools/util.sh &&
                             wait_for_gdb ${HOST} ${GDB_PORT} &&
                             echo \"GDB server ready on ${HOST}:${GDB_PORT}\" &&
                             echo \"In another shell: gdb-multiarch -x ${GDB_CONFIG_FILE}\" &&
                             echo \"Or inside gdb: target extended-remote ${HOST}:${GDB_PORT}\" &&
                             read -r -p \"Press Enter to stop FVP...\" _"
fi

set_default GDB_PLUGIN_PATH "/opt/arm/fvp/plugins/gdb_plugin.so"

export FVP_ARGS="--plugin ${GDB_PLUGIN_PATH}
          --allow-debug-plugin
          --parameter gdb_plugin.port=$GDB_PORT
          "

if ! test -z "${COMPONENT_TO_DEBUG}"
then
    FVP_ARGS="${FVP_ARGS} --parameter gdb_plugin.core_override=component.${COMPONENT_TO_DEBUG}"
else
    FVP_ARGS="${FVP_ARGS} --parameter gdb_plugin.core_override=component.\$(basename \${FVP} | sed s/FVP_//g).\${PRIMARY_RSE_PREFIX}.cpu"
fi

env IRIS=1 \
    IRIS_START_PAUSED=1 \
    INTERACTIVE_COMPANION_SCRIPT=1 \
    ${SOURCE_DIR}/scripts/run.sh "$@"
