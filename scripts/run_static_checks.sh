#!/bin/bash

set -eo pipefail

SCRIPT_DIR=$(dirname $(realpath "${BASH_SOURCE[0]}"))
SOURCE_DIR=$(realpath ${SOURCE_DIR:-"$SCRIPT_DIR/.."})
source ${SOURCE_DIR}/tools/util.sh

exit_code=0

while IFS= read -r script; do
  echo "Running $script"
  env GIT_TAG=${GIT_TAG} \
      GIT_END_TAG=${GIT_END_TAG} \
      USE_DOT_CHANGED_FILES_FILE=${USE_DOT_CHANGED_FILES_FILE} \
      "$script" "$@" || exit_code=1
done < <(find "${SOURCE_DIR}/scripts/static_checks/" -name "*.sh")

exit $exit_code
