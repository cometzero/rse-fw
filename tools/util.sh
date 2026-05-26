#!/usr/bin/env bash
#
# SPDX-FileCopyrightText: Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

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

setup_python_venv() {
    local venv_dir="${1:-${BUILD_DIR}/venv}"
    shift || true

    # uv caches under ~/.cache; force it into our writable cache volume.
    set_default UV_CACHE_DIR ${CACHE_DIR}/uv
    export UV_CACHE_DIR
    mkdir -p ${UV_CACHE_DIR}

    # pip tries ~/.cache/pip; redirect it as well to avoid permission warnings.
    set_default PIP_CACHE_DIR ${CACHE_DIR}/pip
    export PIP_CACHE_DIR
    mkdir -p ${PIP_CACHE_DIR}

    python3 -m venv "${venv_dir}"
    # shellcheck disable=SC1090
    source "${venv_dir}/bin/activate"
    python3 -m pip install uv
    python3 -m uv pip install -r "${SOURCE_DIR}/tools/requirements.txt"
    python3 -m uv pip install --force-reinstall ${SOURCE_DIR} || true
    if test "$#" -gt 0
    then
        python3 -m uv pip install -e "$@"
    fi
}

parse_from_cmakecache()
{
    if test -e "${CMAKECACHE_PATH}"
    then
        grep "^$1:" "${CMAKECACHE_PATH}" | cut -d'=' -f2 || true
    fi
}

parse_from_cmake_args()
{
    local var_name="$1"
    shift

    printf '%s\n' "$*" |
        sed -n "s/.*-D[[:space:]]*${var_name}=\\([^[:space:]]*\\).*/\\1/p" |
        head -n 1
}

cache_var_matches()
{
    local var_pattern="$1"
    local expected_value="${2:-ON}"

    if test -e "${CMAKECACHE_PATH}"
    then
        grep -Eq "^${var_pattern}:.*=${expected_value}$" "${CMAKECACHE_PATH}"
    fi
}

wait_until_end()
{
    if cache_var_matches "TEST_BL1_MAIN"
    then
        set_default ENDMARKER "*** End of BL1_MAIN test suites ***"
    elif cache_var_matches "TEST_BL1_LOADER"
    then
        set_default ENDMARKER "*** End of BL1_LOADER test suites ***"
    elif cache_var_matches "TEST_NS" || cache_var_matches "TEST_NS_.*" ||
         cache_var_matches "TFM_NS_REG_TEST"
    then
        set_default ENDMARKER "*** End of Non-secure test suites ***"
    elif cache_var_matches "TEST_S" || cache_var_matches "TEST_S_.*" ||
         cache_var_matches "TFM_S_REG_TEST"
    then
        set_default ENDMARKER "*** End of Secure test suites ***"
    elif cache_var_matches "TFM_PARTITION_FIRMWARE_UPDATE"
    then
        set_default ENDMARKER "Tests Passed  : 1"
    else
        set_default ENDMARKER "Non-Secure system starting..."
    fi

    while (! grep -R "${ENDMARKER}" $1 &>/dev/null)
    do
        sleep 0.1
    done

    if ! grep -R "${ENDMARKER}" $1 &>/dev/null
    then
        warn "TIMEOUT"
    fi
}

get_unused_port()
{
    ruby -e 'require "socket";
             preferred_port = ARGV[0].nil? || ARGV[0].empty? ? 7100 : Integer(ARGV[0])

             begin
             TCPServer.new("127.0.0.1", preferred_port).close
             puts preferred_port
             rescue Errno::EADDRINUSE
             puts Addrinfo.tcp("", 0).bind { |s| s.local_address.ip_port }
             end' "$@"
}

is_valid_port() {
    [[ "$1" =~ ^[0-9]+$ ]] && (( $1 >= 1 && $1 <= 65535 ))
}

# Usage:
#   get_repo_changes name-only   "$GIT_BEFORE_TAG" "$GIT_TAG" [EXCLUDE_PATH ...]
#   get_repo_changes full        "$GIT_BEFORE_TAG" "$GIT_TAG" [EXCLUDE_PATH ...]
#
# Output:
#   - name-only: newline-separated paths (repo-relative), with updated submodule
#                paths expanded
#   - full: unified diff, including diffs for updated submodules with
#           headers/prefixes adjusted
#
# Notes:
#   - Newly added or removed submodules are not expanded to their full contents.
#     Only updates to an existing submodule in both refs are expanded.
get_repo_changes() {
  local mode="${1:?mode must be 'name-only' or 'full'}"
  local before_ref="${2:?before ref required}"
  local after_ref="${3:?after ref required}"
  shift 3

  local exclude_specs=()
  while [ "$#" -gt 0 ]; do
    if [ -n "$1" ]; then
      exclude_specs+=(":(exclude)$1")
    fi
    shift
  done

  local diff_pathspec=()
  if [ "${#exclude_specs[@]}" -gt 0 ]; then
    diff_pathspec+=(-- . "${exclude_specs[@]}")
  fi

  local empty_tree="4b825dc642cb6eb9a060e54bf8d69288fbee4904"

  # ---------- helpers ----------

  _is_submodule_path() {
    local p="$1"
    [ -f "${SOURCE_DIR}/.gitmodules" ] || return 1
    git -C "${SOURCE_DIR}" config -f .gitmodules --get-regexp '^submodule\..*\.path$' 2>/dev/null \
      | awk '{print $2}' \
      | grep -Fxq -- "$p"
  }

  # Resolve gitlink SHA for a submodule at a superproject ref
  _sub_sha_at_ref() {
    local ref="$1" path_rel="$2"
    git -C "${SOURCE_DIR}" ls-tree -z "$ref" -- "$path_rel" 2>/dev/null \
      | tr '\0' '\n' \
      | awk -v p="$path_rel" '
          $1=="160000" && $2=="commit" && $4==p { print $3 }
        '
  }

  _sub_has_obj() {
    local subdir="$1" obj="$2"
    [ "$obj" = "$empty_tree" ] && return 0
    git -C "$subdir" cat-file -e "${obj}^{commit}" 2>/dev/null
  }

  _emit_submodule_name_only() {
    local path_rel="$1"
    local subdir="${SOURCE_DIR}/${path_rel}"

    local a b
    a="$(_sub_sha_at_ref "$before_ref" "$path_rel")"
    b="$(_sub_sha_at_ref "$after_ref"  "$path_rel")"

    # Only expand updates to an existing submodule. Initial adds/removals should
    # not cause all submodule files to be treated as changed.
    [ -n "$a" ] || return 0
    [ -n "$b" ] || return 0
    [ "$a" = "$b" ] && return 0

    [ -e "${subdir}/.git" ] || return 0
    _sub_has_obj "$subdir" "$a" || return 0
    _sub_has_obj "$subdir" "$b" || return 0

    git -C "$subdir" diff --name-only --no-ext-diff "$a" "$b" \
      | awk -v root="$SOURCE_DIR" -v p="$path_rel" 'NF { print root "/" p "/" $0 }'
  }

  _emit_submodule_full_diff() {
    local path_rel="$1"
    local subdir="${SOURCE_DIR}/${path_rel}"

    local a b
    a="$(_sub_sha_at_ref "$before_ref" "$path_rel")"
    b="$(_sub_sha_at_ref "$after_ref"  "$path_rel")"

    # Only expand updates to an existing submodule. Initial adds/removals should
    # not cause all submodule files to be treated as changed.
    [ -n "$a" ] || return 0
    [ -n "$b" ] || return 0
    [ "$a" = "$b" ] && return 0

    [ -e "${subdir}/.git" ] || return 0
    _sub_has_obj "$subdir" "$a" || return 0
    _sub_has_obj "$subdir" "$b" || return 0

    git -C "$subdir" diff --no-ext-diff "$a" "$b" \
      | sed -E "s~^([+-]{3}[[:space:]]+)(a/|b/)?~\1\2${SOURCE_DIR}/${path_rel}/~"
  }

  # ---------- driver ----------

  case "$mode" in
    name-only)
      git -C "${SOURCE_DIR}" diff --name-only "${before_ref}..${after_ref}" "${diff_pathspec[@]}" \
      | while IFS= read -r p; do
          [ -n "$p" ] || continue
          if _is_submodule_path "$p"; then
            _emit_submodule_name_only "$p"
          elif [ -f "${SOURCE_DIR}/$p" ]; then
            printf '%s\n' "${SOURCE_DIR}/$p"
          fi
        done
      ;;
    full)
      git -C "${SOURCE_DIR}" diff --no-ext-diff "${before_ref}..${after_ref}" "${diff_pathspec[@]}" \
        | sed -E "s~^([+-]{3}[[:space:]]+)(a/|b/)?~\1\2${SOURCE_DIR}/~"

      git -C "${SOURCE_DIR}" diff --name-only "${before_ref}..${after_ref}" "${diff_pathspec[@]}" \
      | while IFS= read -r p; do
          [ -n "$p" ] || continue
          _is_submodule_path "$p" || continue
          _emit_submodule_full_diff "$p"
        done
      ;;
    *)
      echo "ERROR: unknown mode '$mode'" >&2
      return 2
      ;;
  esac
}

wait_for_gdb() {
    local host="$1"
    local port="$2"
    local timeout="${3:-30}"   # seconds (default 30)
    local interval="${4:-1}"   # seconds (default 1)

    local elapsed=0

    while [ "$elapsed" -lt "$timeout" ]; do
        if gdb-multiarch -q --batch -ex "target remote $host:$port" --ex "disconnect" &>/dev/null; then
            return 0
        fi
        sleep "$interval"
        elapsed=$((elapsed + interval))
    done

    return 1
}

prompt_input() {
    local prompt_message="$1"
    local var_name="$2"

    read -r -p "$prompt_message: " input
    printf -v "$var_name" '%s' "$input"
}

set_default HOST "127.0.0.1"

set_default CACHE_DIR /tmp/$USER/cache
set_default FVP_BIN_DIR /opt/arm/fvp/bin

set_default BUILD_DIR ${SOURCE_DIR}/build
set_default RUN_DIR ${BUILD_DIR}/run
set_default UART_LOG_DIR ${RUN_DIR}/uart
set_default LOG_DIR $(mktemp -d)
set_default NS_BUILD_DIR ${BUILD_DIR}/build_test

mkdir -p ${CACHE_DIR}
mkdir -p ${SOURCE_DIR}
mkdir -p ${BUILD_DIR}
mkdir -p ${RUN_DIR}
mkdir -p ${UART_LOG_DIR}
mkdir -p ${LOG_DIR}
mkdir -p ${NS_BUILD_DIR}

CACHE_DIR=$(realpath ${CACHE_DIR})
RUN_DIR=$(realpath ${RUN_DIR})
UART_LOG_DIR=$(realpath ${UART_LOG_DIR})
LOG_DIR=$(realpath ${LOG_DIR})

set_default LOG_PATH ${LOG_DIR}/log.txt
export LOG_PATH
if ! test -e ${LOG_PATH}
then
    echo "Logging to ${LOG_PATH}"
fi

set_default CODE_COVERAGE_INFO_FILE "${RUN_DIR}/coverage.info"
set_default CODE_COVERAGE_XML_FILE "${RUN_DIR}/coverage/coverage.xml"
set_default CODE_COVERAGE_HTML_DIR "${RUN_DIR}/coverage/html"
SOURCE_DIR=$(realpath ${SOURCE_DIR})
BUILD_DIR=$(realpath ${BUILD_DIR})
NS_BUILD_DIR=$(realpath ${NS_BUILD_DIR})

export CACHE_DIR
export SOURCE_DIR
export BUILD_DIR
export NS_BUILD_DIR

if ! test -z "${CLEAN}"
then
    rm -rf ${NS_BUILD_DIR}/*
    rm -rf ${BUILD_DIR}/*
fi

mkdir -p ${BUILD_DIR}
mkdir -p ${NS_BUILD_DIR}

set_default GIT_TAG HEAD
set_default GIT_BEFORE_TAG ${GIT_TAG}~1

CMAKECACHE_PATH=${BUILD_DIR}/build-spe/CMakeCache.txt
if test -e ${CMAKECACHE_PATH}
then
    TFM_PLATFORM=$(parse_from_cmakecache TFM_PLATFORM)
    TFM_GENERATE_CORIM_REFERENCE_VALUES=$(parse_from_cmakecache TFM_GENERATE_CORIM_REFERENCE_VALUES)
else
    TFM_PLATFORM=$(parse_from_cmake_args TFM_PLATFORM "$@")
    TFM_GENERATE_CORIM_REFERENCE_VALUES=$(parse_from_cmake_args TFM_GENERATE_CORIM_REFERENCE_VALUES "$@")
fi

TARGET_DIR=${SOURCE_DIR}/platform/ext/target/
if test -e "${TARGET_DIR}"
then
    if test -e "${TARGET_DIR}/${TFM_PLATFORM}/cpuarch.cmake"
    then
        PLATFORM_DIR="${TARGET_DIR}/${TFM_PLATFORM}"
    else
        PLATFORM_DIR=$(find "${TARGET_DIR}" -type f -name "platform_name.txt" -print0 |
                       while IFS= read -r -d '' file; do
                           if grep -Fxq -- "${TFM_PLATFORM}" "$file"; then
                               echo "$file"
                               break
                           fi
                       done)

        if test -z "${PLATFORM_DIR}"
        then
            PLATFORM_DIR="$(find "${TARGET_DIR}" -wholename "*${TFM_PLATFORM}/cpuarch.cmake")"
        fi

        if ! test -z "${PLATFORM_DIR}"
        then
            PLATFORM_DIR="$(dirname ${PLATFORM_DIR})"
        fi
    fi

    if ! test -z "${PLATFORM_DIR}"
    then
        TFM_PLATFORM="$(echo "${PLATFORM_DIR}" | sed "s~${TARGET_DIR}~~g")"
    fi
fi

set_default FLASH_IMAGE ${BUILD_DIR}/bin/flash.bin
