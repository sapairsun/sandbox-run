#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANBOX_RUN="${ROOT_DIR}/build/sanbox-run"
ARGDUMP="${ROOT_DIR}/build/tests/argdump"
MEMHOG="${ROOT_DIR}/build/tests/memhog"
OUTPUT_BIN="${ROOT_DIR}/tests/output.bin"
DELETE_TARGET="${ROOT_DIR}/tests/delete-me.txt"
HOME_SOURCE_DIR="${ROOT_DIR}/tests/home-data"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "tests require Linux" >&2
  exit 1
fi

if ! grep -q ' - cgroup2 ' /proc/self/mountinfo && ! grep -q ' - cgroup ' /proc/self/mountinfo; then
  echo "cgroup is required" >&2
  exit 1
fi

assert_contains() {
  local haystack="$1"
  local needle="$2"

  if [[ "${haystack}" != *"${needle}"* ]]; then
    echo "assertion failed: expected to find '${needle}'" >&2
    echo "actual output:" >&2
    echo "${haystack}" >&2
    exit 1
  fi
}

echo "[test] argument passthrough"
arg_output="$("${SANBOX_RUN}" "${ARGDUMP}" "hello world" "--flag=abc" "x=y")"
assert_contains "${arg_output}" "argv[0]=${ARGDUMP}"
assert_contains "${arg_output}" "argv[1]=hello world"
assert_contains "${arg_output}" "argv[2]=--flag=abc"
assert_contains "${arg_output}" "argv[3]=x=y"

echo "[test] shell mode"
shell_output="$("${SANBOX_RUN}" --shell -lc 'printf "shell-mode-ok\n"; printf "%s\n" "$SANBOX_RUN_ACTIVE"; printf "%s\n" "$SANBOX_CGROUP_BACKEND"' 2>&1)"
assert_contains "${shell_output}" "=== sanbox-run shell ==="
assert_contains "${shell_output}" "root.mount:"
assert_contains "${shell_output}" "root.fs:"
assert_contains "${shell_output}" "home.map:"
assert_contains "${shell_output}" "shell-mode-ok"
assert_contains "${shell_output}" "1"

shell_prompt_output="$(
  printf 'printf "%s\\n" "$PS1"\nexit\n' | "${SANBOX_RUN}" --shell 2>&1
)"
assert_contains "${shell_prompt_output}" "root@sandbox-shell:"
if [[ "${shell_prompt_output}" == *"(base)"* ]]; then
  echo "expected shell prompt without conda base prefix" >&2
  echo "${shell_prompt_output}" >&2
  exit 1
fi

echo "[test] inspect mode"
inspect_output="$("${SANBOX_RUN}" --inspect)"
assert_contains "${inspect_output}" "=== sanbox-run inspect ==="
assert_contains "${inspect_output}" "cgroup.backend="
assert_contains "${inspect_output}" "root.mount="
assert_contains "${inspect_output}" "root.fs="
assert_contains "${inspect_output}" "home.map="

echo "[test] json inspect mode"
json_inspect_output="$("${SANBOX_RUN}" --json-inspect)"
JSON_INSPECT_OUTPUT="${json_inspect_output}" python3 - <<'PY'
import json
import os

data = json.loads(os.environ["JSON_INSPECT_OUTPUT"])
assert "cgroup" in data
assert data["cgroup"]["backend"] in {"v1", "v2"}
assert "root" in data and "mount" in data["root"]
assert "home" in data and "map" in data["home"]
assert "limits" in data and "memory_max" in data["limits"]
assert "shell" in data and "path" in data["shell"]
PY

echo "[test] file size limit"
set +e
file_limit_output="$(
  SANBOX_FSIZE_MAX=1024 "${SANBOX_RUN}" /bin/bash -lc '
    /usr/bin/python3 - <<PY
with open("/tmp/output.bin", "wb") as f:
    f.write(b"x" * 4096)
PY
    status=$?
    if [[ -f /tmp/output.bin ]]; then
      wc -c < /tmp/output.bin
    fi
    exit $status
  ' 2>/dev/null
)"
python3_status=$?
set -e
if [[ ${python3_status} -eq 0 ]]; then
  echo "expected file size limit failure" >&2
  exit 1
fi
if [[ -n "${file_limit_output}" ]] && (( file_limit_output > 1024 )); then
  echo "file size limit was not enforced" >&2
  echo "${file_limit_output}" >&2
  exit 1
fi

echo "[test] host root read-only"
printf 'keep-me\n' > "${DELETE_TARGET}"
set +e
delete_output="$("${SANBOX_RUN}" /bin/bash -lc "cat '${DELETE_TARGET}' && rm -f '${DELETE_TARGET}'" 2>&1)"
delete_status=$?
set -e
assert_contains "${delete_output}" "keep-me"
if [[ ${delete_status} -eq 0 ]]; then
  echo "expected host root deletion to fail" >&2
  exit 1
fi
if [[ ! -f "${DELETE_TARGET}" ]]; then
  echo "host file was deleted unexpectedly" >&2
  exit 1
fi

set +e
root_ro_output="$("${SANBOX_RUN}" /bin/bash -lc 'touch /.__sanbox-ro-test' 2>&1)"
root_ro_status=$?
set -e
if [[ ${root_ro_status} -eq 0 ]]; then
  echo "expected / to be read-only" >&2
  exit 1
fi

root_mounts_output="$("${SANBOX_RUN}" /bin/bash -lc 'grep " / " /proc/mounts')"
assert_contains "${root_mounts_output}" " ro,"
if [[ "${root_mounts_output}" == *" rw,"* ]]; then
  echo "expected / mount entries to stay read-only" >&2
  echo "${root_mounts_output}" >&2
  exit 1
fi

echo "[test] home redirection"
rm -rf "${HOME_SOURCE_DIR}"
mkdir -p "${HOME_SOURCE_DIR}"
printf 'from-host\n' > "${HOME_SOURCE_DIR}/hello.txt"
home_output="$(
  SANBOX_HOME_SOURCE="${HOME_SOURCE_DIR}" \
  SANBOX_HOME_TARGET="/root" \
  "${SANBOX_RUN}" /bin/bash -lc '
    echo "HOME=$HOME"
    cat "$HOME/hello.txt"
    printf "created-in-sandbox\n" > "$HOME/created.txt"
  '
)"
assert_contains "${home_output}" "HOME=/root"
assert_contains "${home_output}" "from-host"
if [[ ! -f "${HOME_SOURCE_DIR}/created.txt" ]]; then
  echo "sandbox did not write redirected home file" >&2
  exit 1
fi
assert_contains "$(cat "${HOME_SOURCE_DIR}/created.txt")" "created-in-sandbox"

echo "[test] memory limit"
set +e
memory_output="$(
  SANBOX_MEM_MAX=$((32 * 1024 * 1024)) SANBOX_SWAP_MAX=0 "${SANBOX_RUN}" /bin/bash -lc '
    if [[ -f /sys/fs/cgroup/cgroup.controllers ]]; then
      backend=v2
      path=$(cut -d: -f3 /proc/self/cgroup)
    else
      backend=v1
      path=$(awk -F: "$2 == \"memory\" { print \$3; exit }" /proc/self/cgroup)
      mount_point=$(awk "/ - cgroup / && /memory/ { print \$5; exit }" /proc/self/mountinfo)
    fi
    python3 - <<PY &
import time
x = bytearray(128 * 1024 * 1024)
print("allocated", len(x), flush=True)
time.sleep(3)
PY
    child=$!
    sleep 1
    if [[ "$backend" == "v2" ]]; then
      current=$(cat /sys/fs/cgroup$path/memory.current)
      max=$(cat /sys/fs/cgroup$path/memory.max)
    else
      current=$(cat "$mount_point$path/memory.usage_in_bytes")
      max=$(cat "$mount_point$path/memory.limit_in_bytes")
    fi
    echo "backend=$backend"
    echo "path=$path"
    echo "current=$current"
    echo "max=$max"
    wait $child
  '
)"
memory_status=$?
set -e
if [[ ${memory_status} -eq 0 ]]; then
  assert_contains "${memory_output}" "max=33554432"
  memory_current="$(printf '%s\n' "${memory_output}" | awk -F= '/^current=/{print $2}')"
  if [[ -z "${memory_current}" ]]; then
    echo "failed to read memory.current from sandbox" >&2
    echo "${memory_output}" >&2
    exit 1
  fi
  if (( memory_current > 33554432 )); then
    echo "memory.current exceeded limit" >&2
    echo "${memory_output}" >&2
    exit 1
  fi
fi

rm -f "${OUTPUT_BIN}" "${DELETE_TARGET}" /tmp/sanbox-memhog.log
rm -rf "${HOME_SOURCE_DIR}"
echo "[test] success"
