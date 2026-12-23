#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later

set -eu

if [ "${1:-}" != "--test-inner" ]; then
        exec sh "$(dirname "$0")/test-env.sh" sh "$0" --test-inner "$@"
fi
shift
for tool in swtpm tpm2_nvdefine; do
        command -v "$tool" >/dev/null || exit 77
done

test_binary=$1
test_dir=$(mktemp -d /tmp/platformd-startup.XXXXXX)
test_pid=
cleanup() {
        if [ -n "$test_pid" ]; then
                if command -v swtpm_ioctl >/dev/null; then
                        timeout 3 swtpm_ioctl --unix "$test_dir/tpm.sock.ctrl" -s || kill -KILL "$test_pid" 2>/dev/null || :
                else
                        kill "$test_pid" 2>/dev/null || :
                fi
                wait "$test_pid" || :
        fi
        rm -rf -- "$test_dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

swtpm socket --tpm2 --tpmstate "dir=$test_dir" \
        --server "type=unixio,path=$test_dir/tpm.sock" \
        --ctrl "type=unixio,path=$test_dir/tpm.sock.ctrl" \
        --flags not-need-init,startup-clear &
test_pid=$!
i=0
while [ ! -S "$test_dir/tpm.sock" ]; do
        i=$((i + 1))
        [ "$i" -lt 100 ]
        sleep 0.01
done
export TSS2_TCTI="swtpm:path=$test_dir/tpm.sock"
export TPM2TOOLS_TCTI="$TSS2_TCTI"

"$test_binary" missing
tpm2_nvdefine 0x01800001 -C o -s 32 \
        -a 'ownerread|ownerwrite|authread|authwrite|nt=extend|clear_stclear|no_da'
"$test_binary" valid
"$test_binary" valid
