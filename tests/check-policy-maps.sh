#!/bin/sh
# Exercise live address and LPM updates using private kernel maps only.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/common"
sed '/^#define ENABLE_RODATA_MY_IP/d' src/common/config.h >"$tmp/common/config.h"
cc=${CC:-clang}
set -- -I"$tmp" -Isrc -O2 -DXDPFW_MEM_TIER=1
if [ "${UDP_SOCKET_ID:-0}" = 1 ]; then set -- "$@" -DXDPFW_UDP_SOCKET_ID; fi
"$cc" "$@" -g -target bpf -mcpu="${BPF_CPU:-v4}" -c src/xdp/prog.c -o "$tmp/prog.o"
"$cc" "$@" -DPOLICY_LOCK_PATH=\""$tmp/writer.lock"\" -ffunction-sections -Wl,--gc-sections tests/policy.c \
    src/loader/utils/config.c src/loader/utils/helpers.c src/loader/utils/xdp.c \
    src/loader/utils/stats.c src/loader/utils/logging.c src/loader/utils/audit.c src/loader/utils/blocks.c -lxdp -lbpf -lconfig -lelf -lz -o "$tmp/policy"
"$tmp/policy" "$tmp/prog.o"
