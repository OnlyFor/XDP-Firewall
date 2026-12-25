#!/bin/sh
# Keep the loader and packet mocks in separate translation units.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/common"
for policy in default no-bypass no-tcp-junk no-udp-junk; do
    echo "Checking TCP/UDP pruning ($policy)"
    rm -f "$tmp/common/config.h"
    if [ "$policy" = no-bypass ]; then
        sed '/^#define ENABLE_OUTBOUND_BYPASS[[:space:]]*$/d' src/common/config.h > "$tmp/common/config.h"
    elif [ "$policy" = no-tcp-junk ]; then
        sed -E -e '/^#define ENABLE_TCP_JUNK_FILTER/d' \
            -e 's/^#define (TCP_SYN_(IP|GLOBAL)_MAX_PPS) .*/#define \1 0/' \
            src/common/config.h > "$tmp/common/config.h"
    elif [ "$policy" = no-udp-junk ]; then
        sed -E '/^#define ENABLE_(UDP_JUNK_FILTER|QUIC_PREFILTER|WG_PREFILTER)/d' src/common/config.h > "$tmp/common/config.h"
    fi
    "${CC:-clang}" -I"$tmp" -Isrc -Imodules/xdp-tools/headers -Imodules/xdp-tools/lib/libbpf/src \
        -O2 -DXDPFW_MEM_TIER=1 -D__LIBXDP_STATIC__ -ffunction-sections -fdata-sections -Wl,--gc-sections \
        tests/tcp_pruning.c tests/pruning_rules.c src/loader/utils/config.c \
        src/loader/utils/helpers.c src/loader/utils/audit.c -lconfig -o "$tmp/pruning"
    "$tmp/pruning"
done
