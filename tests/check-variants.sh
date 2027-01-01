#!/bin/sh
# Load feature combinations that can compile but fail kernel verification.
# Uses temporary objects only. No XDP attachment or map pinning.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/common"
cc=${CC:-clang}
iter_flag=-DXDPFW_BPF_ITER_NUM_PROBED
if printf '#include <linux/bpf.h>\nint x = sizeof(struct bpf_iter_num);\n' | "$cc" -Isrc -target bpf -x c -fsyntax-only - >/dev/null 2>&1; then
    iter_flag="$iter_flag -DHAVE_BPF_ITER_NUM"
fi
"$cc" -O2 -Wall -Wextra -Werror tests/verifier.c -o "$tmp/verifier" -lbpf

variant() {
    name=$1
    shift
    sed -E "$@" src/common/config.h > "$tmp/common/config.h"
    "$cc" -I"$tmp" -Isrc $iter_flag -g -O2 -DXDPFW_MEM_TIER=1 -mcpu="${BPF_CPU:-v4}" \
        -target bpf -c src/xdp/prog.c -o "$tmp/$name.o"
}

variant no-logging '/^#define ENABLE_FILTER_LOGGING/d'
variant no-logging-loop -e '/^#define (ENABLE_FILTER_LOGGING|USE_BPF_FOR)$/d'
variant no-logging-percpu -e '/^#define ENABLE_FILTER_LOGGING/d' -e '1i#define ENABLE_PERCPU_LRU'
variant no-logging-loop-percpu -e '/^#define (ENABLE_FILTER_LOGGING|USE_BPF_FOR)$/d' -e '1i#define ENABLE_PERCPU_LRU'
variant tcp-peer-only 's/^#define (OUTBOUND_BYPASS_ALLOW_IP_TIME|ABUSE_STRIKE_THRESHOLD) .*/#define \1 0/'
variant no-unconnected-udp '/^#define ENABLE_OUTBOUND_UDP_UNCONN$/d'
variant no-filters '/^#define ENABLE_(FILTERS|ALLOW_CACHE|TCP_INBOUND_SOCK_CHECK|OUTBOUND_BYPASS)([[:space:]]|$)/d'
variant no-cache '/^#define ENABLE_ALLOW_CACHE/d'
variant ipv6-host '/^#define ENABLE_IPV6_PREFIX64_TRACKING/d'
variant ipv4 '/^#define ENABLE_(IPV6|NDP_FILTER)/d'
variant no-udp-junk '/^#define ENABLE_(UDP_JUNK_FILTER|QUIC_PREFILTER|WG_PREFILTER)/d'
variant no-tcp-junk -e '/^#define ENABLE_TCP_JUNK_FILTER/d' \
    -e 's/^#define (TCP_SYN_(IP|GLOBAL)_MAX_PPS) .*/#define \1 0/'
variant quic-global-only -e '/^#define ENABLE_WG_PREFILTER/d' -e 's/^#define (TCP_SYN_(IP|GLOBAL)_MAX_PPS|ICMP_IP_MAX_PPS) .*/#define \1 0/' \
    -e '1i#define QUIC_INITIAL_GLOBAL_MAX_PPS 500'
variant wg-global-only -e '/^#define ENABLE_QUIC_PREFILTER/d' -e 's/^#define (TCP_SYN_(IP|GLOBAL)_MAX_PPS|ICMP_IP_MAX_PPS) .*/#define \1 0/' \
    -e '1i#define QUIC_INITIAL_GLOBAL_MAX_PPS 500'
variant syn-global-only '1i#define QUIC_INITIAL_GLOBAL_MAX_PPS 0'
variant no-icmp-policy -e '/^#define ENABLE_(ARP|NDP)_FILTER/d' \
    -e 's/^#define (ICMP_(IP|GLOBAL)_MAX_PPS) .*/#define \1 0/'
"$tmp/verifier" "$tmp"/*.o
