CC = clang
ARCH := $(shell uname -m | sed 's/x86_64/x86/')
ifeq ($(filter aarch64 arm64,$(ARCH)),)
MCPU ?= $(or $(shell gcc -march=native -Q --help=target 2>/dev/null | awk '/-mtune=/{print $$NF; exit}'),native)
CPU_FLAGS := -march=$(MCPU) -mtune=$(MCPU)
else
MCPU ?= $(or $(shell gcc -mcpu=native -Q --help=target 2>/dev/null | awk '/-mcpu=/{print $$NF; exit}'),native)
CPU_FLAGS := -mcpu=$(MCPU)
endif

LIBXDP_STATIC ?= 1
CUSTOM_STATIC ?= 0

# Top-level directories.
BUILD_DIR = build
SRC_DIR = src
MODULES_DIR = modules

# Common directories.
COMMON_DIR = $(SRC_DIR)/common
ETC_DIR = /etc/xdpfw

# Project source directories.
LOADER_DIR = $(SRC_DIR)/loader
XDP_DIR = $(SRC_DIR)/xdp

RULE_ADD_DIR = $(SRC_DIR)/rule_add
RULE_DEL_DIR = $(SRC_DIR)/rule_del

# Additional build directories.
BUILD_LOADER_DIR = $(BUILD_DIR)/loader
BUILD_XDP_DIR = $(BUILD_DIR)/xdp
BUILD_RULE_ADD_DIR = $(BUILD_DIR)/rule_add
BUILD_RULE_DEL_DIR = $(BUILD_DIR)/rule_del
BUILD_TRACE_DIR = $(BUILD_DIR)/trace

# XDP Tools directories.
XDP_TOOLS_DIR = $(MODULES_DIR)/xdp-tools
XDP_TOOLS_HEADERS = $(XDP_TOOLS_DIR)/headers

# LibXDP and LibBPF directories.
LIBXDP_DIR = $(XDP_TOOLS_DIR)/lib/libxdp
LIBBPF_DIR = $(XDP_TOOLS_DIR)/lib/libbpf

LIBBPF_SRC = $(LIBBPF_DIR)/src

# LibBPF objects.
LIBBPF_OBJS = $(addprefix $(LIBBPF_SRC)/staticobjs/, $(notdir $(wildcard $(LIBBPF_SRC)/staticobjs/*.o)))

# LibXDP objects.
# To Do: Figure out why static objects produces errors relating to unreferenced functions with dispatcher.
# Note: Not sure why shared objects are acting like static objects here where we can link while building and then don't require them at runtime, etc.
LIBXDP_OBJS = $(addprefix $(LIBXDP_DIR)/sharedobjs/, $(notdir $(wildcard $(LIBXDP_DIR)/sharedobjs/*.o)))

# Loader directories.
LOADER_SRC = prog.c
LOADER_OUT = xdpfw

LOADER_UTILS_DIR = $(LOADER_DIR)/utils

# Loader utils.
LOADER_UTILS_CONFIG_SRC = config.c
LOADER_UTILS_CONFIG_OBJ = config.o

LOADER_UTILS_cli_SRC = cli.c
LOADER_UTILS_cli_OBJ = cli.o

LOADER_UTILS_XDP_SRC = xdp.c
LOADER_UTILS_XDP_OBJ = xdp.o

LOADER_UTILS_LOGGING_SRC = logging.c
LOADER_UTILS_LOGGING_OBJ = logging.o

LOADER_UTILS_STATS_SRC = stats.c
LOADER_UTILS_STATS_OBJ = stats.o

LOADER_UTILS_HELPERS_SRC = helpers.c
LOADER_UTILS_HELPERS_OBJ = helpers.o

LOADER_UTILS_AUDIT_SRC = audit.c
LOADER_UTILS_AUDIT_OBJ = audit.o

# Optional fully-static custom library paths (only used when CUSTOM_STATIC=1).
CUST_STATIC_OBJS ?= /opt/libs/libelf.a /usr/local/lib/libconfig.a /opt/libs/libz.a /usr/local/lib/libmimalloc.a
MIMALLOC_OBJ ?= /usr/local/lib/mimalloc.o

SYS_LIBS := $(or $(shell pkg-config --libs libconfig libelf zlib 2>/dev/null),-lconfig -lelf -lz)

# Loader objects.
LOADER_OBJS = $(BUILD_LOADER_DIR)/$(LOADER_UTILS_CONFIG_OBJ) $(BUILD_LOADER_DIR)/$(LOADER_UTILS_cli_OBJ) $(BUILD_LOADER_DIR)/$(LOADER_UTILS_XDP_OBJ) $(BUILD_LOADER_DIR)/$(LOADER_UTILS_LOGGING_OBJ) $(BUILD_LOADER_DIR)/$(LOADER_UTILS_STATS_OBJ) $(BUILD_LOADER_DIR)/$(LOADER_UTILS_HELPERS_OBJ) $(BUILD_LOADER_DIR)/$(LOADER_UTILS_AUDIT_OBJ)

ifeq ($(LIBXDP_STATIC), 1)
	LOADER_OBJS := $(LIBBPF_OBJS) $(LIBXDP_OBJS) $(LOADER_OBJS)
ifeq ($(CUSTOM_STATIC), 1)
	LOADER_OBJS += $(CUST_STATIC_OBJS)
endif
endif

# XDP directories.
XDP_SRC = prog.c
XDP_OBJ = xdp_prog.o
TRACE_DIR = $(SRC_DIR)/trace
TRACE_BPF_SRC = xdp_trace.bpf.c
TRACE_OBJ = xdp_trace.o
CAPTURE_OBJ = xdp_capture.o
TRACE_SRC = prog.c
TRACE_OUT = xdpfw-trace

# Rule common.
RULE_OBJS = $(BUILD_LOADER_DIR)/$(LOADER_UTILS_CONFIG_OBJ) $(BUILD_LOADER_DIR)/$(LOADER_UTILS_XDP_OBJ) $(BUILD_LOADER_DIR)/$(LOADER_UTILS_LOGGING_OBJ) $(BUILD_LOADER_DIR)/$(LOADER_UTILS_HELPERS_OBJ) $(BUILD_LOADER_DIR)/$(LOADER_UTILS_AUDIT_OBJ)

ifeq ($(LIBXDP_STATIC), 1)
	RULE_OBJS := $(LIBBPF_OBJS) $(LIBXDP_OBJS) $(RULE_OBJS)
ifeq ($(CUSTOM_STATIC), 1)
	RULE_OBJS += $(CUST_STATIC_OBJS)
endif
endif

# Rule add.
RULE_ADD_SRC = prog.c
RULE_ADD_OUT = xdpfw-add

RULE_ADD_UTILS_DIR = $(RULE_ADD_DIR)/utils

# Rule add utils.
RULE_ADD_UTILS_cli_SRC = cli.c
RULE_ADD_UTILS_cli_OBJ = cli.o

RULE_ADD_OBJS = $(BUILD_RULE_ADD_DIR)/$(RULE_ADD_UTILS_cli_OBJ)

# Rule delete.
RULE_DEL_SRC = prog.c
RULE_DEL_OUT = xdpfw-del

RULE_DEL_UTILS_DIR = $(RULE_DEL_DIR)/utils

# Rule delete utils.
RULE_DEL_UTILS_cli_SRC = cli.c
RULE_DEL_UTILS_cli_OBJ = cli.o

RULE_DEL_OBJS = $(BUILD_RULE_DEL_DIR)/$(RULE_DEL_UTILS_cli_OBJ)

# Includes.
INCS = -I $(SRC_DIR) -I /usr/include -I /usr/local/include

ifeq ($(LIBXDP_STATIC), 1)
	INCS += -I $(XDP_TOOLS_HEADERS) -I $(LIBBPF_SRC)
endif

# Memory tier auto-detection for BPF map capacities (override with MEM_TIER=1g|2g|4g|high when cross-compiling).
MEM_TIER ?= auto
ifeq ($(MEM_TIER), auto)
	MEM_TOTAL_KB := $(shell awk '/^MemTotal:/ {print $$2}' /proc/meminfo 2>/dev/null || echo 0)
	MEM_TIER_ID := $(shell awk -v kb="$(MEM_TOTAL_KB)" 'BEGIN { if (kb <= 0) print 1; else if (kb <= 1572864) print 1; else if (kb <= 3145728) print 2; else if (kb <= 6291456) print 3; else print 4 }')
else ifeq ($(MEM_TIER), 1g)
	MEM_TIER_ID := 1
else ifeq ($(MEM_TIER), 2g)
	MEM_TIER_ID := 2
else ifeq ($(MEM_TIER), 4g)
	MEM_TIER_ID := 3
else ifeq ($(MEM_TIER), high)
	MEM_TIER_ID := 4
else
	$(error Invalid MEM_TIER='$(MEM_TIER)' (expected auto, 1g, 2g, 4g, or high))
endif

# Abuse strike profile preset (override with ABUSE_PROFILE=relaxed|balanced|strict).
ABUSE_PROFILE ?= balanced
ifeq ($(ABUSE_PROFILE), relaxed)
	ABUSE_PROFILE_ID := 1
else ifeq ($(ABUSE_PROFILE), balanced)
	ABUSE_PROFILE_ID := 2
else ifeq ($(ABUSE_PROFILE), strict)
	ABUSE_PROFILE_ID := 3
else
	$(error Invalid ABUSE_PROFILE='$(ABUSE_PROFILE)' (expected relaxed, balanced, or strict))
endif

# Optional compile-time override for outbound ephemeral port range (e.g. `make OUTBOUND_PORT_MIN=38000 OUTBOUND_PORT_MAX=42999`).
OUTBOUND_PORT_FLAGS :=
ifdef OUTBOUND_PORT_MIN
	OUTBOUND_PORT_FLAGS += -DOUTBOUND_PORT_MIN=$(OUTBOUND_PORT_MIN)
endif
ifdef OUTBOUND_PORT_MAX
	OUTBOUND_PORT_FLAGS += -DOUTBOUND_PORT_MAX=$(OUTBOUND_PORT_MAX)
endif

# Automatically configure and persist host ephemeral port / TCP TIME_WAIT sysctls during `make install`
# (and enable `/usr/bin/xdpfw-port-tune` in systemd ExecStartPre). Pass `AUTO_TUNE_SYSCTL=0` to disable.
AUTO_TUNE_SYSCTL ?= 1
# Set `FORCE_UNIT=1` during `make install` to overwrite an existing /etc/systemd/system/xdpfw.service.
FORCE_UNIT ?= 0

# Flags.
# BPF ISA v4 requires Linux 6.6+ and Clang/LLVM 18+; override with `make xdp BPF_CPU=v3` for older kernels (Linux 5.18+).
BPF_CPU ?= v4
X86_FLAGS := $(if $(filter x86,$(ARCH)),-mprefer-vector-width=256)
HAVE_BPF_ITER_NUM := $(shell printf '#include <linux/bpf.h>\nint x = sizeof(struct bpf_iter_num);\n' | $(CC) $(INCS) -target bpf -x c -fsyntax-only - >/dev/null 2>&1 && echo 1 || echo 0)
BPF_ITER_NUM_FLAGS := -DXDPFW_BPF_ITER_NUM_PROBED $(if $(filter 1,$(HAVE_BPF_ITER_NUM)),-DHAVE_BPF_ITER_NUM,)

FLAGS = -g0 -O3 -ffast-math $(CPU_FLAGS) -flto -falign-functions=32 -falign-loops=32 $(X86_FLAGS) -DXDPFW_MEM_TIER=$(MEM_TIER_ID) -DABUSE_PROFILE=$(ABUSE_PROFILE_ID) $(OUTBOUND_PORT_FLAGS)
FLAGS_XDP = -g -O2 -mcpu=$(BPF_CPU) -DXDPFW_MEM_TIER=$(MEM_TIER_ID) -DABUSE_PROFILE=$(ABUSE_PROFILE_ID) $(OUTBOUND_PORT_FLAGS) $(BPF_ITER_NUM_FLAGS)
FLAGS_LOADER =
LOADER_LIBS =

ifeq ($(LIBXDP_STATIC), 1)
	FLAGS += -D__LIBXDP_STATIC__
ifeq ($(CUSTOM_STATIC), 1)
	FLAGS += -ftls-model=local-exec
	FLAGS_LOADER += -static $(MIMALLOC_OBJ)
else
	LOADER_LIBS += $(SYS_LIBS)
endif
else
	LOADER_LIBS += -lbpf -lxdp $(SYS_LIBS)
endif

# All chains.
all: loader xdp rule_add rule_del port-tune trace

# Rootless regression tests with mocked BPF maps/helpers.
TEST_FLAGS ?= -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
TEST_INCS = -I $(SRC_DIR) -I $(XDP_TOOLS_HEADERS) -I $(LIBBPF_SRC)

TEST_USER_FLAGS = $(TEST_INCS) $(TEST_FLAGS) -DXDPFW_MEM_TIER=$(MEM_TIER_ID) -DABUSE_PROFILE=$(ABUSE_PROFILE_ID) $(OUTBOUND_PORT_FLAGS) -D__LIBXDP_STATIC__ -ffunction-sections -fdata-sections -Wl,--gc-sections
TEST_USER_SRCS = $(LOADER_UTILS_DIR)/config.c $(LOADER_UTILS_DIR)/helpers.c $(LOADER_UTILS_DIR)/xdp.c $(LOADER_UTILS_DIR)/logging.c $(LOADER_UTILS_DIR)/audit.c

TESTS ?= userspace maps cli service local-ips blocks packets
TEST_TARGETS = $(addprefix test-,$(TESTS))

test: $(TEST_TARGETS)

test-userspace:
	mkdir -p $(BUILD_DIR)/tests
	$(CC) $(TEST_USER_FLAGS) -Wl,--wrap=strdup -DLOG_RECHECK_SEC=2 -o $(BUILD_DIR)/tests/userspace tests/userspace.c $(TEST_USER_SRCS) $(LOADER_UTILS_DIR)/stats.c -lconfig
	$(BUILD_DIR)/tests/userspace

test-maps:
	mkdir -p $(BUILD_DIR)/tests
	$(CC) $(TEST_USER_FLAGS) -o $(BUILD_DIR)/tests/maps tests/maps.c $(TEST_USER_SRCS) $(LOADER_UTILS_DIR)/blocks.c $(RULE_DEL_UTILS_DIR)/cli.c -lconfig
	$(BUILD_DIR)/tests/maps

test-cli:
	mkdir -p $(BUILD_DIR)/tests
	$(CC) $(TEST_USER_FLAGS) -o $(BUILD_DIR)/tests/cli tests/cli.c $(TEST_USER_SRCS) $(LOADER_UTILS_DIR)/blocks.c $(RULE_ADD_UTILS_DIR)/cli.c -lconfig
	$(BUILD_DIR)/tests/cli

test-service:
	mkdir -p $(BUILD_DIR)/tests
	$(CC) $(TEST_USER_FLAGS) -o $(BUILD_DIR)/tests/service tests/service.c
	$(BUILD_DIR)/tests/service

test-local-ips:
	mkdir -p $(BUILD_DIR)/tests
	$(CC) $(TEST_USER_FLAGS) -o $(BUILD_DIR)/tests/local_ips tests/local_ips.c
	$(BUILD_DIR)/tests/local_ips
	$(CC) $(TEST_USER_FLAGS) -DTEST_MAP_IPS -o $(BUILD_DIR)/tests/local_ips_map tests/local_ips.c
	$(BUILD_DIR)/tests/local_ips_map

test-blocks:
	mkdir -p $(BUILD_DIR)/tests
	$(CC) $(TEST_USER_FLAGS) -o $(BUILD_DIR)/tests/blocks tests/blocks.c
	$(BUILD_DIR)/tests/blocks

test-packets: test-packets-outbound test-packets-prefilter test-packets-abuse

test-packets-outbound:
	mkdir -p $(BUILD_DIR)/tests
	$(CC) $(TEST_INCS) $(TEST_FLAGS) -DXDPFW_MEM_TIER=$(MEM_TIER_ID) -DABUSE_PROFILE=$(ABUSE_PROFILE_ID) $(OUTBOUND_PORT_FLAGS) -D__LIBXDP_STATIC__ -Wno-pass-failed -o $(BUILD_DIR)/tests/packets_outbound tests/packets_outbound.c
	$(BUILD_DIR)/tests/packets_outbound

test-packets-prefilter:
	mkdir -p $(BUILD_DIR)/tests
	$(CC) $(TEST_INCS) $(TEST_FLAGS) -DXDPFW_MEM_TIER=$(MEM_TIER_ID) -DABUSE_PROFILE=$(ABUSE_PROFILE_ID) $(OUTBOUND_PORT_FLAGS) -D__LIBXDP_STATIC__ -Wno-pass-failed -o $(BUILD_DIR)/tests/packets_prefilter tests/packets_prefilter.c
	$(BUILD_DIR)/tests/packets_prefilter

test-packets-abuse:
	mkdir -p $(BUILD_DIR)/tests
	$(CC) $(TEST_INCS) $(TEST_FLAGS) -DXDPFW_MEM_TIER=$(MEM_TIER_ID) -DABUSE_PROFILE=$(ABUSE_PROFILE_ID) $(OUTBOUND_PORT_FLAGS) -D__LIBXDP_STATIC__ -Wno-pass-failed -o $(BUILD_DIR)/tests/packets_abuse tests/packets_abuse.c
	$(BUILD_DIR)/tests/packets_abuse

# Check both rule loops and both LRU layouts without attaching or pinning. Requires
# system libbpf development files and permission to load BPF programs.
check-verifier:
	mkdir -p $(BUILD_DIR)/tests/common
	$(CC) -O2 -Wall -Wextra -Werror tests/verifier.c -o $(BUILD_DIR)/tests/verifier -lbpf
	sed -E '/^[[:space:]]*#[[:space:]]*define[[:space:]]+(ENABLE_PERCPU_LRU|USE_BPF_FOR|USE_NEW_LOOP)\>/d' $(COMMON_DIR)/config.h > $(BUILD_DIR)/tests/common/config.h
	@set -e; set --; \
	for loop in bpf_for bpf_loop; do \
		iter=""; if [ "$$loop" = bpf_for ]; then iter=-DUSE_BPF_FOR; fi; \
		for mode in shared percpu; do \
			opt=""; if [ "$$mode" = percpu ]; then opt=-DENABLE_PERCPU_LRU; fi; \
			obj="$(BUILD_DIR)/tests/$$loop-$$mode.o"; \
			$(CC) -I $(BUILD_DIR)/tests $(INCS) $(FLAGS_XDP) -DUSE_NEW_LOOP $$iter $$opt -target bpf -c $(XDP_DIR)/$(XDP_SRC) -o "$$obj"; \
			set -- "$$@" "$$obj"; \
		done; \
	done; \
	$(BUILD_DIR)/tests/verifier "$$@"

# Build BPF with strict warnings and syntax-check all userspace consumers of the same config.
# Tune for low-core / low-RAM hosts:
#   make check-configs-fast                              (7 orthogonal core variants)
#   make check-configs CHECK_USER=0                      (XDP BPF compile only, ~8x faster)
#   make check-configs CONFIG_FILTER="pure-filter|quic"  (ERE filter by variant name)
#   make check-configs CHECK_CONFIGS_JOBS=1              (limit concurrency on 1 GiB VPS)
USER_SOURCES = $(LOADER_DIR)/*.c $(LOADER_UTILS_DIR)/*.c $(RULE_ADD_DIR)/*.c $(RULE_ADD_UTILS_DIR)/*.c $(RULE_DEL_DIR)/*.c $(RULE_DEL_UTILS_DIR)/*.c
CHECK_USER ?= 1
CHECK_CONFIGS_TIER ?= full
CHECK_CONFIGS_JOBS ?= $(shell nproc 2>/dev/null || echo 1)
CONFIG_FILTER ?=

check-configs-fast:
	$(MAKE) check-configs CHECK_CONFIGS_TIER=fast

check-configs:
	@set -e; \
	tmp=$$(mktemp -d); \
	trap 'rm -rf "$$tmp"' EXIT; \
	jobs="$(CHECK_CONFIGS_JOBS)"; \
	case "$$jobs" in ''|*[!0-9]*) jobs=1 ;; esac; \
	if [ "$$jobs" -lt 1 ]; then jobs=1; fi; \
	pids=""; active=0; idx=0; matched=0; fail=0; \
	wait_batch() { \
		for p in $$pids; do wait "$$p" || fail=1; done; \
		pids=""; active=0; \
	}; \
	should_run() { \
		tier="$$1"; name="$$2"; \
		if [ "$(CHECK_CONFIGS_TIER)" = "fast" ] && [ "$$tier" != "fast" ]; then return 1; fi; \
		if [ -n "$(CONFIG_FILTER)" ] && ! printf '%s\n' "$$name" | grep -Eq "$(CONFIG_FILTER)"; then return 1; fi; \
		return 0; \
	}; \
	run_cfg() { \
		tier="$$1"; name="$$2"; mcpu="$$3"; extra="$$4"; shift 4; \
		should_run "$$tier" "$$name" || return 0; \
		matched=$$((matched + 1)); idx=$$((idx + 1)); \
		dir="$$tmp/job_$$idx"; \
		do_job() { \
			mkdir -p "$$dir/common"; \
			sed "$$@" $(COMMON_DIR)/config.h > "$$dir/common/config.h"; \
			$(CC) -I "$$dir" $(INCS) $(BPF_ITER_NUM_FLAGS) -g -O2 -Wall -Wextra -Werror -mcpu="$$mcpu" -target bpf -c -o /dev/null $(XDP_DIR)/$(XDP_SRC); \
			if [ "$(CHECK_USER)" != "0" ]; then \
				$(CC) -I "$$dir" $(INCS) $(if $(filter 1,$(LIBXDP_STATIC)),-D__LIBXDP_STATIC__) -fsyntax-only $(USER_SOURCES); \
				if [ "$$extra" = "abuse" ]; then \
					$(CC) -I "$$dir" $(TEST_INCS) -fsyntax-only tests/packets_abuse.c; \
				fi; \
			fi; \
			echo "[OK] check-configs: $$name"; \
		}; \
		if [ "$$jobs" -le 1 ]; then \
			do_job "$$@" || fail=1; \
		else \
			( do_job "$$@" ) & \
			pids="$$pids $$!"; active=$$((active + 1)); \
			if [ "$$active" -ge "$$jobs" ]; then wait_batch; fi; \
		fi; \
	}; \
	run_def() { \
		tier="$$1"; name="$$2"; mcpu="$$3"; shift 3; \
		should_run "$$tier" "$$name" || return 0; \
		matched=$$((matched + 1)); \
		if [ "$$jobs" -le 1 ]; then \
			$(CC) "$$@" $(INCS) $(BPF_ITER_NUM_FLAGS) -g -O2 -Wall -Wextra -Werror -mcpu="$$mcpu" -target bpf -c -o /dev/null $(XDP_DIR)/$(XDP_SRC) && echo "[OK] check-configs: $$name" || fail=1; \
		else \
			( $(CC) "$$@" $(INCS) $(BPF_ITER_NUM_FLAGS) -g -O2 -Wall -Wextra -Werror -mcpu="$$mcpu" -target bpf -c -o /dev/null $(XDP_DIR)/$(XDP_SRC) && echo "[OK] check-configs: $$name" ) & \
			pids="$$pids $$!"; active=$$((active + 1)); \
			if [ "$$active" -ge "$$jobs" ]; then wait_batch; fi; \
		fi; \
	}; \
	run_cfg fast "default (v4)" v4 none -e ''; \
	run_cfg full "no-ipv6-prefix64 (v4)" v4 none -e 's|^#define ENABLE_IPV6_PREFIX64_TRACKING|// #define ENABLE_IPV6_PREFIX64_TRACKING|'; \
	run_cfg full "no-ip-range-drop (v4)" v4 none -e 's|^#define ENABLE_IP_RANGE_DROP|// #define ENABLE_IP_RANGE_DROP|'; \
	run_cfg full "map-based local IPs (v4)" v4 none -e 's|^#define ENABLE_RODATA_MY_IP|// #define ENABLE_RODATA_MY_IP|'; \
	run_cfg fast "percpu-lru (v3)" v3 none -e 's|^// #define ENABLE_PERCPU_LRU|#define ENABLE_PERCPU_LRU|'; \
	run_cfg full "no-bpf-for + strict-no-sock (v3)" v3 none -e 's|^#define USE_BPF_FOR|// #define USE_BPF_FOR|' -e 's|^#define TCP_NO_SOCK_PASS_MAX_PPS .*|#define TCP_NO_SOCK_PASS_MAX_PPS 0|'; \
	run_cfg full "ipv4-only + bpf_loop (v4)" v4 none -e 's|^#define ENABLE_IPV6|// #define ENABLE_IPV6|' -e 's|^#define ENABLE_NDP_FILTER|// #define ENABLE_NDP_FILTER|' -e 's|^#define USE_BPF_FOR|// #define USE_BPF_FOR|'; \
	run_cfg fast "ipv4-only + no-logging (v4)" v4 none -e 's|^#define ENABLE_IPV6|// #define ENABLE_IPV6|' -e 's|^#define ENABLE_NDP_FILTER|// #define ENABLE_NDP_FILTER|' -e 's|^#define ENABLE_FILTER_LOGGING|// #define ENABLE_FILTER_LOGGING|'; \
	run_cfg fast "no-outbound-bypass (v4)" v4 none -e 's|^#define ENABLE_OUTBOUND_BYPASS|// #define ENABLE_OUTBOUND_BYPASS|'; \
	run_cfg full "no-tcp-junk + no-syn-rl (v4)" v4 none -e 's|^#define ENABLE_TCP_JUNK_FILTER|// #define ENABLE_TCP_JUNK_FILTER|' -e 's|^#define TCP_SYN_IP_MAX_PPS .*|#define TCP_SYN_IP_MAX_PPS 0|' -e 's|^#define TCP_SYN_GLOBAL_MAX_PPS .*|#define TCP_SYN_GLOBAL_MAX_PPS 0|'; \
	run_cfg full "junk-block-0 (v4)" v4 none -e 's|^#define JUNK_FILTER_BLOCK_TIME .*|#define JUNK_FILTER_BLOCK_TIME 0|'; \
	run_cfg full "no-udp-junk (v4)" v4 none -e 's|^#define ENABLE_UDP_JUNK_FILTER|// #define ENABLE_UDP_JUNK_FILTER|' -e 's|^#define ENABLE_QUIC_PREFILTER|// #define ENABLE_QUIC_PREFILTER|' -e 's|^#define ENABLE_WG_PREFILTER|// #define ENABLE_WG_PREFILTER|'; \
	run_cfg full "no-quic (v4)" v4 none -e 's|^#define ENABLE_QUIC_PREFILTER|// #define ENABLE_QUIC_PREFILTER|'; \
	run_cfg full "no-wg (v4)" v4 none -e 's|^#define ENABLE_WG_PREFILTER|// #define ENABLE_WG_PREFILTER|'; \
	run_cfg full "no-port-scan + unified-syn (v4)" v4 none -e 's|^#define PORT_SCAN_STRIKES .*|#define PORT_SCAN_STRIKES 0|' -e 's|^#define TCP_SYN_IP_COLD_MAX_PPS .*|#define TCP_SYN_IP_COLD_MAX_PPS 0|'; \
	run_cfg full "no-half-syn (v4)" v4 abuse -e 's|^#define ABUSE_WEIGHT_HALF_SYN .*|#define ABUSE_WEIGHT_HALF_SYN 0|'; \
	run_cfg full "no-abuse-strikes (v4)" v4 none -e 's|^#define ABUSE_STRIKE_THRESHOLD .*|#define ABUSE_STRIKE_THRESHOLD 0|'; \
	run_cfg full "syn-block-0 (v4)" v4 none -e 's|^#define TCP_SYN_IP_BLOCK_TIME .*|#define TCP_SYN_IP_BLOCK_TIME 0|'; \
	run_cfg fast "no-inbound-sock (v4)" v4 none -e 's|^#define ENABLE_TCP_INBOUND_SOCK_CHECK|// #define ENABLE_TCP_INBOUND_SOCK_CHECK|'; \
	run_cfg full "no-outbound-shield (v4)" v4 none -e 's|^#define OUTBOUND_BYPASS_ALLOW_IP_TIME .*|#define OUTBOUND_BYPASS_ALLOW_IP_TIME 0|'; \
	run_cfg fast "pure-filter (v4)" v4 none -e 's|^#define JUNK_FILTER_BLOCK_TIME .*|#define JUNK_FILTER_BLOCK_TIME 0|' -e 's|^#define UDP_JUNK_BLOCK_TIME .*|#define UDP_JUNK_BLOCK_TIME 0|' -e 's|^#define PORT_SCAN_STRIKES .*|#define PORT_SCAN_STRIKES 0|' -e 's|^#define ABUSE_STRIKE_THRESHOLD .*|#define ABUSE_STRIKE_THRESHOLD 0|' -e 's|^#define TCP_SYN_IP_BLOCK_TIME .*|#define TCP_SYN_IP_BLOCK_TIME 0|' -e 's|^#define ICMP_IP_BLOCK_TIME .*|#define ICMP_IP_BLOCK_TIME 0|' -e 's|^#define OUTBOUND_UDP_UNCONN_BLOCK_TIME .*|#define OUTBOUND_UDP_UNCONN_BLOCK_TIME 0|'; \
	run_cfg full "no-allow-cache (v4)" v4 none -e 's|^#define ENABLE_ALLOW_CACHE|// #define ENABLE_ALLOW_CACHE|'; \
	run_cfg fast "no-filters (v4)" v4 none -e 's|^#define ENABLE_FILTERS|// #define ENABLE_FILTERS|' -e 's|^#define ENABLE_ALLOW_CACHE|// #define ENABLE_ALLOW_CACHE|' -e 's|^#define ENABLE_OUTBOUND_BYPASS|// #define ENABLE_OUTBOUND_BYPASS|' -e 's|^#define ENABLE_TCP_INBOUND_SOCK_CHECK|// #define ENABLE_TCP_INBOUND_SOCK_CHECK|'; \
	run_cfg full "no-filters + unified-syn (v4)" v4 none -e 's|^#define ENABLE_FILTERS|// #define ENABLE_FILTERS|' -e 's|^#define ENABLE_ALLOW_CACHE|// #define ENABLE_ALLOW_CACHE|' -e 's|^#define ENABLE_OUTBOUND_BYPASS|// #define ENABLE_OUTBOUND_BYPASS|' -e 's|^#define ENABLE_TCP_INBOUND_SOCK_CHECK|// #define ENABLE_TCP_INBOUND_SOCK_CHECK|' -e 's|^#define TCP_SYN_IP_COLD_MAX_PPS .*|#define TCP_SYN_IP_COLD_MAX_PPS 0|'; \
	run_def full "mem-tier-1g (v4)" v4 -DXDPFW_MEM_TIER=1; \
	run_def full "custom-outbound-range-5000 (v4)" v4 -DOUTBOUND_PORT_MIN=38000 -DOUTBOUND_PORT_MAX=42999; \
	wait_batch; \
	if [ "$$matched" -eq 0 ]; then \
		echo "[ERROR] check-configs: no variants matched CONFIG_FILTER='$(CONFIG_FILTER)'" >&2; \
		exit 1; \
	fi; \
	exit "$$fail"

# Loader program.
loader: loader_utils
	$(CC) $(INCS) $(FLAGS) $(FLAGS_LOADER) -o $(BUILD_LOADER_DIR)/$(LOADER_OUT) $(LOADER_OBJS) $(LOADER_DIR)/$(LOADER_SRC) $(LOADER_UTILS_DIR)/service.c $(LOADER_UTILS_DIR)/blocks.c $(LOADER_LIBS)

loader_utils: loader_utils_config loader_utils_cli loader_utils_helpers loader_utils_xdp loader_utils_logging loader_utils_stats loader_utils_audit

loader_utils_audit:
	$(CC) $(INCS) $(FLAGS) -c -o $(BUILD_LOADER_DIR)/$(LOADER_UTILS_AUDIT_OBJ) $(LOADER_UTILS_DIR)/$(LOADER_UTILS_AUDIT_SRC)

loader_utils_config:
	$(CC) $(INCS) $(FLAGS) -c -o $(BUILD_LOADER_DIR)/$(LOADER_UTILS_CONFIG_OBJ) $(LOADER_UTILS_DIR)/$(LOADER_UTILS_CONFIG_SRC)

loader_utils_cli:
	$(CC) $(INCS) $(FLAGS) -c -o $(BUILD_LOADER_DIR)/$(LOADER_UTILS_cli_OBJ) $(LOADER_UTILS_DIR)/$(LOADER_UTILS_cli_SRC)

loader_utils_xdp:
	$(CC) $(INCS) $(FLAGS) -c -o $(BUILD_LOADER_DIR)/$(LOADER_UTILS_XDP_OBJ) $(LOADER_UTILS_DIR)/$(LOADER_UTILS_XDP_SRC)

loader_utils_logging:
	$(CC) $(INCS) $(FLAGS) -c -o $(BUILD_LOADER_DIR)/$(LOADER_UTILS_LOGGING_OBJ) $(LOADER_UTILS_DIR)/$(LOADER_UTILS_LOGGING_SRC)

loader_utils_stats:
	$(CC) $(INCS) $(FLAGS) -c -o $(BUILD_LOADER_DIR)/$(LOADER_UTILS_STATS_OBJ) $(LOADER_UTILS_DIR)/$(LOADER_UTILS_STATS_SRC)

loader_utils_helpers:
	$(CC) $(INCS) $(FLAGS) -c -o $(BUILD_LOADER_DIR)/$(LOADER_UTILS_HELPERS_OBJ) $(LOADER_UTILS_DIR)/$(LOADER_UTILS_HELPERS_SRC)

# XDP program.
# Set SKIP_KERNEL_CHECK=1 when cross-compiling for a different target kernel.
SKIP_KERNEL_CHECK ?= 0
# Set SKIP_NAT_CHECK=1 to skip checking host iptables/nftables for DNAT/REDIRECT/TPROXY rules.
# Set NAT_CHECK_WARN=1 to downgrade detected DNAT/REDIRECT/TPROXY rules from an error to a warning.
SKIP_NAT_CHECK ?= 0
NAT_CHECK_WARN ?= 0

XDP_CONFIG_CC = $(CC) $(INCS) $(FLAGS_XDP) -target bpf -include $(COMMON_DIR)/config.h -x c /dev/null
XDP_CONFIG_DEFS = $(XDP_CONFIG_CC) -E -dM

check-xdp-env:
	@if [ "$(SKIP_KERNEL_CHECK)" != "1" ]; then \
		krel=$$(uname -r); \
		kver=$$(echo "$$krel" | awk -F. '{printf "%d", $$1 * 1000 + $$2}'); \
		if [ "$$kver" -lt 5018 ]; then \
			echo "[ERROR] Kernel $$krel < 5.18 (bpf_xdp_get_buff_len/bpf_loop require Linux 5.18+; pass SKIP_KERNEL_CHECK=1 to bypass)." >&2; \
			exit 1; \
		fi; \
		if [ "$(BPF_CPU)" = "v4" ] && [ "$$kver" -lt 6006 ]; then \
			echo "[ERROR] BPF_CPU=v4 requires Linux 6.6+ (running $$krel). Rebuild with: make xdp BPF_CPU=v3" >&2; \
			exit 1; \
		fi; \
		if [ "$(BPF_CPU)" = "v4" ] && [ "$$kver" -lt 6015 ]; then \
			cmaj=$$($(CC) -dM -E - < /dev/null 2>/dev/null | awk '/#define __clang_major__ / {print $$3; exit}'); \
			if [ -n "$$cmaj" ] && [ "$$cmaj" -ge 21 ] && ! $(XDP_CONFIG_DEFS) | grep -q '^#define DISABLE_BPF_ACQ_REL'; then \
				echo "[ERROR] Clang $$cmaj with BPF_CPU=v4 emits native acquire/release atomics requiring Linux 6.15+ (running $$krel). Uncomment DISABLE_BPF_ACQ_REL in $(COMMON_DIR)/config.h or rebuild with BPF_CPU=v3." >&2; \
				exit 1; \
			fi; \
		fi; \
		if $(XDP_CONFIG_DEFS) | grep -q '^#define USE_BPF_FOR'; then \
			if [ "$$kver" -lt 6004 ]; then \
				echo "[ERROR] USE_BPF_FOR requires Linux 6.4+ (running $$krel). Comment out USE_BPF_FOR in $(COMMON_DIR)/config.h." >&2; \
				exit 1; \
			fi; \
			if [ ! -r /sys/kernel/btf/vmlinux ]; then \
				echo "[ERROR] USE_BPF_FOR requires CONFIG_DEBUG_INFO_BTF=y (/sys/kernel/btf/vmlinux missing). Comment out USE_BPF_FOR in $(COMMON_DIR)/config.h." >&2; \
				exit 1; \
			fi; \
		fi; \
	fi
	@if [ "$(SKIP_KERNEL_CHECK)" != "1" ] && [ "$(SKIP_NAT_CHECK)" != "1" ] && \
	    $(XDP_CONFIG_DEFS) | grep -Eq '^#define (ENABLE_TCP_INBOUND_SOCK_CHECK|ENABLE_PORT_SCAN_STRIKES)'; then \
		run_priv=""; \
		if [ "$$(id -u)" -ne 0 ]; then \
			if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then \
				run_priv="sudo -n"; \
			else \
				echo "[WARNING] Skipping DNAT/REDIRECT/TPROXY check (requires root or passwordless sudo; pass SKIP_NAT_CHECK=1 to silence)." >&2; \
				run_priv="NO_PRIV"; \
			fi; \
		fi; \
		if [ "$$run_priv" != "NO_PRIV" ]; then \
			PATH="$$PATH:/usr/local/sbin:/usr/sbin:/sbin"; export PATH; \
			read_rules() { $$run_priv "$$@" 2>/dev/null || echo "[WARNING] Cannot inspect $$*" >&2; }; \
			nat_hits=$$( { \
				found=0; \
				for tool in iptables ip6tables; do \
					command -v "$$tool" >/dev/null 2>&1 || continue; \
					found=1; \
					read_rules "$$tool" -t nat -S | grep -E -- '-j (DNAT|REDIRECT)\b' | grep -v -- '^-A OUTPUT ' | sed "s|^|  [$$tool/nat] |"; \
					read_rules "$$tool" -t mangle -S | grep -E -- '-j TPROXY\b' | sed "s|^|  [$$tool/mangle] |"; \
				done; \
				if command -v nft >/dev/null 2>&1; then \
					found=1; \
					read_rules nft list ruleset | awk ' \
						/^[[:space:]]*chain[[:space:]]/ { out=0; next } \
						/^[[:space:]]*\}/ { out=0; next } \
						/^[[:space:]]*type[[:space:]].*hook[[:space:]]+output([[:space:];]|$$)/ { out=1; next } \
						/^[[:space:]]*(table|type)[[:space:]]/ { next } \
						!out { \
							s=$$0; sub(/#.*/, "", s); gsub(/comment[[:space:]]+"[^"]*"/, "", s); \
							if (tolower(s) ~ /(^|[^[:alnum:]_])(dnat|redirect|tproxy)([^[:alnum:]_]|$$)/) print "  [nft] " $$0; \
						}' ; \
				fi; \
				[ "$$found" = 1 ] || echo "[WARNING] Cannot check NAT rules without iptables, ip6tables or nft" >&2; \
			} ); \
			if [ -n "$$nat_hits" ]; then \
				if [ "$(NAT_CHECK_WARN)" = "1" ]; then \
					echo "[WARNING] Detected DNAT/REDIRECT/TPROXY rules while ENABLE_TCP_INBOUND_SOCK_CHECK / ENABLE_PORT_SCAN_STRIKES is enabled:" >&2; \
					printf '%s\n' "$$nat_hits" >&2; \
					echo "[WARNING] Forwarded TCP can hit orphan limits even without a host listener. Review ENABLE_TCP_INBOUND_SOCK_CHECK and PORT_SCAN_STRIKES for forwarded services." >&2; \
				else \
					echo "[ERROR] Detected DNAT/REDIRECT/TPROXY rules while ENABLE_TCP_INBOUND_SOCK_CHECK / ENABLE_PORT_SCAN_STRIKES is enabled:" >&2; \
					printf '%s\n' "$$nat_hits" >&2; \
					echo "[ERROR] XDP runs before PREROUTING. Forwarded TCP can hit orphan limits with or without a host listener. Port mapping can also cause false scan bans." >&2; \
					echo "[ERROR] Review ENABLE_TCP_INBOUND_SOCK_CHECK and PORT_SCAN_STRIKES in $(COMMON_DIR)/config.h or allowlist trusted sources. NAT_CHECK_WARN=1 only changes this build check." >&2; \
					exit 1; \
				fi; \
			fi; \
		fi; \
	fi
	@PATH="$$PATH:/usr/local/sbin:/usr/sbin:/sbin"; export PATH; \
	if [ "$(SKIP_KERNEL_CHECK)" != "1" ] && command -v ss >/dev/null 2>&1; then \
		ob_defs=$$($(XDP_CONFIG_DEFS)); \
		if printf '%s\n' "$$ob_defs" | grep -q '^#define ENABLE_OUTBOUND_BYPASS'; then \
			ob_min=$$(printf '%s\n' "$$ob_defs" | awk '/^#define OUTBOUND_PORT_MIN / {print $$3}'); \
			ob_max=$$(printf '%s\n' "$$ob_defs" | awk '/^#define OUTBOUND_PORT_MAX / {print $$3}'); \
			if [ -n "$$ob_min" ] && [ -n "$$ob_max" ]; then \
				port_hits=$$({ ss -tulnH 2>/dev/null || echo "[WARNING] Cannot read host sockets with ss" >&2; } | awk -v pmin="$$ob_min" -v pmax="$$ob_max" '{ \
					if ($$1 != "tcp" && $$1 != "udp") next; \
					if ($$2 == "UNCONN") next; \
					addr = tolower($$5); sub(/:[^:]*$$/, "", addr); \
					sub(/^\[/, "", addr); sub(/\]$$/, "", addr); \
					if (addr ~ /%lo$$/) next; \
					sub(/%.*/, "", addr); \
					if (addr == "::1" || addr ~ /^(::ffff:)?127[.]/) next; \
					port = $$5; sub(/.*:/, "", port); \
					if (port ~ /^[0-9]+$$/ && (port + 0) >= pmin && (port + 0) <= pmax) \
						printf "  [%s/%s] %s\n", $$1, $$2, $$5; \
				}' || true); \
				if [ -n "$$port_hits" ]; then \
					echo "[WARNING] Detected host listening sockets bound within OUTBOUND_PORT_MIN..MAX ($$ob_min..$$ob_max):" >&2; \
					printf '%s\n' "$$port_hits" >&2; \
					echo "[WARNING] Host listening services must not overlap OUTBOUND_PORT_MIN..MAX (TCP listeners risk EADDRINUSE; UDP UNCONN sockets are skipped to avoid ephemeral outbound false positives). Adjust OUTBOUND_PORT_MIN/MAX (e.g. make OUTBOUND_PORT_MIN=44000 OUTBOUND_PORT_MAX=45999)." >&2; \
				fi; \
			fi; \
		fi; \
	fi

check-host: check-xdp-env
	@$(XDP_CONFIG_CC) -fsyntax-only
	@defs=$$($(XDP_CONFIG_DEFS)) || exit 1; \
	printf '%s\n' "$$defs" | sh scripts/check-host.sh "$(BPF_CPU)"

xdp: check-xdp-env
	$(CC) $(INCS) $(FLAGS_XDP) -target bpf -c -o $(BUILD_XDP_DIR)/$(XDP_OBJ) $(XDP_DIR)/$(XDP_SRC)
	@if command -v llvm-readelf >/dev/null 2>&1; then \
		secs=$$(llvm-readelf -S $(BUILD_XDP_DIR)/$(XDP_OBJ)); \
	elif command -v readelf >/dev/null 2>&1; then \
		secs=$$(readelf -S $(BUILD_XDP_DIR)/$(XDP_OBJ)); \
	else \
		secs=""; \
	fi; \
	if [ -n "$$secs" ]; then \
		echo "$$secs" | grep -q ' license ' || { echo "[ERROR] $(BUILD_XDP_DIR)/$(XDP_OBJ) is missing SEC(\"license\")!" >&2; exit 1; }; \
		echo "$$secs" | grep -q ' xdp_metadata ' || { echo "[ERROR] $(BUILD_XDP_DIR)/$(XDP_OBJ) is missing SEC(XDP_METADATA_SECTION)!" >&2; exit 1; }; \
	fi

# Rule add.
rule_add: loader_utils rule_add_utils
	$(CC) $(INCS) $(FLAGS) $(FLAGS_LOADER) -o $(BUILD_RULE_ADD_DIR)/$(RULE_ADD_OUT) $(RULE_OBJS) $(RULE_ADD_OBJS) $(RULE_ADD_DIR)/$(RULE_ADD_SRC) $(LOADER_UTILS_DIR)/blocks.c $(LOADER_LIBS)

rule_add_utils: rule_add_utils_cli

rule_add_utils_cli:
	$(CC) $(INCS) $(FLAGS) -c -o $(BUILD_RULE_ADD_DIR)/$(RULE_ADD_UTILS_cli_OBJ) $(RULE_ADD_UTILS_DIR)/$(RULE_ADD_UTILS_cli_SRC)

# Rule delete.
rule_del: loader_utils rule_del_utils
	$(CC) $(INCS) $(FLAGS) $(FLAGS_LOADER) -o $(BUILD_RULE_DEL_DIR)/$(RULE_DEL_OUT) $(RULE_OBJS) $(RULE_DEL_OBJS) $(RULE_DEL_DIR)/$(RULE_DEL_SRC) $(LOADER_UTILS_DIR)/blocks.c $(LOADER_LIBS)

rule_del_utils: rule_del_utils_cli

rule_del_utils_cli:
	$(CC) $(INCS) $(FLAGS) -c -o $(BUILD_RULE_DEL_DIR)/$(RULE_DEL_UTILS_cli_OBJ) $(RULE_DEL_UTILS_DIR)/$(RULE_DEL_UTILS_cli_SRC)

# On-demand fentry/fexit exact per-reason latency tracer.
TRACE_LIBS = $(if $(filter 1,$(LIBXDP_STATIC)),$(LIBBPF_OBJS) $(if $(filter 1,$(CUSTOM_STATIC)),$(CUST_STATIC_OBJS),) $(if $(filter 1,$(CUSTOM_STATIC)),,$(SYS_LIBS)),-lbpf)
trace:
	mkdir -p $(BUILD_XDP_DIR) $(BUILD_TRACE_DIR)
	$(CC) $(INCS) $(FLAGS_XDP) -target bpf -c -o $(BUILD_XDP_DIR)/$(TRACE_OBJ) $(TRACE_DIR)/$(TRACE_BPF_SRC)
	$(CC) $(INCS) $(FLAGS_XDP) -DTRACE_CAPTURE -target bpf -c -o $(BUILD_XDP_DIR)/$(CAPTURE_OBJ) $(TRACE_DIR)/$(TRACE_BPF_SRC)
	$(CC) $(INCS) $(FLAGS) $(FLAGS_LOADER) -o $(BUILD_TRACE_DIR)/$(TRACE_OUT) $(TRACE_DIR)/$(TRACE_SRC) $(TRACE_LIBS)

# LibXDP chain. We need to install objects here since our program relies on installed object files and such.
libxdp:
	$(MAKE) -C $(XDP_TOOLS_DIR) libxdp

libxdp_install:
	$(MAKE) -C $(LIBBPF_SRC) install
	$(MAKE) -C $(LIBXDP_DIR) install

libxdp_clean:
	$(MAKE) -C $(XDP_TOOLS_DIR) clean
	$(MAKE) -C $(LIBBPF_SRC) clean

# Optional upstream xdp-tools submodule release check / update (never auto-commits).
check-xdp-tools:
	bash scripts/update-xdp-tools.sh --check

update-xdp-tools:
	bash scripts/update-xdp-tools.sh $(if $(XDP_TOOLS_TAG),--tag "$(XDP_TOOLS_TAG)",)

# Rootless BPF stack frame & call-chain report (override STACK_OBJ=... to inspect another .o).
STACK_OBJ ?= $(BUILD_XDP_DIR)/$(XDP_OBJ)
check-stack: $(if $(filter $(BUILD_XDP_DIR)/$(XDP_OBJ),$(STACK_OBJ)),xdp,)
	@if [ "$(STACK_OBJ)" = "$(BUILD_XDP_DIR)/$(XDP_OBJ)" ]; then \
		defs=$$($(XDP_CONFIG_DEFS)); \
		loop="bounded"; \
		if printf '%s\n' "$$defs" | grep -Eq '^#define USE_BPF_FOR([[:space:]]|$$)'; then loop="bpf_for"; \
		elif printf '%s\n' "$$defs" | grep -Eq '^#define USE_NEW_LOOP([[:space:]]|$$)'; then loop="bpf_loop"; fi; \
		rates="shared"; \
		if printf '%s\n' "$$defs" | grep -Eq '^#define ENABLE_PERCPU_LRU([[:space:]]|$$)'; then rates="percpu"; fi; \
		python3 scripts/bpf-stack.py --label "$$loop / $$rates / $(BPF_CPU) / mem_tier=$(MEM_TIER_ID)" $(STACK_OBJ); \
	else \
		python3 scripts/bpf-stack.py $(STACK_OBJ); \
	fi

# Live runtime BPF & daemon CPU report (requires root + bpftool; override DURATION=30).
DURATION ?= 30
check-cpu:
	bash scripts/bpf-cpu.sh $(DURATION)

define GEN_PORT_TUNE
	@set -e; \
	mkdir -p $(BUILD_DIR); \
	defs=$$($(XDP_CONFIG_DEFS)); \
	has_ob=0; \
	if printf '%s\n' "$$defs" | grep -Eq '^#define ENABLE_OUTBOUND_BYPASS([[:space:]]|$$)'; then has_ob=1; fi; \
	low=$$(printf '%s\n' "$$defs" | awk '/^#define OUTBOUND_PORT_MIN / {print $$3; exit}'); \
	high=$$(printf '%s\n' "$$defs" | awk '/^#define OUTBOUND_PORT_MAX / {print $$3; exit}'); \
	ts=$$(printf '%s\n' "$$defs" | awk '/^#define OUTBOUND_TCP_TIMESTAMPS / {print $$3; exit}'); \
	tw=$$(printf '%s\n' "$$defs" | awk '/^#define OUTBOUND_TCP_TW_REUSE / {print $$3; exit}'); \
	tmp=$$(mktemp $(BUILD_DIR)/xdpfw-port-tune.XXXXXX); \
	trap 'rm -f "$$tmp"' EXIT; \
	sed -e "s|^DEFAULT_ENABLED=.*|DEFAULT_ENABLED=$$has_ob|" \
	    -e "s|^DEFAULT_LOW=.*|DEFAULT_LOW=$${low:-42000}|" \
	    -e "s|^DEFAULT_HIGH=.*|DEFAULT_HIGH=$${high:-43999}|" \
	    -e "s|^DEFAULT_TIMESTAMPS=.*|DEFAULT_TIMESTAMPS=$${ts:-1}|" \
	    -e "s|^DEFAULT_TW_REUSE=.*|DEFAULT_TW_REUSE=$${tw:-1}|" \
	    scripts/xdpfw-port-tune.sh > "$$tmp"; \
	chmod 0755 "$$tmp"; \
	mv -f "$$tmp" $(BUILD_DIR)/xdpfw-port-tune
endef

$(BUILD_DIR)/xdpfw-port-tune: scripts/xdpfw-port-tune.sh src/common/config.h src/common/config_check.h
	$(GEN_PORT_TUNE)

port-tune:
	$(GEN_PORT_TUNE)

tune-sysctl: port-tune
	$(BUILD_DIR)/xdpfw-port-tune

install: $(if $(OUTBOUND_PORT_FLAGS),port-tune,$(BUILD_DIR)/xdpfw-port-tune)
	mkdir -p $(ETC_DIR)

	@if [ ! -e $(ETC_DIR)/xdpfw.conf ]; then install -m 0644 xdpfw.conf.example $(ETC_DIR)/xdpfw.conf; fi

	@if [ ! -e /etc/systemd/system/xdpfw.service ] || [ "$(FORCE_UNIT)" = "1" ]; then \
		install -m 0644 other/xdpfw.service /etc/systemd/system/xdpfw.service; \
		if [ "$(FORCE_UNIT)" = "1" ]; then \
			echo "[INFO] Overwrote /etc/systemd/system/xdpfw.service (FORCE_UNIT=1); run 'systemctl daemon-reload' before restarting." >&2; \
		else \
			echo "[INFO] Installed /etc/systemd/system/xdpfw.service; run 'systemctl daemon-reload' before enabling/starting." >&2; \
		fi; \
	elif ! cmp -s other/xdpfw.service /etc/systemd/system/xdpfw.service; then \
		echo "[WARNING] /etc/systemd/system/xdpfw.service differs from other/xdpfw.service; re-run with 'make install FORCE_UNIT=1' (or update manually) and run 'systemctl daemon-reload' (needed for RuntimeDirectory=xdpfw, xdpfw-port-tune & --cleanup-service)." >&2; \
	fi

	@if [ -d /etc/logrotate.d ]; then \
		if [ ! -e /etc/logrotate.d/xdpfw ]; then \
			install -m 0644 other/xdpfw.logrotate /etc/logrotate.d/xdpfw; \
		elif ! cmp -s other/xdpfw.logrotate /etc/logrotate.d/xdpfw; then \
			echo "[WARNING] /etc/logrotate.d/xdpfw differs from other/xdpfw.logrotate; review and update it if needed." >&2; \
		fi; \
	fi

	install -m 0755 $(BUILD_LOADER_DIR)/$(LOADER_OUT) /usr/bin/$(LOADER_OUT)
	install -m 0755 $(BUILD_RULE_ADD_DIR)/$(RULE_ADD_OUT) /usr/bin/$(RULE_ADD_OUT)
	install -m 0755 $(BUILD_RULE_DEL_DIR)/$(RULE_DEL_OUT) /usr/bin/$(RULE_DEL_OUT)

	install -m 0644 $(BUILD_XDP_DIR)/$(XDP_OBJ) $(ETC_DIR)/$(XDP_OBJ)
	@if [ -f $(BUILD_XDP_DIR)/$(TRACE_OBJ) ]; then install -m 0644 $(BUILD_XDP_DIR)/$(TRACE_OBJ) $(ETC_DIR)/$(TRACE_OBJ); fi
	@if [ -f $(BUILD_XDP_DIR)/$(CAPTURE_OBJ) ]; then install -m 0644 $(BUILD_XDP_DIR)/$(CAPTURE_OBJ) $(ETC_DIR)/$(CAPTURE_OBJ); fi
	@if [ -f $(BUILD_TRACE_DIR)/$(TRACE_OUT) ]; then install -D -m 0755 $(BUILD_TRACE_DIR)/$(TRACE_OUT) /usr/local/bin/$(TRACE_OUT); fi
	install -D -m 0755 scripts/bpf-cpu.sh /usr/local/bin/xdpfw-cpu
	install -D -m 0755 scripts/xdpfw-report.py /usr/local/bin/xdpfw-report

	@set -e; \
	if [ "$(AUTO_TUNE_SYSCTL)" = "0" ]; then \
		tmp=$$(mktemp); \
		sed -e "s|^DEFAULT_ENABLED=.*|DEFAULT_ENABLED=0|" $(BUILD_DIR)/xdpfw-port-tune > "$$tmp"; \
		install -m 0755 "$$tmp" /usr/bin/xdpfw-port-tune; \
		rm -f "$$tmp"; \
		echo "[xdpfw-port-tune] auto-tuning disabled (AUTO_TUNE_SYSCTL=0), skipping"; \
	else \
		install -m 0755 $(BUILD_DIR)/xdpfw-port-tune /usr/bin/xdpfw-port-tune; \
		/usr/bin/xdpfw-port-tune; \
	fi

clean:
	@for d in $(BUILD_DIR) $(BUILD_LOADER_DIR) $(BUILD_XDP_DIR) $(BUILD_RULE_ADD_DIR) $(BUILD_RULE_DEL_DIR) $(BUILD_TRACE_DIR); do \
		if [ -d "$$d" ]; then find "$$d" -type f ! -name ".*" -exec rm -f {} +; fi; \
	done

.PHONY: all loader xdp rule_add rule_del port-tune trace libxdp libxdp_install libxdp_clean check-xdp-tools update-xdp-tools check-stack check-cpu tune-sysctl install clean test test-userspace test-maps test-cli test-service test-local-ips test-blocks test-packets test-packets-outbound test-packets-prefilter test-packets-abuse check-configs check-configs-fast check-verifier check-xdp-env check-host
.DEFAULT: all
