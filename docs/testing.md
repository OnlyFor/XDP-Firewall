> **English** | [简体中文](./zh-CN/testing.md)

# Testing & Kernel Verification

## Rootless Regression Tests

Run `make test` after initializing submodules and installing build dependencies. The tests use mocked BPF maps/helpers and require no root privileges or network attachment. AddressSanitizer and UndefinedBehaviorSanitizer are enabled by default (override `TEST_FLAGS` if unsupported). The service suite binds a temporary Unix socket. A sandbox that blocks local `bind()` or tracing by LeakSanitizer can prevent the suite from completing.

You can run individual suites via `TESTS=...` or direct targets:

```bash
# Run all rootless suites
make test

# Run targeted suites only
make test TESTS="userspace packets-abuse"
make test-local-ips
make test-packets-outbound UDP_SOCKET_ID=0
make test-packets-outbound UDP_SOCKET_ID=1
make test-packets-prefilter
make test-packets-abuse
```

Available test suites (each supports a direct `make test-<suite>` target; `make check-xdp-env` and `make check-host` run build/environment checks):
* `userspace` — config parsing, validation, audit rules, logging, and stats formatting
* `maps` — map GC, manual block/unblock, IPv4 `/24` and IPv6 `/64` prefix stats, and concurrency guards
* `cli` — `xdpfw-add` argument validation, mode 0/1/2 edits, and error handling
* `service` — systemd service ownership records and `--cleanup-service` recovery, mixed activation descriptors and FDSTORE passing
* `local-ips` — interface attachment, rollback, `my_ips`/`my_ip6s` snapshots, and `sock_ops` lifecycle
* `blocks` — persistent ban snapshot save/restore, migration, and clock-rollback handling
* `packets` — split into `packets-outbound`, `packets-prefilter`, and `packets-abuse` (TCP active/passive opens, tuple reuse, UDP TX/RX grants, expiry and policy rollback)

### Differential Packet Tracing (`TEST_PACKET_TRACE`)

For differential packet tests, build any of `tests/packets_outbound.c`, `tests/packets_prefilter.c`, or `tests/packets_abuse.c` with `-DTEST_PACKET_TRACE` using the same test harness and feature settings for both revisions, then compare stdout with `cmp`. Each packet row includes length, verdict, cumulative socket lookups and releases, rule/tuple/shield lookups, block writes, log submissions, `cnt[]` reason counters, and the 5 ban counters (`ban_busy`, `ban_full`, `ban_error`, `ban_applied`, `ban_cancelled`).

### TCP Flag Pruning & Audit Scripts

* `sh tests/check-tcp-pruning.sh` — builds `tests/tcp_pruning.c` and `tests/pruning_rules.c` to test all 6,561 combinations of unset/clear/set TCP flags against 256 wire flag values and compare verdicts before and after pruning across 4 feature combinations (`default`, `no-bypass`, `no-tcp-junk`, `no-udp-junk`).
* `sh tests/check-audit.sh build/loader/xdpfw` — verifies `--audit` exit codes and conflicting CLI options against a built loader.
* `python3 tests/check-bpf-cpu.py` — rootless unit tests for `scripts/bpf-cpu.sh` reason classification and PMU/map formatting.
* `python3 tests/check-observation.py` — builds and runs `tests/trace.c` (`xdpfw-trace` histograms, TCP events and dual-stack CIDR filters) and verifies `scripts/xdpfw-report.py` offline `[ROLLUP]` ledger reporting.

## Compile Matrix & Kernel Verifier Checks

* `make check-configs` (25 variants total; or `make check-configs-fast` for 7 orthogonal core variants) — compiles the XDP object across a matrix of feature combinations and runs `-fsyntax-only` checks across all userspace consumers (`USER_SOURCES`) on the 24 `run_cfg` variants plus `tests/packets_abuse.c` for `no-half-syn` (the 1 `run_def` macro-override variant `mem-tier-1g` compiles XDP only; no root required). Supports `CHECK_USER=0` (XDP BPF compile only), `CONFIG_FILTER="<ERE>"` (run matching variants only), and `CHECK_CONFIGS_JOBS=<N>` (default `nproc`; set `1` on 1 GiB RAM VPS hosts).
* `make check-verifier MEM_TIER=1g` — requires BPF load privileges and system libbpf dev files. Loads shared and Per-CPU variants with both `bpf_for` and `bpf_loop` (without attaching or pinning) and reports `verified_insns`, `xlated_slots`, `jit_bytes`, main frame, peak call-chain stack usage against the 512-byte XDP limit, plus `sockops_insns` and `udp_tx_insns` with the main frame and peak stack for each program. Add `BPF_CPU=v3` to check v3. Repeat with `UDP_SOCKET_ID=0` and, on a capable kernel, `UDP_SOCKET_ID=1` (also reports `udp_rx_insns` and `udp_new_insns` with stack depths).
  With `ENABLE_RODATA_MY_IP`, the check uses `/etc/xdpfw/xdpfw.conf` if present (requires libconfig development files). Set `VERIFIER_CONFIG=path` to select another configuration or `VERIFIER_CONFIG=` to test synthetic address sets, including overflow. Use `VERIFIER_OBJ=/etc/xdpfw/xdp_prog.o` to check only the installed object on the target kernel.
* `sh tests/check-variants.sh` (and `BPF_CPU=v3 sh tests/check-variants.sh`) — verifies additional feature combinations with kernel verifier checks, including peer-only `sock_ops`, both loop and counter modes without logging, builds without unconnected UDP or dynamic rules, per-`/128` IPv6 tracking (`ipv6-host`), and independent single-budget handshake builds (`quic-global-only` with `ENABLE_WG_PREFILTER` disabled, `wg-global-only`, and `syn-global-only`).
* `sh tests/check-policy-maps.sh` — requires BPF privileges; verifies writer exclusion, interrupted staging, service port bank switching and rollback, rollback on read-only map handles (including aborting `abuse_profile` threshold tightening on incomplete abuse-map resets), full-map escalation history seeding on restart, `map_sockops_active` persistence, and ALLOW/DROP log snapshots & cache/ban-hit deduplication.

### Comparing data plane refactors

Keep the kernel, Clang, BPF ISA, memory tier and configuration fixed. Run `make check-verifier` on each revision with separate `BUILD_DIR` values. Compare `verified_insns` (verifier work), `xlated_slots` (loaded instruction slots), `jit_bytes`, `main_frame`, and peak stack independently per variant. Struct field ordering (even at identical total size), short-circuit predicate order, and `barrier_var()` placement can each shift verifier states and stack usage noticeably—whenever changing rule contexts or match predicates, check both rule loops (`bpf_for` / `bpf_loop`) and both LRU modes (`shared` / `percpu`). Use `llvm-objdump -dr` to compare instructions and relocations, ignoring the file path in the output. Debug line changes can alter the ELF file.

The [verifier tool](../tests/verifier.c) reports headroom against a reference budget of one million verified instructions. Global subprograms can reduce repeated verifier work. A lower `verified_insns` count alone tells you nothing about packet throughput, map memory or peak stack.

Keep a row for each loop and counter combination. Record the kernel, compiler, ISA, feature switches and memory tier alongside the results. Compare the deepest chain against 512 B even when the main frame shrinks. Treat unavailable stack output as unknown. Check `xdpfw_sockops` and `xdpfw_udp_tx` separately when built.

## Real Kernel `BPF_PROG_TEST_RUN` Policy Test

To compare raw and pruned policies, cross-protocol bans, and UDP re-admission against real kernel maps without attaching to a NIC or pinning maps:

```bash
mkdir -p build/tests/xdp
make xdp MEM_TIER=1g BUILD_DIR=build/tests
clang -O2 -DXDPFW_MEM_TIER=1 -ffunction-sections -fdata-sections -Wl,--gc-sections -Isrc \
  tests/policy.c src/loader/utils/{config,helpers,xdp,logging,audit,blocks,stats}.c \
  -lxdp -lbpf -lconfig -lelf -lz -o build/tests/policy
sudo build/tests/policy build/tests/xdp/xdp_prog.o
```
