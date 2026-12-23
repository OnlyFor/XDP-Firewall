> **English** | [简体中文](./zh-CN/testing.md)

# Testing & Kernel Verification

## Rootless Regression Tests

Run `make test` after initializing submodules and installing build dependencies. The tests use mocked BPF maps/helpers and require no root privileges or network attachment. AddressSanitizer and UndefinedBehaviorSanitizer are enabled by default (override `TEST_FLAGS` if unsupported).

You can run individual suites via `TESTS=...` or direct targets:

```bash
# Run all rootless suites
make test

# Run targeted suites only
make test TESTS="userspace packets-abuse"
make test-local-ips
make test-packets-outbound
make test-packets-prefilter
make test-packets-abuse
```

Available test suites:
* `userspace` — config parsing, validation, audit rules, logging, and stats formatting
* `maps` — map GC, manual block/unblock, prefix stats, and concurrency guards
* `cli` — `xdpfw-add` argument validation, mode 0/1/2 edits, and error handling
* `service` — systemd service ownership records and `--cleanup-service` recovery
* `local-ips` — interface attachment, rollback, `my_ips`/`my_ip6s` snapshots, and `sock_ops` lifecycle
* `blocks` — persistent ban snapshot save/restore, migration, and clock-rollback handling
* `packets` — split into `packets-outbound`, `packets-prefilter`, and `packets-abuse`

### Differential Packet Tracing

For differential packet tests, build any of `tests/packets_outbound.c`, `tests/packets_prefilter.c`, or `tests/packets_abuse.c` with `-DTEST_PACKET_TRACE` using the same test harness and feature settings for both revisions, then compare stdout with `cmp`. Each packet row includes length, verdict, cumulative socket lookups and releases, rule/tuple/shield lookups, block writes, log submissions, and reason/ban counters in `stats_t` order.

### TCP Flag Pruning & Audit Scripts

* `sh tests/check-tcp-pruning.sh` — builds `tests/tcp_pruning.c` and `tests/pruning_rules.c` to test all 6,561 combinations of unset/clear/set TCP flags against 256 wire flag values and compare verdicts before and after pruning across feature combinations.
* `sh tests/check-audit.sh build/loader/xdpfw` — verifies `--audit` exit codes and conflicting CLI options against a built loader.
* `sh tests/check-port-tune.sh` — rootless verification of `scripts/xdpfw-port-tune.sh` opt-out switches, invalid port-range guards, and idempotent sysctl file persistence.

## Compile Matrix & Kernel Verifier Checks

* `make check-configs` — compiles the XDP object across a matrix of feature combinations (compilation only, no root required).
* `make check-verifier MEM_TIER=1g` — requires BPF load privileges and system libbpf dev files. Loads shared and Per-CPU variants with both `bpf_for` and `bpf_loop` (without attaching or pinning) and reports `verified_insns`, `xlated_slots`, `jit_bytes`, main frame, peak call-chain stack usage against the 512-byte XDP limit, and `sockops_insns`. Add `BPF_CPU=v3` to check v3.
* `sh tests/check-variants.sh` (and `BPF_CPU=v3 sh tests/check-variants.sh`) — verifies seven additional feature combinations with kernel verifier checks, including builds without logging or dynamic rules.
* `sh tests/check-policy-maps.sh` — requires BPF privileges; verifies writer exclusion, interrupted staging, rollback on read-only map handles, and `map_sockops_active` persistence.

## Real Kernel `BPF_PROG_TEST_RUN` Policy Test

To compare raw and pruned policies, cross-protocol bans, and UDP re-admission against real kernel maps without attaching to a NIC or pinning maps:

```bash
mkdir -p build/tests/xdp
make xdp MEM_TIER=1g BUILD_DIR=build/tests
clang -O2 -DXDPFW_MEM_TIER=1 -ffunction-sections -fdata-sections -Wl,--gc-sections -Isrc \
  tests/policy.c src/loader/utils/{config,helpers,xdp,logging,audit,blocks}.c \
  -lxdp -lbpf -lconfig -lelf -lz -o build/tests/policy
sudo build/tests/policy build/tests/xdp/xdp_prog.o
```
