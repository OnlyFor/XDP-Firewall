[![XDP Firewall Build Workflow](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/build.yml/badge.svg)](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/build.yml) [![XDP Firewall Run Workflow](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/run.yml/badge.svg)](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/run.yml)

XDP Firewall filters incoming Ethernet traffic on Linux hosts. It combines
packet header checks with local socket lookups, rate counters, temporary
flow grants and source bans. It does not maintain a full TCP state machine.
The kernel TCP stack validates packets passed by XDP.

![Demo Run](./images/run.gif)

I ultimately hope this tool helps existing network engineers and programmers interested in utilizing XDP or anybody interested in getting into those fields! (D)DoS protection and mitigation is an important part of Cyber Security and understanding networking concepts and packet flow at a low-to-medium level would certainly help those who are pursuing a career in the field 🙂

## 🚀 Features Overview
Choose optional features in [`config.h`](./src/common/config.h) before compilation. The runtime configuration controls the features included in that build. Basic header bounds checks always run for supported protocols.

### 🔥 High-Performance Packet Filtering
* **XDP-Powered** - Runs at the earliest point in the network stack for **minimal latency**.
* **eBPF-Based** - Uses BPF maps for efficient rule lookups and packet processing.

### 🛑 Source IP Blocking & Dropping
* Instantly **drop packets** from known bad IP addresses.
* Uses a **BPF map** for **efficient** lookups and blocking.
* Can be managed dynamically via CLI tools (`xdpfw-add`, `xdpfw-del`).

### ⚡ Dynamic Filtering (Rule-Based)
* Define **custom rules** to allow or drop packets based on protocols, ports, IP addresses, and more!
* Supports **temporary bans** by adding IPs to the block list for a configurable duration.
* Supports **TCP, UDP, and ICMP** layer-4 protocols and **IPv6**!
* Includes both source **flow-based** and **IP-based** rate limiting!
* Ideal for mitigating **non-spoofed (D)DoS attacks**.

### 🌍 IP Range Dropping (CIDR)
* Drop traffic from [static IPv4 source prefixes](#static-ipv4-source-denies) before dynamic rules or outbound bypass.
* Disabled by default. Manual GC prefix statistics work with this feature off.

### 📊 Real-Time Packet Counters
* Each counted packet contributes one final ALLOW, PASS or DROP reason.
  Continuing to another stage adds no count. Block-map and IPv4 range
  hits have separate build switches (`DO_STATS_ON_BLOCK_MAP` and
  `DO_STATS_ON_IP_RANGE_DROP_MAP`).
* Supports **per-second statistics** for better traffic analysis.

### 📜 Logging System
* Built-in **logging** to terminal and/or a file.
* Configurable **verbosity levels** to control log output.

### 📌 Pinned Maps & CLI Utilities
* **Pinned BPF maps** allow external programs to interact with firewall rules.
* CLI utilities (`xdpfw-add`, `xdpfw-del`) enable **dynamic rule** management without restarting the firewall.
* Supports integration with **user-space security systems** for enhanced protection.

## 🛠️ Building & Installing
Clone this fork with its submodules. For an existing checkout run
`git submodule update --init --recursive`.

```bash
git clone --recursive https://github.com/OnlyFor/XDP-Firewall.git
cd XDP-Firewall
```

### Build with system libraries

On Debian-based systems with suitable package versions, install the build
dependencies and use dynamic linking. The default `BPF_CPU=v4` build
targets Linux 6.6+ and Clang/LLVM 18+. See [loop selection](#bpf-loop-selection)
for older targets. Use the same feature flags and memory tier for the
loader, CLI utilities and BPF object.

```bash
sudo apt install -y build-essential clang llvm libconfig-dev libelf-dev zlib1g-dev libbpf-dev libxdp-dev
make LIBXDP_STATIC=0
sudo make install
```

Installation copies the binaries and XDP object. It preserves an existing
configuration. Before starting the service, review the interface, outbound
port range and [upgrade instructions](#upgrading). The supplied
[example](./xdpfw.conf.example) allows traffic that passes the built-in checks.

### Static build and install script

The Makefile defaults to `LIBXDP_STATIC=1` with `CUSTOM_STATIC=0`, linking the
bundled XDP Tools objects (`make libxdp`) against system `libconfig`, `libelf`
and `zlib` (discovered via `pkg-config` with `-lconfig -lelf -lz` fallback).
Pass `CUSTOM_STATIC=1` to opt into a fully-static build using `CUST_STATIC_OBJS`
and `MIMALLOC_OBJ` (override those paths if needed). Building LibXDP alone does
not provide those custom static archives.

[install.sh](./install.sh) uses the same Makefile. With system development
libraries installed, `./install.sh --no-static --no-install` builds without
installing. Drop `--no-install` to install with `sudo`.

| Flag | Effect |
| ---- | ------ |
| `--libxdp` | Build bundled LibXDP first and install the libraries if installation is enabled. |
| `--no-install` | Skip installation. |
| `--clean` | Clean firewall build files and exit. Add `--libxdp` to clean XDP Tools too. |
| `--no-static` | Link the loader and CLI tools against shared libraries. |
| `--objdump` | Disassemble the existing `build/xdp/xdp_prog.o` into `objdump.asm` and exit. |
| `--help` | Print usage and exit. |

### Host preflight

With outbound bypass enabled, the loader requires `net.ipv4.ip_local_port_range`
to fit entirely within the compiled range (default `42000–43999`). By default
it also requires `net.ipv4.tcp_timestamps=1` and `net.ipv4.tcp_tw_reuse=1`.
Keep service listeners out of the entire reserved range.

Run `make check-host` on the target VPS with the same `BPF_CPU` and
`OUTBOUND_PORT_MIN/MAX` overrides as the build. It reuses the kernel, NAT
and listener checks, compiles the configuration assertions and verifies
the loader's outbound sysctl requirements.
Blocking mismatches return nonzero. Missing optional tools or privileges
can leave probes incomplete. Use `xdp-loader` for driver features and
`bpftool` for helper discovery. With `ENABLE_SOCKOPS` enabled, the check
also inspects the cgroup v2 mount and looks for the `sock_ops` clock helper.
It does not attach programs, test link pinning or change network settings.

### TCP handshake policy

A pure SYN has SYN set and ACK, RST and FIN clear. The default prefilter
first rejects a zero window or a source port on the spoofed SYN list.
These checks can request an immediate junk ban. For remaining pure SYNs it
rejects missing MSS, malformed lengths, SACK data blocks, MSS values
below the local floor of 256 bytes and SYN data without a recognized
Fast Open cookie. With `ENABLE_TCP_SYN_MODERN_OPTS` enabled (the default),
it also requires Window Scale, SACK-Permitted, timestamps or a recognized
Fast Open option. These rejections add points for eligible sources
instead of requesting an immediate ban. A cookie request alone does not
permit SYN data. Unknown options with valid lengths are skipped. The
kernel authenticates cookies.

AccECN SYN+ACK replies (ACE 010, 011,
100 or 110) require outbound bypass. Only SYN_SENT grants outbound trust.
ESTABLISHED accepts potential retransmissions for kernel validation without
refreshing the IP shield or logging a new handshake. Other states and
unmatched replies are dropped before dynamic rules, including source allowlists. The
kernel completes TCP validation. The prefilter also drops reserved ACE 101
and reflected ACE 111 replies without banning the peer. Ordinary and classic
ECN fallback replies keep the existing socket policy.

### UDP 443 and QUIC

By default, Stage 6 checks the first header on UDP destination port 443
**before outbound bypass, cache lookup and rule evaluation**. If the port
also carries other UDP protocols, adjust `QUIC_UDP_PORTS` or disable
`ENABLE_QUIC_PREFILTER` in [config.h](./src/common/config.h). Disable it
when turning off `ENABLE_UDP_JUNK_FILTER` too.

This is a coarse screen. Short headers only face an 18-byte payload floor.
Long headers must use v1 or v2. Each connection ID is limited to 20 bytes.
The prefilter rejects Retry packets. The QUIC bit can be greased. Subsequent Initials can use a
short server-issued destination ID. Initials require a UDP payload of at
least 1200 bytes, share the enabled global and per-source TCP SYN budgets
and neither consume nor create a tuple cache entry. The application still
validates the handshake.

### Shared handshake limits

With the default build, pure TCP SYNs and QUIC Initials share the same
one-second counters across destination ports. Stages 5 and 6 drop packets
above 2,000 PPS globally without issuing a ban. Stage 7 applies the
per-source limits below on the ALLOW or default PASS path. A matching
explicit source ALLOW skips the per-source limit but still faces the global cap.

| Source at the time of the check | Drop only | Attempt a 300-second source ban |
|---|---|---|
| Without a valid IP shield | 16–40 PPS | Above 40 PPS |
| With a valid IP shield | 41–200 PPS | Above 200 PPS, overriding the shield |

For example, 10 pure SYNs and 6 Initials in one source window exceed
the unshielded limit. Other policies can still drop or ban a source.
With `ENABLE_PERCPU_LRU`, the global and per-source rate counters apply
separately on each CPU. Scan and abuse scores remain shared.

### Configuration audit

Run `xdpfw --audit -c /etc/xdpfw/xdpfw.conf` on the target host. It reads
the configuration and local interface addresses without attaching XDP or
changing maps. Warnings and errors return a nonzero status. Use `--list`
and `--migrate-blocks` separately. A clean audit does not verify kernel
support or predict the live policy after a failed reload.

Publication validates every enabled rule before skipping unreachable rules.
Audit and publication both check for a zero maximum TTL or Hop Limit,
zero-only port ranges and TCP flag combinations rejected by enabled
prefilters. A range such as `0-53` can still match nonzero ports.
The loader tests combinations of unspecified TCP flags against the same
flag checks as XDP. For example, with the TCP prefilter enabled, requiring
SYN and FIN together makes a rule unreachable. Requiring SYN alone
still allows packets with FIN clear. Publication also skips rules whose
matches are fully covered by an earlier rule.

Stage 1 rejects IPv4 sources and destinations in `0.0.0.0/8` and
`127.0.0.0/8`, plus sources in `224.0.0.0/3`. Pruning requires full
coverage. For example, `126.0.0.0/7` spans both `126.0.0.0/8` and
`127.0.0.0/8`, so this check keeps it.
A rule can still match one address family even if Stage 1 rejects the other.
Local address mismatches are diagnostic because live address filters can
remain fixed at startup. Logs keep the original configuration indices.

### Regression Tests

Run `make test` after initializing the submodules and installing the build
dependencies. The tests use mocked BPF maps/helpers and require no root privileges
or network attachment. AddressSanitizer and UndefinedBehaviorSanitizer are enabled
by default; override `TEST_FLAGS` if your compiler does not support them.

Run `sh tests/check-tcp-pruning.sh` to check all 6,561 combinations of
unset, clear and set TCP flags against the 256 wire flag values. The
test uses the loader compiler and mocked XDP pipeline. It also compares
packet verdicts before and after pruning for TCP and UDP port ranges,
including SYN+ACK, DNS replies and UDP amplification exceptions. It runs
with defaults and with outbound bypass, TCP junk filtering or UDP junk
filtering disabled individually.

Run `sh tests/check-audit.sh build/loader/xdpfw` against a loader built with
the default features to check audit exit codes and conflicting options.

The tests cover configuration errors, CLI input, failed rule publication, CIDR
rollback, bounded GC, packet decisions and cache invalidation. `make check-configs`
checks compilation only. Run `make check-verifier MEM_TIER=1g` with BPF load
privileges and system libbpf development files to load both shared and Per-CPU
variants with each of `bpf_for` and `bpf_loop`, without attaching or pinning
them. The full matrix requires a kernel supporting both loops. Add
`BPF_CPU=v3` to check v3.
The check reports verifier work (`verified_insns`), translated 8-byte BPF
instruction slots (`xlated_slots`), native code size when available
(`jit_bytes`), the main frame, and the kernel's peak
call-chain stack usage against the 512-byte XDP limit. Older kernels may
omit the peak. In that case the check prints `stack_peak=unavailable`
instead of adding unrelated frames. For builds with `ENABLE_SOCKOPS`,
`sockops_insns` reports verifier work for the separate callback. These
figures do not measure packet throughput.

For differential packet tests, run
`make -s -j1 test-packets TEST_FLAGS="-O1 -DTEST_PACKET_TRACE"`
with the same harness and feature settings for both revisions. Compare
stdout with `cmp`. Counters restart for each packet suite. Each packet row includes
the length, verdict, cumulative socket lookups and releases, rule, tuple
and shield lookups, block writes, log submissions, then reason and ban
counters in `stats_t` order.

Run `sh tests/check-variants.sh` and `BPF_CPU=v3 sh tests/check-variants.sh`
with the same privileges to verify seven additional feature combinations.
These include builds without logging or dynamic rules, where the compiler
can omit unused arguments to BPF subprograms.

Run `sh tests/check-policy-maps.sh` with BPF privileges to enable the IPv4
range trie and map-backed local addresses in a temporary build. It checks
writer exclusion, interrupted staging, rollback on read-only map handles
and retry. It also checks that the half-SYN activation flag starts at zero
and survives publication and rollback once enabled by userspace.
Reloads stage the inactive filter bank before changing live
addresses or prefixes. The writer lock serializes policy writers. Packets
can still observe intermediate address and prefix changes before the
selector flips. A killed writer cannot run rollback code.

To compare raw and pruned policies, cross-protocol bans and UDP re-admission
with real kernel maps and `BPF_PROG_TEST_RUN`,
use the default feature set and system development libraries in Bash.
This test needs BPF privileges and does not attach to a NIC or pin maps.

```bash
mkdir -p build/tests/xdp
make xdp MEM_TIER=1g BUILD_DIR=build/tests
clang -O2 -DXDPFW_MEM_TIER=1 -ffunction-sections -fdata-sections -Wl,--gc-sections -Isrc \
  tests/policy.c src/loader/utils/{config,helpers,xdp,logging,audit,blocks}.c \
  -lxdp -lbpf -lconfig -lelf -lz -o build/tests/policy
sudo build/tests/policy build/tests/xdp/xdp_prog.o
```

### Upgrading

If preserving bans from a build keyed by config path and CLI override, follow the snapshot migration steps below before the first new startup. Rebuild and install `xdpfw`, `xdpfw-add`, `xdpfw-del` and
`xdp_prog.o` together, then restart the service. The filter array now has two
shared banks and a `map_policy` selector. New packet reasons, automatic ban counters
and the lost-event counter change the `map_stats` value size. Dual-stack rules now include a precomputed
IP version. The loader and CLI reject older filter map sizes.
Flow entries carry a policy generation and a 64-bit admission ID.

`make install` preserves existing systemd units. Merge the changes from
[other/xdpfw.service](./other/xdpfw.service) into an existing unit, removing
the old `ip link ... xdp off` command. Run `systemctl daemon-reload` before
restarting. The unit uses `RuntimeDirectory=xdpfw` and a per-invocation
ownership record. Recovery verifies the program and its private stats map on
each original interface before detaching it through libxdp. It requires no
working configuration file. Only one loader at a time can own the shared CLI
pin directory. Independent loaders can run with `pin_maps=false`.

SIGHUP reloads configuration only. After restarting, check
`systemctl status xdpfw` for `sock_ops disabled` and
`journalctl -u xdpfw -b` for startup warnings. If the loader could not
attach or pin the callback, correct the mount or permission issue and
restart to retry. Other abuse scoring and the SYN rate limits remain active.

When attached, the sock_ops callback handles passive SYN refunds, empty
closes and outbound TCP shield warm-up as configured. Each loader pins it at
`/sys/fs/bpf/xdpfw/sockops_link_<stats_map_id>` independently of CLI map
pinning. This keeps refunds available after an abrupt exit while XDP
remains attached. The shipped unit runs `--cleanup-service` before a
restart. For a standalone loader killed without cleanup, detach its XDP
program from all its interfaces before removing only its own link pin.

The shipped `Type=notify` unit expects a loader that sends `READY=1`.
Upgrade the binary before switching the unit type. The loader reports
readiness after attachment and the optional CLI pinning step, and sends
reload status for SIGHUP. The shipped unit retries abnormal termination after five seconds, with
at most 15 starts per 120 seconds. Exit 75 for pending local addresses
or missing required interfaces also triggers a retry. Ordinary configuration errors do not. Stderr goes
to the journal. The loader returns failure on incomplete detach, failed
final snapshots or pin cleanup errors. Check the journal for the result
of the separate `ExecStopPost` recovery attempt.
The unit discards stdout by default. To send events and `[STATS]` to
`journalctl -u xdpfw`, set `StandardOutput=journal` in a service override,
run `systemctl daemon-reload` and restart the service. Set `log_file = "";`
to disable the separate file copy.
Installation preserves an existing `/etc/logrotate.d/xdpfw` configuration.
The supplied policy rotates `/var/log/xdpfw.log` by renaming it and creating
a new file. The loader reopens the file when it detects the inode change.
If redirecting stdout to this file, use `copytruncate` instead.
For manual redirection, use `>>` to preserve existing logs at startup.
When stdout or stderr points to the configured log file, the loader enables
append mode so writes resume at the new end after truncation.

### Startup and policy reloads

The loader validates and populates policy maps before attaching to an interface.
An initialization error stops startup. With `update_time` enabled, the loader
checks file identity, size and nanosecond timestamps. After a failed reload it
retains the previous configuration in memory and retries changed files at
the next check. Check the logs for incomplete rollback of live maps.

* `systemctl reload xdpfw` sends SIGHUP asynchronously. Check the loader log
  for the active generation on success (`verbose >= 1`) or a reload error.
  With `update_time = 0`, send SIGHUP again after correcting a failed reload.
  Changes to interfaces, `strict_attach`, `pin_maps`, `preserve_blocks`, `block_max_entries` or `block6_max_entries` require a restart.
* IPv4 and IPv6 bans use separate LRU maps, each shared across CPUs. When a
  map fills, new bans can evict active bans, including permanent ones.
  Permanent means no expiry. It does not guarantee retention under pressure
  or across restarts. Use configuration rules for durable deny policies.
  Expired bans stop matching immediately. The loader reclaims them in batches
  and speeds up collection at approximately 80% occupancy. After restore,
  each family starts GC after 60 seconds below 80%, 5 seconds at 80%,
  1 second at 90%, or immediately at 95%. Later passes use live samples.
* Set `preserve_blocks = 2;` to keep active IPv4 and IPv6 bans, or `1` for
  permanent bans only. Mode `0` (default) discards the previous snapshot
  on successful startup. Enable preservation before the first stop.
  The loader creates `/var/lib/xdpfw-state/<instance>/blocks` (0600) under a
  private directory keyed by the resolved config path and the sorted
  interface names after applying any CLI override. This works without map
  pinning. When upgrading from an order-sensitive build, keep the original
  interface order for the first start. If the sorted directory is absent,
  the loader locks and renames the directory for that exact order. An
  existing sorted directory takes precedence. No snapshots are merged.
  Subsequent reordering keeps the same snapshot and lock.

  Older builds keyed the directory
  by path and CLI override alone. With the same single `-i` override the
  key is unchanged. Without an override, the old file has no interface
  metadata. To migrate it, stop the old loader, install the new binary
  and confirm that the interface list belongs to the old instance.
  Keep `preserve_blocks` enabled and the config path unchanged. Before
  first startup run `sudo xdpfw --migrate-blocks -c /etc/xdpfw/xdpfw.conf`
  (adjust the path as needed). This offline command locks both directories,
  validates the v2 file and moves it once without overwriting an existing
  snapshot. It never attaches XDP. On success start the service normally.
  A regular startup never imports the path-only legacy file.
  Restore runs before attach. The loader checks the snapshot after attach,
  periodically and after clean detach. Set `block_snapshot_interval` in
  seconds (default 600, reloadable). Zero disables only periodic checks.
  Each check walks the block maps under the policy lock. Equal contents
  skip file replacement and fsync unless the boot or clock anchor changed.
  A changed snapshot is replaced atomically.
  Manual block and unblock commands refresh it under the same lock. When
  pins are available, systemd's `ExecStopPost` also attempts a final save
  after a crash or failed shutdown checkpoint, checking map ownership before
  cleanup. Use matching loader and CLI versions. A snapshot error can follow
  a successful live change.
  Wait for the old unit to finish stopping before launching a separate loader.
  An independent process can otherwise restore an older snapshot and replace
  the pins before the previous invocation finishes its recovery attempt.
  Interrupted writes leave the last complete snapshot available. Live walks
  can miss concurrent changes. A crash can lose changes since the last save.
  Only bans survive. Caches, shields, guards and rate counters start fresh.
* The text header stores a version, boot ID, monotonic time and Unix time
  in nanoseconds. Each row contains an IP and its absolute monotonic deadline
  (zero means permanent). Same-boot restarts preserve the exact deadline.
  Across boots, elapsed wall time counts toward expiry. A correct host clock
  is required. If it predates the snapshot, temporary bans are skipped.
  Duplicate IPs keep the longest ban. Smaller maps favor permanent bans,
  then later deadlines. Invalid files are ignored as a whole. Map import
  errors stop startup and retain the snapshot.
* Builds without `ENABLE_FILTERS` reject enabled dynamic rules. Use
  `filters = ();` when running such a build.
* Unknown top-level names, empty files and embedded NUL bytes fail validation.
  If the previous configuration contained rules or the live table has entries
  (including unsaved CLI changes), reload requires a `filters` list. Use
  `filters = ();` to clear all rules explicitly.
* A successful reload replaces `--ephemeral` mode 0 CLI edits with the file's
  rules, even when only `verbose` or `block_snapshot_interval` changed.
  This applies to automatic reloads and SIGHUP. Mode 0 persists edits by
  default unless `--ephemeral` is passed.
* A writer compiles enabled rules in order, fills the inactive bank and switches
  the selector only after all writes succeed. A packet that detects a switch
  during its scan is dropped without blocking its source and counted under
  `POLICY_SWITCH`.
* Changing the compiled table invalidates cached flows and rule-derived IP
  shields. Socket-derived outbound grants, existing bans, rate counters,
  scan history and abuse scores keep their original lifetimes. A passive
  handshake can still refund points recorded before the policy change.
  An unchanged table preserves caches, including when only the log file
  or statistics interval changes.
* With `ENABLE_IP_RANGE_DROP`, the file defines the entire IPv4 drop list at
  each successful reload. Unsaved ranges can disappear. Range and local IP
  updates are separate from the rule switch and use best-effort rollback.
  When `ENABLE_RODATA_MY_IP` is enabled, changing local IPs requires a restart.
* The loader and rule writers serialize changes with `/run/xdpfw.lock`.
  External editors should replace the file atomically. Mode 0 by default and
  mode 1 with `-s` update live maps before replacing the file. A save error
  leaves the live edit in effect. If only directory sync fails, the new
  file is already visible but may not survive a crash. Both failures
  return a nonzero status. Check the file before repeating an edit.

## 💻 CLI Usage
The following command line arguments are supported when running the firewall.

| Name | Default | Description |
| ---- | ------- | ----------- |
| -c, --config | `/etc/xdpfw/xdpfw.conf` | The path to the config file. |
| -o, --offload | N/A | If set, attempts to load the XDP program in hardware/offload mode. |
| -s, --skb | N/A | If set, forces the XDP program to be loaded using SKB mode instead of DRV mode. |
| -t, --time | N/A | If set, will run the tool for this long in seconds. E.g. `--time 30` runs the tool for 30 seconds before exiting. |
| -l, --list | N/A | Print the configuration from disk with CLI overrides. Unsaved live edits are absent. |
| -a, --audit | N/A | Check the file and local addresses. Warnings and errors return nonzero. Incompatible with `--list` and `--migrate-blocks`. |
| --migrate-blocks | N/A | Move the legacy snapshot to the configured interface list and exit. Incompatible with `-i`, `-l` and `-a`. |
| -h, --help | N/A | Prints a help message. |

Additionally, there are command line overrides for base config options you may include.

| Name | Example | Description |
| ---- | ------- | ----------- |
| -v, --verbose | `-v 3` | Overrides the config's verbose value. |
| --log-file | `--log-file ./test.log` | Overrides the config's log file value. |
| -i, --interface | `-i enp1s0` | Replaces the entire configured interface list with one interface. |
| -p, --pin-maps | `-p 0` | Overrides the config's pin maps value. |
| -u, --update-time | `-u 30` | Overrides the config's update time value. |
| -n, --no-stats | `-n 1` | Overrides the config's no stats value. |
| --stats-ps | `--stats-ps 1` | Overrides the config's stats per second value. |
| --stdout-ut | `--stdout-ut 500` | Overrides the config's stdout update time value. |

## ⚙️ Configuration
There are two configuration methods for this firewall:

1️⃣ **Build-Time Configuration** - Modify hard-coded constants in [`config.h`](./src/common/config.h) by commenting (`//`) or uncommenting options along with setting values. Since these settings are required at build time, the firewall must be rebuilt for changes to take effect.

2️⃣ **Runtime Configuration** - Settings can also be adjusted via a configuration file stored on disk. By default, this file is located at `/etc/xdpfw/xdpfw.conf`, but you can specify a different path using the `-c` or `--config` CLI options.

The [`libconfig`](https://hyperrealm.github.io/libconfig/libconfig_manual.html) library and syntax is used when parsing the config file.

Here are more details on the layout of the runtime configuration.

### Main
| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| verbose | int | `2` | Logging verbosity. Use 5 or higher for LibBPF diagnostics at startup. |
| log_file | string | `/var/log/xdpfw.log` | The log file location. If the string is empty (`""`), the log file is disabled. |
| interface | string \| list of strings | `NULL` | One interface name or an ordered list of up to six names by default. Required for startup unless overridden with `-i`. |
| abuse_profile | string | Build preset (`balanced` by default) | Reloadable. Choose `relaxed`, `balanced` or `strict`. Omit to use the compiled settings. |
| strict_attach | bool | `false` | Require all distinct interface indices at startup. A missing NIC prevents attachment. A failed attach triggers rollback of earlier attachments and startup fails. By default one success suffices. |
| pin_maps | bool | `true` | Pins CLI maps under `/sys/fs/bpf/xdpfw/`. The sock_ops callback has its own link pin. |
| block_snapshot_interval | int | `600` | Seconds between periodic snapshots. `0` disables the timer. |
| preserve_blocks | int | `0` | Persistent ban snapshots. `0` off, `1` permanent bans, `2` all active bans. |
| block_max_entries | int | `0` | IPv4 ban capacity. Zero uses the build's memory tier. |
| block6_max_entries | int | `0` | IPv6 ban capacity. Zero uses the build's memory tier. |
| update_time | int | `0` | Seconds between file checks. Zero disables polling. SIGHUP still requests a reload. The shipped example sets 0. |
| no_stats | bool | `false` | Set to `true` to stop periodic userspace statistics reporting. XDP still updates counters and event logging remains independent. |
| stats_per_second | bool | `false` | Display packet rates in PPS and automatic ban counts as changes since the previous sample. |
| stdout_update_time | int | `10000` | Interval in milliseconds for reporting statistics and flushing buffered logs. |
| filters | list of filter objects | `()` | A list of filters to use with the XDP Firewall. |
| ip_drop_ranges | list of strings | `()` | A list of IP ranges (strings) to drop if the IP range drop feature is enabled. |
| my_ips | list of strings | `()` | Local IPv4 addresses for Stage 0/1 ARP & destination filtering (frozen in `.rodata.cfg` when `ENABLE_RODATA_MY_IP` is enabled; requires restart to update). |
| my_ip6s | list of strings | `()` | Local IPv6 addresses for Stage 1/4 NDP & destination filtering. A nonempty list also includes link-local addresses discovered on the configured interfaces at startup and reload (frozen in `.rodata.cfg` when `ENABLE_RODATA_MY_IP` is enabled; requires restart to update). |

The rule banks, policy selector, local address maps, ARP/NDP switches and
optional IPv4 deny trie use `BPF_F_RDONLY_PROG`. XDP can only read these
maps. Userspace can still publish updates where supported. The separate
`.rodata.cfg` address snapshot stays fixed until restart.

Before attaching, the loader checks each nonempty local address list against
the target interfaces. For a secondary IPv4 address labeled `eth0:1`, use
`interface = "eth0";` and include the address in `my_ips`. The loader and
`--audit` associate the label with `eth0`. A VLAN like `eth0.1` remains
a separate interface.

The loader warns about missing addresses and refuses to apply
a list with no matches. Automatically discovered link-local addresses do not
count toward this check. A matching link-local address listed explicitly
counts and is not auto-added again. Map-based reloads use the
same check and keep the old policy on failure.
Frozen addresses only change on restart. Include the SSH destination address
even when another address matches. A list containing only unbound VIPs or
addresses on other interfaces will prevent startup.

With `strict_attach = true`, a missing interface triggers exit 75 before
address validation. With the default best-effort setting, the loader can
start on a subset of interfaces. It retries via exit 75 when none resolve.
Restart to attach an interface that appeared after a successful start.

If an unmatched family has only link-local addresses or no addresses at
all, startup exits with status 75. A family with non-link-local addresses
but no match takes precedence and causes a configuration error.
The supplied systemd unit allows 15 starts per 120 seconds with a 5-second
restart delay. Rapid failures can exhaust the limit in about 70 seconds.
If the address arrives later, check the configuration and start the service
again after the limit expires.
The loader does not follow lease or prefix changes automatically. Avoid
static destination lists for rotating addresses, or update the configuration
and reload map-based filters or restart frozen ones.

For default-deny policies, place the PMTUD examples in `xdpfw.conf.example`
before the final DROP and replace each destination with your local address.
The TCP/UDP outbound bypass does not cover ICMP errors.

### Filter Object
| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| enabled | bool | `true` | Whether the rule is enabled or not. |
| log | bool | `false` | Request [rule events](#filter-logging) for eligible matches. Sampling and cache hits limit output. |
| action | int | `1` | The value of `0` drops or blocks the packet while `1` allows/passes the packet through. |
| block_time | int | `0` | DROP only. Seconds to request a source ban (0–2,592,000, i.e. 30 days). Zero (default) disables a direct ban by this rule; independent scan detection can still apply. |
| allow_time | int | `0` | ALLOW only. Seconds to cache eligible TCP or UDP flows (0–65,535). Zero disables caching for the rule. |
| ip_pps | int64 | `NULL` | Matches at or above this packets-per-second threshold for a source IP. |
| ip_bps | int64 | `NULL` | Matches at or above this bytes-per-second threshold for a source IP. |
| flow_pps | int64 | `NULL` | Matches at or above this packets-per-second threshold for a flow (source IP, source port, destination port, and protocol). |
| flow_bps | int64 | `NULL` | Matches at or above this bytes-per-second threshold for a flow (source IP, source port, destination port, and protocol). |

#### IP Options
| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| src_ip | string | `NULL` | The source IPv4 address to match (e.g. `10.50.0.3`). CIDRs are also supported (e.g. `10.50.0.0/24`)! |
| dst_ip | string | `NULL` | The destination IPv4 address to match (e.g. `10.50.0.4`). CIDRs are also supported (e.g. `10.50.0.0/24`)! |
| src_ip6 | string | `NULL` | The source IPv6 address to match (e.g. `fe80::18c4:dfff:fe70:d8a6`). |
| dst_ip6 | string | `NULL` | The destination IPv6 address to match (e.g. `fe80::ac21:14ff:fe4b:3a6d`). |
| min_ttl | int | `NULL` | The minimum IPv4 TTL or IPv6 Hop Limit to match. |
| max_ttl | int | `NULL` | The maximum IPv4 TTL or IPv6 Hop Limit to match. |
| min_len | int | `NULL` | Minimum XDP frame length in bytes, including Ethernet. |
| max_len | int | `NULL` | Maximum XDP frame length in bytes, including Ethernet. The matcher caps length at 65,535. |
| tos | int | `NULL` | Exact 8-bit IPv4 ToS or IPv6 Traffic Class, including DSCP and ECN (0–255). |

#### TCP Options
Set `tcp_enabled = true` to match TCP. Each flag accepts `true` (must be set)
or `false` (must be clear). Omit the flag to ignore it.

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| tcp_enabled | bool | `false` | Whether to enable TCP on this filter rule. |
| tcp_sport | int \| string | `NULL` | The TCP source port to match with single range support (e.g., `"20-22"`). |
| tcp_dport | int \| string | `NULL` | The TCP destination port to match with single range support (e.g., `"20-22"`). |
| tcp_syn | bool | `unset` | Required value of the SYN flag. |
| tcp_ack | bool | `unset` | Required value of the ACK flag. |
| tcp_rst | bool | `unset` | Required value of the RST flag. |
| tcp_psh | bool | `unset` | Required value of the PSH flag. |
| tcp_urg | bool | `unset` | Required value of the URG flag. |
| tcp_fin | bool | `unset` | Required value of the FIN flag. |
| tcp_ece | bool | `unset` | Required value of the ECE flag. |
| tcp_cwr | bool | `unset` | Required value of the CWR flag. |

#### UDP Options
Set `udp_enabled = true` to match UDP ports.

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| udp_enabled | bool | `false` | Whether to enable UDP on this filter rule. |
| udp_sport | int \| string | `NULL` | The UDP source port to match with single range support (e.g., `"9000-9010"`). |
| udp_dport | int \| string | `NULL` | The UDP destination port to match with single range support (e.g., `"9000-9010"`). |

#### ICMP Options
ICMPv4 and ICMPv6 share numeric `icmp_type` and `icmp_code` filters. Type 3 means Destination Unreachable in IPv4 and Time Exceeded in IPv6. With the default `ALLOW_SINGLE_IP_V4_V6` setting, use separate rules with `dst_ip` for IPv4 and `dst_ip6` for IPv6. A rule with no address condition can match both families.

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| icmp_enabled | bool | `false` | Whether to enable ICMP on this filter rule. |
| icmp_code | int | `NULL` | The ICMP code to match. |
| icmp_type | int | `NULL` | The ICMP type to match. |

#### Notes
* Single-family address conditions restrict the rule to that family by default.
  Dual-stack rules must specify the same directions in both families. For
  example, `src_ip` with `src_ip6` is valid. Split `src_ip` with `dst_ip6`
  into separate rules. Source exemptions still require a matching explicit
  source address in the packet's own family. IPv4 /0 grants no exemption.
* Reserve the whole compiled `OUTBOUND_PORT_MIN..OUTBOUND_PORT_MAX` interval
  for outbound traffic, even when the system's ephemeral range is narrower.
  A UDP listener in this interval can take the unconnected UDP bypass.
  The build warning skips loopback bindings. Wildcard and private-network
  bindings can still receive traffic on a protected interface.
* Stage 1 drops IPv4 fragments and IPv6 packets carrying a Fragment header, including atomic fragments. This applies before source allowlists, outbound socket checks and dynamic rules. Fragments cannot trigger a source ban. Keep UDP datagrams within the path MTU. Losing a fragmented DNS reply may cause a timeout instead of TCP fallback.
* For host-local TCP services, orphan ACKs on listening and closed ports share `TCP_NO_SOCK_PASS_MAX_PPS` when `ENABLE_TCP_INBOUND_SOCK_CHECK` is enabled. Closed service ports count toward scan detection first. Unmatched outbound ports skip scan detection. Explicit source allow rules retain their exemption. Forwarded services behind DNAT may lack a matching host socket.
* A successful dynamic ban revokes both grants. A service-port DROP can ban a shielded peer. On ephemeral ports, a shield normally prevents a late reply from triggering a ban. A reply over the cache limit can still trigger a positive `block_time`.
* A failed block-map write still drops the packet. Check `FILTER_BLOCK_FAILED`, `PORT_SCAN_FAILED` and `ABUSE_STRIKE_FAILED` alongside the ban failure diagnostics. Dynamic rule logs mark a failed write with `[block-failed]` and a zero effective block time.
* Omit optional fields to use their defaults. Unknown rule fields and incorrect types fail validation. Use `true` or `false` for booleans, integer `0` or `1` for actions, and a single integer or string for each port or port range.
* Enable the corresponding protocol for TCP, UDP or ICMP conditions. Use separate rules for different protocols. IPv6 address conditions require an IPv6 build.
* A valid cache hit skips the rule scan. TCP requires a live inbound grant with the same generation and nonzero `admission_id` as the tuple. Renewal keeps the ID. Re-admission after expiry, revocation or eviction assigns a new ID, so old tuples must pass the checks again.
* Inbound UDP caches only the tuple and never grants an IP shield. A successful ban revokes the source's UDP admission ID. Re-admission assigns a new ID, so old tuples cannot resume after a short ban. A stale ID misses without deleting a newer tuple.
* Exceeding an `ALLOW_CACHE_MAX_*` threshold forces a rescan and prevents re-caching until the rate falls. A flow excess evicts only the affected tuple. An IP excess revokes inbound TCP trust even on a new tuple or ICMP. An explicit source ALLOW keeps its exemption. A live outbound grant retains its own expiry and prevents scan strikes on closed ports and generic soft drops.
* Ban write failures report busy, full and other errors separately, as totals or deltas over each stats interval.
* The first matching rule wins. Conditions in the same rule are combined with AND. A packet without a match still goes through the applicable allow-path checks.
* The default limit of 1,000 configured entries (`MAX_FILTERS` in [config.h](./src/common/config.h)) includes disabled and unreachable rules. Publication skips those entries and preserves the original indices for logs.
* Each port field accepts a single port or one inclusive range. Use separate rules for disjoint ranges.

#### Packet processing and deployment limits

Packet pipeline overview (evaluated in order; first drop or fast-path allow terminates processing):

| Stage | Scope & checks | Verdict / effect | Bypassed by `src_ip` ALLOW? |
|---|---|---|---|
| **Stage 0** | Ethernet & ARP (`ENABLE_ARP_FILTER`: RFC 826 sanity, target IP in `my_ips`) | Drop invalid/foreign ARP; pass valid ARP | No |
| **Stage 1** | L3 IPv4/IPv6 sanity, bogons (`0.0.0.0/8`, `127.0.0.0/8`, `>=224.0.0.0/3`, `::1`, `ff00::/8`), **all IP fragments**, local dst (`my_ips`/`my_ip6s`) | Drop only (never bans) | No |
| **Stage 2** | Active source ban (`map_block`/`map_block6`) & static IPv4 CIDR trie (`map_range_drop`) | Immediate `XDP_DROP` (read-only hot path) | No |
| **Stage 3** | L4 protocol whitelist (TCP, UDP, family ICMP only) | Drop other L4 protocols / IPv6 ext chains | No |
| **Stage 4** | ICMP/ICMPv6 bounds, NDP (`ENABLE_NDP_FILTER`: RA/NS/NA pass), global ICMP rate limits | Pass valid NDP; drop invalid/over-limit ICMP | No |
| **Stage 5** | TCP bounds, IPv4 options, multicast/broadcast, zero port, `TCP_JUNK_PORTS`, `TCP_SYNACK_REFLECTION`, `TCP_SYN_SPOOF_SPORTS`, invalid flags, pure-SYN MSS/modern options & TFO data, global SYN RL | Drop (junk ports ban; malformed SYNs add `+3` abuse) | No |
| **Stage 6** | UDP bounds, IPv4 options, multicast/broadcast, zero port, `UDP_JUNK_PORTS`, `UDP_AMP_SPORTS`, `ENABLE_QUIC_PREFILTER` (UDP 443 QUIC v1/v2) | Drop (junk ports ban; invalid QUIC adds `+3` abuse) | No |
| **Fast Path** | Outbound bypass (`OUTBOUND_PORT_MIN..MAX`: connected TCP/UDP grants 300s outbound shield; unconnected UDP uses Tier 1/2 rate limits) & 5-tuple `map_allow` cache (below `ALLOW_CACHE_MAX_*`) | Immediate `XDP_PASS` (skips Stage 7) | N/A |
| **Stage 7** | Dynamic rules (`filters`, first match wins) → per-IP SYN/QUIC/ICMP RL → `sock_ops` pending ban drain → inbound TCP/UDP socket checks, `PORT_SCAN`, `HALF_SYN`, orphan TCP → `map_allow`/shield minting | `XDP_PASS` or `XDP_DROP` (with optional ban) | Yes (skips Stage 7 guards & refunds empty-close points) |

The loader targets host-local services. An Ethernet VLAN tag still visible
at XDP does not match the supported EtherTypes. Stage 3 accepts direct
TCP, UDP and family-specific ICMP. GRE, ESP, SCTP and IPv6 extension
header chains are outside this policy. A dynamic ALLOW cannot override
an earlier drop. Check VLAN offload, tunnel endpoints and container port
translation on the target host before enabling strict attachment.

Stages 4–6 validate ICMP, TCP and UDP header bounds even when their
optional policy checks are disabled. Ethernet padding cannot satisfy a
short IP payload. The default TCP and UDP prefilters reject IPv4 options,
then multicast destinations and IPv4 limited broadcast, then a zero
source or destination port. The first rejection determines the reason.
TCP also drops optionless pure SYNs and requires a recognized Fast Open
cookie for data on a pure SYN. The UDP check rejects a zero source
port even though it is allowed by
[RFC 768](https://www.rfc-editor.org/rfc/rfc768.html). These restrictions
can affect specialized clients. With NDP filtering enabled, valid Router Advertisements, Neighbor
Solicitations and Neighbor Advertisements exit in Stage 4. Other accepted ICMP packets reach rules without a tuple.

Stage 2 checks active bans before socket exceptions and cache hits. A ban
applies to the source address across protocols in its family. Automatic
writers share the per-address guard and only extend existing deadlines.
A manual set can shorten a ban. GC rechecks the deadline under the guard.
Startup imports into fresh maps before attachment. No live grants need
revocation during that import.

#### Map sizing

Start with shared counters and measure on the deployment host. Per-CPU
rate maps multiply value storage by the number of possible CPUs and
change rate-limit semantics. Compare `memlock` in map FD information
under `/proc/<loader-pid>/fdinfo`, counting each map ID once. This is
kernel map accounting, separate from loader RSS and verifier stack use.
Use `MEM_TIER` for general sizing and the two block capacity settings
for the ban LRUs. Reducing capacity can evict active entries sooner.
When `ENABLE_ALLOW_CACHE` is disabled, the two tuple maps request one
entry each for CLI compatibility. IP shields retain their normal capacity.

#### Rate rules and cached traffic

Rate counters include the current packet in a one-second window. BPS counts
bytes as seen by XDP, including headers. The default cache limits are
20,000 packets/s or 12,500,000 bytes/s (100 Mbps) per flow and 30,000
packets/s or 25,000,000 bytes/s (200 Mbps) per source IP. A flow counter
groups the source IP, source port, destination port and protocol across
local addresses. A source counter combines services and protocols.
With `ENABLE_PERCPU_LRU`, each CPU applies the thresholds independently.

A cache hit skips dynamic rules even at the exact soft limit. A counter
**above** a nonzero soft limit forces a scan. Zero disables that cache
check. A dynamic rate condition matches **at or above** its value.
For example, a cached flow can skip a DROP at 10,000,000 bytes/s until
it exceeds 12,500,000 bytes/s. To enforce the lower threshold, lower
the corresponding cache limit below it or set `allow_time = 0` on every
overlapping ALLOW. The loader and CLI warn about potential overlap by
address family and protocol. Check addresses, ports and rule order yourself.
Even above the cache limit, an earlier matching ALLOW wins the rescan.

Put explicit source exemptions first, then rate DROPs, then ordinary
service ALLOWs. Use separate rules to trigger on any threshold. Conditions
in one rule must all match. Start with `block_time = 0` to observe drops
before enabling bans. Even a flow rule with a positive block time can ban
the entire source IP on the first matching packet. Allow for shared NAT,
legitimate uploads and ACKs from clients downloading from the VPS.
Verified outbound TCP and connected UDP replies bypass these counters.

The unconnected UDP bypass requires a local destination port inside the
compiled outbound range (default `42000–43999`) and a matching unconnected
UDP socket. The remote source port and public/private address classification
do not select this path. Keep UDP listeners outside the reserved range.

Unconnected outbound UDP shares flow accounting but uses its own source
and local port counters. Its first tier drops packets above 10,000 PPS or
100 Mbps per flow, or 12,000 PPS or 120 Mbps per source. Dropped packets
still count toward the source ban threshold of 20,000 PPS or 200 Mbps.
A saturated local port bucket (24,000 PPS or 240 Mbps) drops before source
accounting. Otherwise a matching explicit source ALLOW exempts the packet
from both tiers and does not record a strike. These checks grant no IP shield.

By default, the first hard excess only drops packets and preserves existing
grants. A 300-second source ban requires another hard excess in the next
one-second source window, at least 1,000 ms after the first excess in the
previous window. An earlier packet in that second window can still be
dropped without a ban. A quiet window or a full window of idle time after
expiry breaks the sequence. Per-CPU builds require both observations on
the same CPU. The ban itself applies across CPUs and protocols.

In `src/common/config.h`, set `OUTBOUND_UDP_UNCONN_CONFIRM_MS` (1–1000)
to adjust the minimum separation without changing the rate counters.
`OUTBOUND_UDP_UNCONN_BLOCK_WINDOWS` defaults to 2. Setting it to 1 restores
immediate bans and removes confirmation history. Rebuild and restart after
changes. History is transient and independent of policy reloads and ban
snapshots. Manual unblock also attempts to clear that source's unconnected
UDP counter across CPUs. A missing counter pin produces a warning and
does not prevent the unblock.

### Ban lifetime and statistics

The default abuse counter is separate from the port scan counter. It
combines TCP and UDP events per source IP across ports in a fixed
60-second window starting with the first scored packet.
At 10 points it attempts a 1,800-second source ban across services.

| abuse_profile | Threshold | Window | Ban duration |
|---|---:|---:|---:|
| relaxed | 14 | 60 s | 600 s |
| balanced | 10 | 60 s | 1,800 s |
| strict | 6 | 120 s | 3,600 s |

Changing the profile leaves existing score windows and bans intact.
The new threshold applies to existing scores. With abuse scoring enabled,
the profile also sets the duration of new scan and junk bans where enabled.

Scoring & exemption summary:

| Signal | Weight / trigger | Cooldown & refund | Exempted / skipped when |
|---|---|---|---|
| **Malformed packet** (Stage 5/6: bad/optionless SYN, non-TFO SYN+Data, invalid QUIC) | `+3` | None / non-refundable | Non-blockable source or live IP shield (**not** bypassed by Stage 7 `src_ip` ALLOW) |
| **Dropped orphan TCP** (Stage 7 non-ephemeral port, over global ACK budget) | `+2` | None / non-refundable | Non-blockable source, live IP shield, explicit `src_ip` ALLOW, or ACK passed under global budget |
| **Half-open pure SYN** (Stage 7 listened port on cached ALLOW within cache limits) | `+2` | 3 s cooldown; `PASSIVE_ESTABLISHED_CB` refunds up to `4` | Non-blockable source, live IP shield, explicit `src_ip` ALLOW, `allow_time = 0`, or `sock_ops` inactive |
| **Empty / short-reply close** (`sock_ops` `BPF_TCP_CLOSE`: `rx == 0` or `acked <= 16`) | `+2` | 2 s cooldown; real-exchange close refunds up to `4`; threshold revokes inbound shield & `udp_id` | Non-blockable source or live **outbound** IP shield; explicit `src_ip` ALLOW atomically clears pending empty-close points on Stage 7 |
| **Port scan (`PORT_SCAN`)** (separate LRU: ≥ 3 distinct non-ephemeral ports in 600 s, last 2 remembered) | `3` strikes → ban | No refund; single-port or 2-port alternation does not advance | Non-blockable source, live IP shield, outbound ports `42000-43999`, explicit `src_ip` ALLOW, or DROP with `src_ip`/rate/`block_time > 0` |

* Rejected SYN options, optionless SYNs, SYN data without a recognized
  cookie and invalid QUIC headers add 3 points per packet.
* Dropped orphan TCP packets on non-ephemeral ports add 2 points.
  ACKs admitted by the global allowance add none.
* A pure SYN to a listener adds 2 points at most once every 3 seconds when
  its ALLOW rule permits caching and the packet is within cache limits.
  This requires inbound TCP socket checks and the allow cache.
  The loader enables scoring only after attaching and pinning a
  `BPF_PROG_TYPE_SOCK_OPS` program on `/sys/fs/cgroup` (cgroup v2).

When the kernel completes a passive TCP handshake,
`BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB` refunds up to two pending SYN
charges (4 points by default) for the source IP. IPv4-mapped IPv6 peers
use the IPv4 score. The callback can refund an idle preconnection or
a short TCP probe before the client sends any data. It leaves malformed
and orphan points, the scoring window and the SYN cooldown unchanged.
It never grants a cached flow or IP shield. Those still require the
normal XDP admission checks.

Refunds use the source IP across ports and connections. A completed
handshake can therefore refund another connection's pending points
behind the same NAT. A TCP attempt abandoned before the handshake
completes, for example when HTTP/3 wins a connection race, produces no
callback. A later refund cannot undo an existing ban. If this pattern
causes false bans, set `ABUSE_WEIGHT_HALF_SYN` to zero in
`src/common/config.h`, rebuild and restart to disable just this score
without disabling the other sock_ops features.

A passive close can add a separate 2 points even after the SYN refund.
The default close check counts connections with no received bytes or at
most 16 acknowledged bytes from the server. It scores at most once every
2 seconds per source. A close with a larger exchange refunds up to two
empty-close charges. Set `ABUSE_EMPTY_CONN_MAX_ACKED=0` at build time
to count only zero-receive closes, or `ABUSE_WEIGHT_EMPTY_CONN=0` to
disable close scoring. Check these settings for frequent TCP-only probes
and services that normally send short replies.

An outbound IP shield exempts the peer from close scoring. At threshold,
sock_ops revokes inbound shield and UDP admission so a subsequent eligible
packet can trigger the ban. An explicit source ALLOW reaching Stage 7
clears outstanding empty-close points while preserving other scores.

Packet scoring skips sources excluded from automatic bans and
peers with a live IP shield. An explicit source ALLOW skips Stage 7
scoring. It cannot bypass the TCP and UDP prefilters. Closed ports
are checked for scans before orphan scoring. A scan that already
decided the drop ends processing for that packet. Set
`ABUSE_STRIKE_THRESHOLD` to zero at build time to disable abuse scoring independently of scans.

Scoring does not emit a log for each point. Each counted packet has one
verdict. For example, four invalid QUIC datagrams from a new, eligible
source within the window produce three `QUIC_INVALID` drops under UDP
and one `ABUSE_STRIKE` drop under FILTER on successful escalation. The
ban event reports the triggering protocol, addresses, ports and cumulative
score (12 in this example). With block map accounting enabled, subsequent
packets during the ban count as `BLOCK_MAP`.

A failed ban attempt starts a 250 ms backoff. The next eligible packet
after backoff can retry while the score window remains active. The
failure and eligible drops during backoff count as `ABUSE_STRIKE_FAILED`.
Only failed ban operations increment the busy, full or error diagnostics.
An already sufficient ban counts as a successful escalation without another write or ban event.

With QUIC filtering enabled, both `SYN_RL` and `QUIC_RL` ban events show
the shared per-source `QUIC/SYN PPS`. Their tags identify the protocol
that triggered the ban. Global and soft limit drops have separate TCP and UDP
counters and do not generate ban events.

A DROP with `block_time = 0` issues no direct ban. With scan detection
enabled, a generic TCP/UDP DROP without a source address or rate condition
can still count toward a scan ban outside the outbound port range.

Summary of `block_time` / `allow_time` interactions with automatic guards:

| Rule setting | Caching & shields | Automatic guards triggered / skipped |
|---|---|---|
| DROP, `block_time > 0` | Bans source directly for `block_time` s (ignores inbound shield on non-outbound ports) | Skips `PORT_SCAN` escalation; logs on ban application |
| DROP, `block_time = 0` | Drop-only, no direct ban | Feeds `PORT_SCAN` outside `OUTBOUND_PORT_MIN..MAX` when no `src_ip` or rate condition is set; `log = true` is sampled at most once per second per rule |
| ALLOW, `allow_time > 0` (TCP/UDP) | Mints `map_allow` + `map_allow_ip` inbound shield on established TCP; mints `map_allow` + `udp_id` only on open UDP (no IP shield) | Enables `HALF_SYN` scoring on listened SYNs (refunded on handshake); cached hits skip Stage 7 rules until `ALLOW_CACHE_MAX_*` is exceeded; active inbound shield exempts `PORT_SCAN` and Stage 5-7 abuse scoring (revoked on empty-close threshold); closed ports never cache and still feed `PORT_SCAN` |
| ALLOW, `allow_time = 0` | No `map_allow` cache and no inbound shield | Skips `HALF_SYN` scoring; always evaluates Stage 7 rate rules; still drains pending `sock_ops` empty-close bans and feeds `PORT_SCAN` on closed ports |

Explicit `src_ip`/`src_ip6` ALLOW rules (regardless of `allow_time`) additionally skip Stage 7 per-IP handshake rate limits, `PORT_SCAN`, `HALF_SYN`, and orphan scoring, and atomically refund pending `sock_ops` empty-close points (they do not bypass Stage 1 or Stage 5/6 prefilters).

The default scan policy bans an unshielded peer for 1,800 seconds after three
distinct destination ports in a 600-second window. The counter remembers
only the last two ports that earned a strike. With a threshold above
three, a previously counted port can earn another strike in that window.
Repeated traffic to one port alone cannot reach the threshold. Eligible
probes of closed host ports can also earn strikes on the allow path.
TCP and UDP share the same destination port history. Scan bans use
`PORT_SCAN` and `PORT_SCAN_FAILED` under FILTER with the same retry policy.

The two scores live in separate LRU maps per address family. Eviction
can discard a partial score. Concurrent packets can race on score updates,
so thresholds are approximate under contention. A successful escalation
clears its own score. Rule reloads do not reset the score maps and ban
snapshots do not save them.

Packets hitting an active ban drop before rule evaluation and leave the
deadline unchanged. Concurrent automatic requests keep the longer deadline
or an existing permanent ban. An explicit manual ban can replace either.
After expiry, a new violation can start another ban before GC removes the
old entry.

The guard owner publishes the deadline and retires UDP admission and both
IP grants before releasing the guard. Dynamic DROP rules with a positive
block time, extreme handshake rates and confirmed unconnected UDP abuse can
revoke grants even if the block write fails
while holding the guard. A writer that cannot acquire the guard never
revokes grants. A failed UDP attempt can retry while its claim still matches.

Cumulative logs include the entries restored at startup. For example,
`Bans (total) total=160 restored=128 applied=32 cancelled=2` reports
128 restored entries plus 32 successful automatic ban writes since startup.
The total counts both new bans and extensions. Expiry and removal do not
decrease it, so it cannot tell you how many IPs are currently blocked.

* `Logs dropped` counts failed event reservations in the 256 KiB ring
  buffer, excluding intentional sampling. It follows total or delta mode.
* `restored` counts IPv4 and IPv6 entries successfully imported from the
  snapshot, including manual bans. The snapshot does not record their origin.
* `total` is `restored + applied`. Manual edits during this run, exemptions,
  failed writes and cancelled requests do not increase it. In per-second
  mode, `Auto bans (delta)` reports only changes to `applied` and `cancelled`
  over the reporting interval.
* `applied` counts new bans and extensions. A concurrent request covered by
  an existing deadline still counts as a packet drop. It skips the ban
  write and event, leaving `applied` unchanged.
* `cancelled` counts UDP claims that failed revalidation under the guard,
  for example after a window rollover, LRU eviction or manual reset.
* `busy`, `full` and `error` report contention, capacity or allocation
  failures, and other write errors. A hard-limit packet counter alone
  cannot tell you whether the source was banned.

### Runtime Example
This example uses the default build. It drops UDP traffic to port 9000
without directly banning the source and caches eligible TCP flows to port
443 for 60 seconds. Other traffic follows the built-in checks and default
pass policy. Replace `ens18` with your interface. For static source denies,
see [the optional range feature](#static-ipv4-source-denies).

```ini
verbose = 2;
log_file = "/var/log/xdpfw.log";
interface = "ens18";
pin_maps = true;
update_time = 15;
no_stats = false;
stats_per_second = true;

filters = (
    { action = 0; udp_enabled = true; udp_dport = 9000; block_time = 0; },
    { action = 1; tcp_enabled = true; tcp_dport = 443; allow_time = 60; }
);
```

## 🔧 The `xdpfw-add` & `xdpfw-del` Utilities
When the main BPF maps are pinned to the file system (depending on the `pin_maps` runtime option detailed above), this allows you to add or delete rules while the firewall is running using the `xdpfw-add` and `xdpfw-del` utilities.

Manual blocking installs the ban before revoking the UDP admission ID and
IP shield. Manual unblocking (`xdpfw-del -m 2`) revokes both before removing
an active ban. Both operations skip the flow table scan. If revocation fails,
the ban stays in place and the command reports an error. Mode 4 explicitly
evicts cached flows without changing the ban.

Manual unblock also tries to delete that source's abuse score, scan history
and unconnected UDP confirmation history before removing the ban. Automatic
escalation normally clears only the score that triggered it. Missing or
incompatible history pins produce warnings and do not prevent unblocking.
Restart the updated loader to publish the new pins. An unblock does not
reset unrelated rate limits or prevent fresh violations.

### Static IPv4 source denies

**Check your management IP and outbound dependencies first.** Stage 2 checks
`map_range_drop` after the single-IP block map and before source allowlists,
cached flows, IP shields and outbound socket checks. A matching prefix also
drops replies from servers in that range. A later ALLOW rule cannot make an
exception. Avoid `0.0.0.0/0`, which covers every IPv4 source.

1. Uncomment `#define ENABLE_IP_RANGE_DROP` in [config.h](./src/common/config.h).
   Rebuild and install the loader, CLI tools and XDP object together, then
   restart the service. This adds a prefix lookup for IPv4 packets that pass
   the single-IP block check. Leave it disabled if you only need GC reports.
2. Set the top-level `ip_drop_ranges` list in the active configuration.
   The default limit is 4,096 entries (`MAX_IP_RANGES`). For example, to
   drop one network and one individual source, use the following list.

   ```ini
   ip_drop_ranges = ( "192.0.2.0/24", "198.51.100.42/32" );
   ```

3. After editing the list, run `sudo systemctl reload xdpfw` and check the
   loader log. A successful reload reconciles the entire list, including
   removals. Use `ip_drop_ranges = ();` to clear all static prefixes.

With `pin_maps = true`, mode 1 can also change a running firewall. The
examples below add a prefix and then undo that change. Use `-c PATH` with
both commands if the loader uses a nondefault configuration file.

```bash
sudo xdpfw-add -m 1 -d 203.0.113.0/24 -s
sudo xdpfw-del -m 1 -d 203.0.113.0/24 -s
```

* `-s` also saves the change to the config file. Without it, a reload or
  restart can replace the live edit. If saving fails after the map update,
  check both the running policy and the file. You can retry a deletion with
  `-s` if the prefix is already absent from the map but still in the file.
  This removes all equivalent spellings of that exact prefix.
* A CIDR-only change does not flush cached flows or IP shields. The deny
  takes precedence while present. After removal, still-valid entries can
  apply again unless another prefix or single-IP ban blocks the source.
* Host bits are masked, so `192.0.2.42/24` targets `192.0.2.0/24`. A bare
  IPv4 address means `/32`. Deleting a narrower prefix leaves any covering
  prefix in force. To allow one IP inside a denied range, split the range
  into prefixes that exclude that IP.
* Static prefixes have no expiry. GC and `preserve_blocks` do not manage them.
  Use mode 2 with `--expires` for a timed single-IP ban. Removing that ban
  does not lift a static CIDR deny, and removing a CIDR leaves individual
  bans intact.

### General CLI Usage
The following general CLI arguments are supported with these utilities.

| Name | Example | Description |
| ---- | ------- | ----------- |
| -c, --cfg | `-c ./local/conf` | Config file for mode 0 and saved range edits. Defaults to `/etc/xdpfw/xdpfw.conf`. |
| -s, --save | `-s` | Save changes to the config file. Enabled by default in mode 0 (since mode 0 rebuilds the whole table from the config on each invocation); optional in mode 1. |
| --ephemeral | `--ephemeral` | Update live filters in mode 0 without writing the config file (conflicts with `-s`). The next mode 0 edit or successful reload replaces unsaved rules. |
| -m, --mode | `-m 1` | The mode to use (0 = dynamic filters, 1 = IP range drop list, 2 = source IP block list). For `xdpfw-del`, mode 3 sweeps expired entries and mode 4 evicts a source’s shield and cached flows. Block GC uses bounded batches. Shield and flow sweeps stop with an error after twice the map capacity. |
| -i, --idx | `-i 3` | 1-based filter index. `xdpfw-add -i` replaces the entire rule and requires `--action`. Omitted fields use defaults. `xdpfw-del -i` deletes the rule. |
| -d, --ip | `-d 192.168.1.0/24` | The IP range or source IP when running in IP range drop list or source IP block list modes. |
| -v, --v6 | `-v` | Use IPv6 for mode 2 or `xdpfw-del` mode 4. |

### The `xdpfw-add` Tool
This CLI tool allows you to add dynamic rules, IP ranges to the drop list, and source IPs to the block list. I'd recommend using `xdpfw-add -h` for more information.

Mode 0 appends by default. If the publication audit finds that the new
or replacement rule is enabled but unreachable, the command fails before
writing maps or saving the file. This also applies to `--ephemeral`.
Disabled rules can still be saved. A successful edit that leaves the
compiled table unchanged reports the current generation.

With the example configuration, insert a TCP rule before the catch-all
ALLOW to drop port 8080 without directly banning the source.

```bash
sudo xdpfw-add --insert-before 1 --tcp 1 --tdport 8080 --action 0 --block-time 0
```

#### Additional CLI Usage
The following CLI arguments are supported.

| Name | Example | Description |
| ---- | ------- | ----------- |
| -e, --expires | `-e 60` | Mode 2 duration in seconds. Omit or use zero for an indefinite block. A successful block revokes the source IP shield. |
| --match-all | `--match-all --action 0` | Explicitly create a mode 0 rule with no match conditions. Required for a catch-all. |
| --insert-before | `--insert-before 1` | Insert before an existing 1-based mode 0 index. Shifts that rule and later rules down by one. Conflicts with `-i`. |
| --allow-time | `--allow-time 60` | Cache eligible flows for this many seconds on ALLOW. |
| --enabled | `--enabled 0` | Enables or disables dynamic filter. |
| --action | `--action 1` | The action to perform on packets that match the filter (0 = drop, 1 = allow). |
| --log | `--log 1` | Enables or disables logging for the dynamic filter. |
| --block-time | `--block-time 60` | Source ban duration in seconds for a DROP. Zero disables the direct ban and leaves independent scan detection enabled when configured. |
| --sip | `--sip 192.168.1.0/24` | The source IPv4 address/range to match with the dynamic filter. |
| --dip | `--dip 10.90.0.0/24` | The destination IPv4 address/range to match with the dynamic filter. |
| --sip6 | `--sip6 2001:db8::1` | The source IPv6 address to match with the dynamic filter. |
| --dip6 | `--dip6 2001:db8::2` | The destination IPv6 address to match with the dynamic filter. |
| --min-ttl | `--min-ttl 0` | Minimum IPv4 TTL or IPv6 Hop Limit. |
| --max-ttl | `--max-ttl 6` | Maximum IPv4 TTL or IPv6 Hop Limit. |
| --min-len | `--min-len 42` | The packet's minimum length to match with the dynamic filter. |
| --max-len | `--max-len 96` | The packet's maximum length to match with the dynamic filter. |
| --tos | `--tos 1` | Match the IPv4 ToS or IPv6 Traffic Class byte. |
| --ip-pps | `--ip-pps 10000` | The minimum PPS rate of a source IP to match with the dynamic filter. |
| --ip-bps | `--ip-bps 126000` | The minimum BPS rate of a source IP to match with the dynamic filter. |
| --flow-pps | `--flow-pps 3000` | The minimum PPS rate of a source flow to match with the dynamic filter. |
| --flow-bps | `--flow-bps 26000` | The minimum BPS rate of a source flow to match with the dynamic filter. |
| --tcp | `--tcp 1` | Enables or disables TCP matching with the dynamic filter. |
| --tsport | `--tsport 22` | The TCP source port to match with the dynamic filter. |
| --tdport | `--tdport 443` | The TCP destination port to match with the dynamic filter. |
| --urg | `--urg 1` | Require URG set (`1`) or clear (`0`). Omit to ignore it. |
| --ack | `--ack 1` | Require ACK set (`1`) or clear (`0`). Omit to ignore it. |
| --rst | `--rst 1` | Require RST set (`1`) or clear (`0`). Omit to ignore it. |
| --psh | `--psh 1` | Require PSH set (`1`) or clear (`0`). Omit to ignore it. |
| --syn | `--syn 1` | Require SYN set (`1`) or clear (`0`). Omit to ignore it. |
| --fin | `--fin 1` | Require FIN set (`1`) or clear (`0`). Omit to ignore it. |
| --ece | `--ece 1` | Require ECE set (`1`) or clear (`0`). Omit to ignore it. |
| --cwr | `--cwr 1` | Require CWR set (`1`) or clear (`0`). Omit to ignore it. |
| --udp | `--udp 1` | Enables or disables UDP matching with the dynamic filter. |
| --usport | `--usport 53` | The UDP source port to match with the dynamic filter. |
| --udport | `--udport 9000` | The UDP destination port to match with the dynamic filter. |
| --icmp | `--icmp 1` | Enables or disables ICMP matching with the dynamic filter. |
| --code | `--code 1` | The ICMP code to match with the dynamic filter. |
| --type | `--type 8` | The ICMP type to match with the dynamic filter. |

### The `xdpfw-del` Tool
This CLI tool allows you to delete dynamic rules, IP ranges from the drop list, and source IPs from the block list.

#### Manual GC and IPv4 prefix statistics

```bash
sudo xdpfw-del -m 3
sudo xdpfw-del -m 3 --prefix-stats
```

For candidate shield and tuple deletions, the sweep rereads the value.
The `changed` count reports replacements observed and skipped. The final
lookup and deletion are separate operations, so the sweep is best effort.

Both commands **run garbage collection** on the pinned maps, including the
shield and flow sweeps. Add `-p` or `--prefix-stats` to rank up to ten IPv4
`/24` networks by active single-address bans. Ties use ascending network
order. IPv6 keeps its usual per-map totals. Static CIDRs are excluded.

* **Active** includes temporary and permanent bans in each prefix. Permanent
  means no deadline. LRU eviction can still remove the entry.
* **Density** is the active count divided by 256. The summary gives the
  combined share of all active IPv4 bans in the displayed prefixes.
* The report uses the existing GC walk and its start time. Concurrent
  renewals and evictions can change the live counts. If the walk observes
  more active entries than the map capacity or the sample allocation fails,
  GC continues and the command reports a nonzero exit status without a
  partial ranking.

Sorting runs after the policy lock is released. The option does not add
prefixes, extend bans or write a `preserve_blocks` snapshot. A high density
alone does not establish that every address in the network should be blocked.

## 📝 Notes
### XDP Attach Modes
The default attach order is native (DRV), then generic (SKB) if native
fails. `--skb` starts directly in generic mode. `--offload` tries hardware
first, then native and generic modes. Hardware support depends on the
driver, maps and helpers. `strict_attach` requires success on each target
interface and still permits mode fallback. The loader warns on automatic
SKB fallback and remembers each interface’s mode for detach.

### BPF loop selection

The [Makefile](./Makefile) checks the build host for Linux 5.18 or newer.
`BPF_CPU=v4` also requires Linux 6.6+ in this check. The instruction set
and the rule loop are separate build choices. Selecting `v3` leaves the
5.18 minimum and the rule loop checks in place.

| Target kernel | Build settings for the rule scan |
| --- | --- |
| 6.6+ with kernel BTF | Defaults use `BPF_CPU=v4` and `USE_BPF_FOR`. |
| 6.4–6.5 with kernel BTF | Use `BPF_CPU=v3` and keep `USE_BPF_FOR`. |
| 5.18–6.3 or no readable `/sys/kernel/btf/vmlinux` | Disable `USE_BPF_FOR` in [config.h](./src/common/config.h) and keep `USE_NEW_LOOP` for `bpf_loop()`. Use `BPF_CPU=v3` below 6.6. |

Clang 21+ targeting v4 can emit native acquire/release operations. For
kernels or JITs without that support, define `DISABLE_BPF_ACQ_REL` in
[config.h](./src/common/config.h) or build for v3.

When both macros are defined, `bpf_for` takes precedence. Disabling both
selects a plain bounded loop. The pure SYN option parser also uses
`bpf_loop()` independently of the rule scan. Check the actual build on
the deployment kernel. Passing the version checks alone does not guarantee
verifier acceptance.

Only packets reaching the rule scan pay its per-rule cost. Stage 2 checks
source bans and optional IPv4 denies first. Verified outbound TCP and
connected UDP replies bypass the scan, as do valid inbound cache hits.
For other traffic the scan stops at the first match, the first unset
slot or `MAX_FILTERS`. Preserve rule priority when ordering frequent matches.

### Rate Limiting
Both source IP and flow counters are enabled by default. The allow cache
requires both. High source or port churn can increase LRU replacement work.
See [rate rules and cached traffic](#rate-rules-and-cached-traffic) for
thresholds and cache behavior.

### Filter Logging
The default build sends events through a 256 KiB ring buffer. A rule's
`log` flag controls its own events. Independent defenses such as scan and
abuse bans can still produce events with all rule logging flags off.

* Cache hits skip rule logging. A newly cached TCP admission can log
  immediately. Other eligible ALLOW events, including UDP cache fills,
  are sampled at most once per second per rule slot.
* Soft rule drops, shielded drops and drops from non-blockable sources
  share one sample per second per rule slot across IPv4 and IPv6. Failed
  ban writes have a separate one-second window per slot. The outbound
  log cache is reserved for outbound bypass events.
* An existing sufficient ban suppresses duplicate ban events. Intentional
  sampling does not increment `Logs dropped`.

On orderly shutdown or startup rollback, the loader attempts to detach
XDP before draining queued events. It limits the drain to 4,096 events
in case an interface remains attached. A forced kill can lose queued logs.

There is no global log rate limit. Monitor disk usage on busy hosts.
To disable event logging at build time, comment out
`ENABLE_FILTER_LOGGING` in [config.h](./src/common/config.h).

### LibBPF Logging
Start the loader with `-v 5` or higher to retain LibBPF diagnostics during
load and attachment. The loader selects this setting at startup.

## ❓ F.A.Q.
### I receive an error related to failing to load shared libraries. How do I fix this?
If you receive an error similar to the one below when running the program and have built the program using the no static option, make sure you have LibXDP globally installed onto your system via [XDP Tools](https://github.com/xdp-project/xdp-tools). You can execute `make libxdp && sudo make libxdp_install` to build and install both LibXDP and LibBPF onto your system separately.

```bash
./xdpfw: error while loading shared libraries: libxdp.so.1: cannot open shared object file: No such file or directory
```

Check `ldd /usr/bin/xdpfw` and the system library search paths. After
installing libraries into a configured directory, refresh the dynamic
linker cache with `sudo ldconfig`.

### I receive an error related to toolchain hardening. How do I fix this?
As stated in issue [#38](https://github.com/gamemann/XDP-Firewall/issues/38) by [g00g1](https://github.com/g00g1), if you have toolchain hardening enabled, you may receive the following error when compiling.

```
error: <unknown>:0:0: in function xdp_prog_main i32 (ptr): A call to built-in function '__stack_chk_fail' is not supported.
```

In order to fix this, you'll need to pass the `-fno-stack-protector` flag to Clang when building LibBPF and the firewall itself. You'll want to modify the `Makefile` for each project to add this flag. Patches for this may be found [here](https://github.com/gamemann/XDP-Firewall/issues/38#issuecomment-1547965524)!

### Can XDP distinguish an NGINX 444 from a 200 or 403?

This program sees incoming packets. It cannot see the server's HTTP
response, and HTTPS encrypts the status. [NGINX 444](https://nginx.org/en/docs/http/ngx_http_rewrite_module.html#return)
closes the connection without sending response headers. Use the server's
access log to count rejected requests, for example with Fail2Ban.

Mode 2 bans the source across services. It shares one deadline per IP
with automatic bans. A manual write can shorten a longer ban or replace
a permanent one, and a later manual unblock can clear another policy's
ban. Keep independent bans separate when their lifetimes must differ.
Behind a reverse proxy, check which peer address XDP actually sees.

### Does the firewall track connections?

The outbound bypass and inbound checks consult local sockets. The firewall
also stores expiring grants, bans and rate windows in BPF maps. It does
not reconstruct connection state for forwarded traffic. Check host socket
visibility before using it with DNAT or container port forwarding.

## 🌟 Related upstream projects

### [XDP Proxy](https://github.com/gamemann/XDP-Proxy)
A *stateless*, high-performance NAT-like proxy that uses **source-port mapping**, similar to [IPTables](https://linux.die.net/man/8/iptables) and [NFTables](https://wiki.nftables.org/wiki-nftables/index.php/Main_Page), to forward packets to different destination IPs and ports based on configurable rules.

![XDP Proxy Demo](./images/demo-xdpproxy.gif)

### [XDP Stats](https://github.com/gamemann/xdpstats-rs)
A packet and byte counting tool that utilizes XDP and AF_XDP sockets for calculating stats. This project is used for benchmarking and testing XDP programs and AF_XDP socket performance.

![XDP Stats Demo](./images/demo-xdpstats.gif)

### [Packet Batch (AF_XDP)](https://github.com/Packet-Batch/pktbatch-rs)
A tool that generates and sends packets using technologies such as **fast [AF_XDP](https://docs.kernel.org/networking/af_xdp.html) Linux sockets**. This is used for penetration testing including [Denial of Service](https://www.cloudflare.com/learning/ddos/glossary/denial-of-service/) (DoS), network monitoring, and more!

![Packet Batch Demo](./images/demo-pktbatch.gif)

### [Kilimanjaro](https://github.com/gamemann/Kilimanjaro)
This is a complex packet processing/forwarding/dropping project I made for a gaming community I was a part of that utilizes XDP, AF_XDP, and the IPIP network protocol. I no longer work on/maintain the project, but the source code may be very helpful to other XDP developers, especially when it comes to manipulating packets inside of XDP and such.

## 🙌 Credits
* [Christian Deacon](https://github.com/gamemann) - Creator.
* [Phil](https://github.com/Nasty07) - Contributor.
* [Hatamiarash7](https://github.com/Hatamiarash7) - Many improvements and bug fixes (PR [#91](https://github.com/gamemann/xdp-firewall/pull/91))
