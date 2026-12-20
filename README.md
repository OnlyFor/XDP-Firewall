[![XDP Firewall Build Workflow](https://github.com/gamemann/XDP-Firewall/actions/workflows/build.yml/badge.svg)](https://github.com/gamemann/XDP-Firewall/actions/workflows/build.yml) [![XDP Firewall Run Workflow](https://github.com/gamemann/XDP-Firewall/actions/workflows/run.yml/badge.svg)](https://github.com/gamemann/XDP-Firewall/actions/workflows/run.yml)

A *stateless* firewall that attaches to the [XDP](https://www.iovisor.org/technology/xdp) hook in the Linux kernel using [(e)BPF](https://ebpf.io/) for fast packet processing.

This firewall is designed for performance and flexibility, offering features such as dynamic filtering, source IP blocking, IP range dropping, and real-time packet counters. This makes it a powerful tool for network engineers, security professionals, and anyone interested in XDP or high-performance firewalling.

![Demo Run](./images/run.gif)

I ultimately hope this tool helps existing network engineers and programmers interested in utilizing XDP or anybody interested in getting into those fields! (D)DoS protection and mitigation is an important part of Cyber Security and understanding networking concepts and packet flow at a low-to-medium level would certainly help those who are pursuing a career in the field 🙂

## 🚀 Features Overview
All features can be enabled or disabled through the build-time configuration ([`config.h`](./src/common/config.h) before compilation) or runtime configuration on disk. If you're planning to only use certain features such as the source IP block and drop functionality, it is recommended you disable other features like dynamic filtering to achieve best performance.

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
* Track **allowed, dropped, and passed** packets in real time.
* Supports **per-second statistics** for better traffic analysis.

### 📜 Logging System
* Built-in **logging** to terminal and/or a file.
* Configurable **verbosity levels** to control log output.

### 📌 Pinned Maps & CLI Utilities
* **Pinned BPF maps** allow external programs to interact with firewall rules.
* CLI utilities (`xdpfw-add`, `xdpfw-del`) enable **dynamic rule** management without restarting the firewall.
* Supports integration with **user-space security systems** for enhanced protection.

## 🛠️ Building & Installing
Before building, ensure the following packages are installed. These packages can be installed with `apt` on Debian-based systems (e.g. Ubuntu, etc.), but there should be similar names in other package managers.

```bash
# Install dependencies.
sudo apt install -y libconfig-dev llvm clang libelf-dev build-essential

# Install dependencies for building LibXDP and LibBPF.
sudo apt install -y libpcap-dev m4 gcc-multilib

# You may need tools for your Linux kernel since BPFTool is required.
# If this doesn't work and you still run into issues, I'd suggest building BPFTool from source (https://github.com/libbpf/bpftool).
sudo apt install -y linux-tools-$(uname -r)
```

You can use `git` to clone this project. Make sure to include the `--recursive` flag so it downloads the XDP Tools sub-module! Otherwise, you will need to execute `git submodule update --init` while in the cloned repository's directory.

```bash
# Clone repository via Git. Use recursive flag to download XDP Tools sub-module.
git clone --recursive https://github.com/gamemann/XDP-Firewall.git

# Change directory to cloned repository.
cd XDP-Firewall
```

From here, you have two options to build and install the firewall.

### With Bash Script
The easiest way to build and install the firewall is to use the provided [`install.sh`](./install.sh) Bash script. This script relies on `sudo` being installed on your system. If you do not have sudo, please refer to the below steps on building and installing this tool without the Bash script.

If you don't have LibXDP installed on your system yet, I'd recommend using the following command.

```bash
./install.sh --libxdp
```

Otherwise, you can exclude the `--libxdp` flag if you'd like.

Additionally, here is a list of flags you may pass to this script.

| Name | Description |
| ---- | ----------- |
| --libxdp | Build and install LibXDP before building the tool. |
| --no-install | Build the tool and/or LibXDP without installing them. |
| --clean | Remove build files for the tool and LibXDP. |
| --no-static | Do *not* statically link LibXDP and LibBPF object files when building the tool. This makes the build process faster, but you may need to alter your `LD_LIBRARY_PATH` env variable before running the tool and requires LibXDP to be installed on your system already. |
| --objdump | Dumps the XDP/BPF object file using [`llvm-objdump`](https://llvm.org/docs/CommandGuide/llvm-objdump.html) to Assemby into `objdump.asm`. This is used for debugging. |
| --help | Displays help message. |

![Script Build Demo](./images/build_script.gif)

### Without Bash Script
If you do not want to use the Bash script above, you may use `make` to build and install this tool instead.

```
# Build XDP-Tools (LibXDP and LibBPF).
make libxdp

# Install LibXDP & LibBPF onto your system.
# Warning: This command must be executed as root! `sudo` should do this for you if you have it installed and have privileges.
sudo make libxdp_install

# Build the firewall tool.
make

# Install the tool onto your system.
# Warning: This command must be executed as root! `sudo` should do this for you if you have it installed and have privileges.
sudo make install
```

### Host preflight

Run `make check-host` on the target VPS with the same `BPF_CPU` and
`OUTBOUND_PORT_MIN/MAX` overrides as the build. It reuses the kernel, NAT
and listener checks, compiles the configuration assertions and verifies
the loader's outbound sysctl requirements.
Blocking mismatches return nonzero. Missing optional tools or privileges
can leave probes incomplete. Use `xdp-loader` for driver features and
`bpftool` for XDP helper discovery. This target does not attach a program
or change network settings.

### TCP handshake policy

With the default TCP prefilter, a pure SYN without options is dropped. Missing
options alone never trigger an IP ban. AccECN SYN+ACK replies (ACE 010, 011,
100 or 110) require outbound bypass. Only SYN_SENT grants outbound trust.
ESTABLISHED accepts potential retransmissions for kernel validation without
refreshing the IP shield or logging a new handshake. Other states and
unmatched replies are dropped before dynamic rules, including source allowlists. The
kernel completes TCP validation. The prefilter also drops reserved ACE 101
and reflected ACE 111 replies without banning the peer. Ordinary and classic
ECN fallback replies keep the existing socket policy.

### Configuration audit

Run `xdpfw --audit -c /etc/xdpfw/xdpfw.conf` on the target host. It reads
the configuration and local interface addresses without attaching XDP or
changing maps. Warnings and errors return a nonzero status. Use `--list`
and `--migrate-blocks` separately. A clean audit does not verify kernel
support or predict the live policy after a failed reload.

Publication validates every enabled rule before skipping unreachable rules.
A rule can still match one address family even if Stage 1 rejects the other.
Local address mismatches are diagnostic because live address filters can
remain fixed at startup. Logs keep the original configuration indices.

### Regression Tests

Run `make test` after initializing the submodules and installing the build
dependencies. The tests use mocked BPF maps/helpers and require no root privileges
or network attachment. AddressSanitizer and UndefinedBehaviorSanitizer are enabled
by default; override `TEST_FLAGS` if your compiler does not support them.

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
instead of adding unrelated frames. These figures do not measure packet throughput.

For differential packet tests, build `tests/packets.c` with
`-DTEST_PACKET_TRACE` using the same test harness and feature settings
for both revisions. Compare stdout with `cmp`. Each packet row includes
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
and retry. Reloads stage the inactive filter bank before changing live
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

**Upgrade** — If preserving bans from a build keyed by config path and CLI override, follow the snapshot migration steps below before the first new startup. Rebuild and install `xdpfw`, `xdpfw-add`, `xdpfw-del` and
`xdp_prog.o` together, then restart the service. The filter array now has two
shared banks and a `map_policy` selector. The automatic ban counters also
change the `map_stats` value size. Dual-stack rules now include a precomputed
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
The shipped unit retries abnormal termination after five seconds, with
at most 15 starts per 120 seconds. Exit 75 for pending local addresses
also triggers a retry. Ordinary configuration errors do not. Stderr goes
to the journal. The loader returns failure on incomplete detach, failed
final snapshots or pin cleanup errors. Check the journal for the result
of the separate `ExecStopPost` recovery attempt.
The unit discards stdout by default. To send events and `[STATS]` to
`journalctl -u xdpfw`, set `StandardOutput=journal` in a service override,
run `systemctl daemon-reload` and restart the service. Set `log_file = "";`
to disable the separate file copy.
Installation preserves an existing `/etc/logrotate.d/xdpfw` configuration.
The supplied rotation policy covers `/var/log/xdpfw.log` only.

### Startup and policy reloads

The loader validates and populates policy maps before attaching to an interface.
An initialization error stops startup. With `update_time` enabled, the loader
checks file identity, size and nanosecond timestamps. After a failed reload it
keeps the previous configuration and retries changed files at the next check.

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
  private directory keyed by the resolved config path and the ordered
  interface list after applying any CLI override. Keep both stable across
  restarts. This works without map pinning. Older builds keyed the directory
  by path and CLI override alone. With the same single `-i` override the
  key is unchanged. Without an override, the old file has no interface
  metadata. To migrate it, stop the old loader, install the new binary
  and confirm that the ordered interface list belongs to the old instance.
  Keep `preserve_blocks` enabled and the config path unchanged. Before
  first startup run `sudo xdpfw --migrate-blocks -c /etc/xdpfw/xdpfw.conf`
  (adjust the path as needed). This offline command locks both directories,
  validates the v2 file and moves it once without overwriting an existing
  snapshot. It never attaches XDP. On success start the service normally.
  A regular startup never imports another instance's legacy file.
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
* A successful reload replaces unsaved mode 0 CLI edits with the file's
  rules, even when only `verbose` or `block_snapshot_interval` changed.
  This applies to automatic reloads and SIGHUP. Use `-s` to persist edits.
* A writer compiles enabled rules in order, fills the inactive bank and switches
  the selector only after all writes succeed. A packet that detects a switch
  during its scan is dropped without blocking its source and counted under
  `POLICY_SWITCH`.
* Changing the compiled table invalidates cached flows and rule-derived IP
  shields. Socket-derived outbound grants, existing bans and rate counters
  keep their original lifetimes. An unchanged table preserves caches,
  including when only the log file or statistics interval changes.
* With `ENABLE_IP_RANGE_DROP`, the file defines the entire IPv4 drop list at
  each successful reload. Unsaved ranges can disappear. Range and local IP
  updates are separate from the rule switch and use best-effort rollback.
  When `ENABLE_RODATA_MY_IP` is enabled, changing local IPs requires a restart.
* The loader and rule writers serialize changes with `/run/xdpfw.lock`.
  External editors should replace the file atomically. A CLI `-s` operation
  updates live maps first, then replaces the configuration file. If saving
  fails, the CLI reports that the live change is already in effect.

## 💻 CLI Usage
The following command line arguments are supported when running the firewall.

| Name | Default | Description |
| ---- | ------- | ----------- |
| -c, --config | `/etc/xdpfw/xdpfw.conf` | The path to the config file. |
| -o, --offload | N/A | If set, attempts to load the XDP program in hardware/offload mode. |
| -s, --skb | N/A | If set, forces the XDP program to be loaded using SKB mode instead of DRV mode. |
| -t, --time | N/A | If set, will run the tool for this long in seconds. E.g. `--time 30` runs the tool for 30 seconds before exiting. |
| -l, --list | N/A | If set, will print the current config values and exit. |
| -h, --help | N/A | Prints a help message. |

Additionally, there are command line overrides for base config options you may include.

| Name | Example | Description |
| ---- | ------- | ----------- |
| -v, --verbose | `-v 3` | Overrides the config's verbose value. |
| --log-file | `--log-file ./test.log` | Overrides the config's log file value. |
| --migrate-blocks | `--migrate-blocks` | Move the legacy no-override snapshot to the configured interface list and exit. Incompatible with `-i` and `-l`. |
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
| verbose | int | `2` | The verbose level for logging (0 - 6 supported so far). |
| log_file | string | `/var/log/xdpfw.log` | The log file location. If the string is empty (`""`), the log file is disabled. |
| interface | string \| list of strings | `NULL` | The network interface(s) to attach the XDP program to (usually retrieved with `ip a` or `ifconfig`). |
| strict_attach | bool | `false` | Require all distinct interface indices at startup. A missing NIC prevents attachment. A failed attach triggers rollback of earlier attachments and startup fails. By default one success suffices. |
| pin_maps | bool | `true` | Pins main BPF maps to `/sys/fs/bpf/xdpfw/[map_name]` on the file system. |
| block_snapshot_interval | int | `600` | Seconds between periodic snapshots. `0` disables the timer. |
| preserve_blocks | int | `0` | Persistent ban snapshots. `0` off, `1` permanent bans, `2` all active bans. |
| block_max_entries | int | `0` | IPv4 ban capacity. Zero uses the build's memory tier. |
| block6_max_entries | int | `0` | IPv6 ban capacity. Zero uses the build's memory tier. |
| update_time | int | `0` | How often to update the config and filtering rules from the file system in seconds (0 disables). |
| no_stats | bool | `false` | Whether to enable or disable packet counters. Disabling packet counters will improve performance, but result in less visibility on what the XDP Firewall is doing. |
| stats_per_second | bool | `false` | If true, packet counters and stats are calculated per second. |
| stdout_update_time | int | `10000` | How often to update `stdout` when displaying packet counters in milliseconds. |
| filters | list of filter objects | `()` | A list of filters to use with the XDP Firewall. |
| ip_drop_ranges | list of strings | `()` | A list of IP ranges (strings) to drop if the IP range drop feature is enabled. |
| my_ips | list of strings | `()` | Local IPv4 addresses for Stage 0/1 ARP & destination filtering (frozen in `.rodata.cfg` when `ENABLE_RODATA_MY_IP` is enabled; requires restart to update). |
| my_ip6s | list of strings | `()` | Local IPv6 addresses for Stage 1/4 NDP & destination filtering. A nonempty list also includes link-local addresses discovered on the configured interfaces at startup and reload (frozen in `.rodata.cfg` when `ENABLE_RODATA_MY_IP` is enabled; requires restart to update). |

Before attaching, the loader checks each nonempty local address list against
the target interfaces. It warns about missing addresses and refuses to apply
a list with no matches. Automatically discovered link-local addresses do not
count. Map-based reloads use the same check and keep the old policy on failure.
Frozen addresses only change on restart. Include the SSH destination address
even when another address matches. A list containing only unbound VIPs or
addresses on other interfaces will prevent startup.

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
| log | bool | `false` | Whether to log packets that are matched. |
| action | int | `1` | The value of `0` drops or blocks the packet while `1` allows/passes the packet through. |
| block_time | int | `1` | DROP only. Seconds to block the source. Zero disables a direct ban by this rule. Independent scan detection can still apply. `-1` uses the default. |
| allow_time | int | `0` | ALLOW only. Seconds to cache eligible flows. Zero disables caching for the rule. |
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
| min_ttl | int | `NULL` | The minimum TTL (time-to-live) to match. |
| max_ttl | int | `NULL` | The maximum TTL (time-to-live) to match. |
| min_len | int | `NULL` | The minimum packet length to match (includes the entire packet including the ethernet header and payload). |
| max_len | int | `NULL` | The maximum packet length to match (includes the entire packet including the ethernet header and payload). |
| tos | int | `NULL` | Exact 8-bit IPv4 ToS or IPv6 Traffic Class, including DSCP and ECN (0–255). |

#### TCP Options
You may additionally specified TCP header options for a filter rule which start with `tcp_`.

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| tcp_enabled | bool | `false` | Whether to enable TCP on this filter rule. |
| tcp_sport | int \| string | `NULL` | The TCP source port to match with single range support (e.g., `"20-22"`). |
| tcp_dport | int \| string | `NULL` | The TCP destination port to match with single range support (e.g., `"20-22"`). |
| tcp_syn | bool | `unset` | Matches if the TCP SYN flag is set. |
| tcp_ack | bool | `unset` | Matches if the TCP ACK flag is set. |
| tcp_rst | bool | `unset` | Matches if the TCP RST flag is set. |
| tcp_psh | bool | `unset` | Matches if the TCP PSH flag is set. |
| tcp_urg | bool | `unset` | Matches if the TCP URG flag is set. |
| tcp_fin | bool | `unset` | Matches if the TCP FIN flag is set. |
| tcp_ece | bool | `unset` | Matches if the TCP ECE flag is set. |
| tcp_cwr | bool | `unset` | Matches if the TCP CWR flag is set. |

#### UDP Options
You may additionally specified UDP header options for a filter rule which start with `udp_`.

| Name | Type | Default | Description |
| ---- | ---- | ------- | ----------- |
| udp_enabled | bool | `false` | Whether to enable UDP on this filter rule. |
| udp_sport | int \| string | `NULL` | The UDP source port to match with single range support (e.g., `"27000-27015"`). |
| udp_dport | int \| string | `NULL` | The UDP destination port to match with single range support (e.g., `"27000-27015"`). |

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
* A failed block-map write still drops the packet. Check `FILTER_BLOCK_FAILED` and `PORT_SCAN_FAILED` in the counters. Dynamic rule logs mark a failed write with `[block-failed]` and a zero effective block time.
* Omit optional fields to use their defaults. Unknown rule fields and incorrect types fail validation. Use `true` or `false` for booleans, integer `0` or `1` for actions, and a single integer or string for each port or port range.
* Enable the corresponding protocol for TCP, UDP or ICMP conditions. Use separate rules for different protocols. IPv6 address conditions require an IPv6 build.
* A valid cache hit skips the rule scan. TCP requires a live inbound grant with the same generation and nonzero `admission_id` as the tuple. Renewal keeps the ID. Re-admission after expiry, revocation or eviction assigns a new ID, so old tuples must pass the checks again.
* Inbound UDP caches only the tuple and never grants an IP shield. A successful ban revokes the source's UDP admission ID. Re-admission assigns a new ID, so old tuples cannot resume after a short ban. A stale ID misses without deleting a newer tuple.
* Exceeding an `ALLOW_CACHE_MAX_*` threshold forces a rescan and prevents re-caching until the rate falls. A flow excess evicts only the affected tuple. An IP excess revokes inbound TCP trust even on a new tuple or ICMP. An explicit source ALLOW keeps its exemption. A live outbound grant retains its own expiry and prevents scan strikes on closed ports and generic soft drops.
* Uncached and over-limit ALLOW logs are sampled at most once per second per rule slot. Ban write failures report busy, full and other errors separately, as totals or deltas over each stats interval.
* When a filter rule's setting is set, but doesn't match the packet, the program moves onto the next filter rule. Therefore, all of the filter rule's settings that are set must match the packet in order to perform the action specified. Think of it as something like `if src_ip == "10.50.0.3" and udp_dport == 27015: action`. 
* As of right now, you can specify up to **1000 total** dynamic filter rules. You may increase this limit by raising the `MAX_FILTERS` constant in the `src/common/config.h` [file](https://github.com/gamemann/XDP-Firewall/blob/master/src/common/config.h#L5) and then recompile the firewall.
* At this time, each port value supports a single port range per filter rule. This is because adding support for multiple ports/port ranges would require an additional `for` loop which would make the BPF program larger and result in slower performance, etc.

#### Packet processing and deployment limits

The loader targets host-local services. An Ethernet VLAN tag still visible
at XDP does not match the supported EtherTypes. Stage 3 accepts direct
TCP, UDP and family-specific ICMP. GRE, ESP, SCTP and IPv6 extension
header chains are outside this policy. A dynamic ALLOW cannot override
an earlier drop. Check VLAN offload, tunnel endpoints and container port
translation on the target host before enabling strict attachment.

Stages 4–6 validate ICMP, TCP and UDP header bounds even when their
optional policy checks are disabled. Ethernet padding cannot satisfy a
short IP payload. The default TCP policy drops optionless SYNs and
requires a recognized Fast Open cookie for SYN data. The UDP policy
rejects zero source ports, including omitted source ports allowed by
[RFC 768](https://www.rfc-editor.org/rfc/rfc768.html). These restrictions
can affect specialized clients. Valid NDP exits in Stage 4 with the NDP
filter enabled. Other accepted ICMP packets reach rules without a tuple.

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
before enabling bans. Even a flow rule with a positive block time bans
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

A DROP with `block_time = 0` issues no direct ban. With scan detection
enabled, a generic TCP/UDP DROP without a source address or rate condition
can still count toward a scan ban outside the outbound port range. The
default scan policy bans an unshielded peer for 900 seconds after three
distinct destination ports in a 60-second window.

Packets hitting an active ban drop before rule evaluation and leave the
deadline unchanged. Concurrent automatic requests keep the longer deadline
or an existing permanent ban. An explicit manual ban can replace either.
After expiry, a new violation can start another ban before GC removes the
old entry.

The guard owner publishes the deadline and retires UDP admission and both
IP grants before releasing the guard. Dynamic DROP rules with a positive
block time, extreme SYN rates and confirmed unconnected UDP abuse can
revoke grants even if the block write fails
while holding the guard. A writer that cannot acquire the guard never
revokes grants. A failed UDP attempt can retry while its claim still matches.

Statistics count XDP ban requests separately from packet drops. They
exclude manual changes, snapshot imports and decisions exempted by a
shield or protected address. In per-second mode the values are deltas
over the reporting interval.

* `applied` counts new bans and extensions. A concurrent request covered by
  an existing deadline still drops its packet but skips the ban write,
  duplicate ban log and counter increment.
* `cancelled` counts UDP claims that failed revalidation under the guard,
  for example after a window rollover, LRU eviction or manual reset.
* `busy`, `full` and `error` report contention, capacity or allocation
  failures, and other write errors. A hard-limit packet counter alone
  cannot tell you whether the source was banned.

### Runtime Example
Here's a runtime config example.

```squidconf
verbose = 5;
log_file = "";
interface = "ens18";
pin_maps = true;
update_time = 15;
no_stats = false;
stats_per_second = true;

filters = (
    {
        enabled = true,
        action = 0,

        udp_enabled = true,
        udp_dport = 27015
    },
    {
        enabled = true,
        action = 1,

        tcp_enabled = true,
        tcp_syn = true,
        tcp_dport = 27015
    },
    {
        enabled = true,
        action = 0,

        dst_ip = "192.0.2.1",
        icmp_enabled = true,
        icmp_type = 8,
        icmp_code = 0
    },
    {
        enabled = true,
        action = 0,
        src_ip = "10.50.0.4"
    }
);

ip_drop_ranges = ( "192.168.1.0/24", "10.3.0.0/24" );
```

## 🔧 The `xdpfw-add` & `xdpfw-del` Utilities
When the main BPF maps are pinned to the file system (depending on the `pin_maps` runtime option detailed above), this allows you to add or delete rules while the firewall is running using the `xdpfw-add` and `xdpfw-del` utilities.

Manual blocking installs the ban before revoking the UDP admission ID and
IP shield. Manual unblocking (`xdpfw-del -m 2`) revokes both before removing
an active ban. Both operations skip the flow table scan. If revocation fails,
the ban stays in place and the command reports an error. Mode 4 explicitly
evicts cached flows without changing the ban.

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
| -c, --cfg | `-c ./local/conf` | The path to the configuration file (required if the save argument is specified or if you're using dynamic filters mode). |
| -s, --save | `-s` | Save changes in modes 0 and 1. Mode 0 builds the whole table from the specified config on each invocation. |
| -m, --mode | `-m 1` | The mode to use (0 = dynamic filters, 1 = IP range drop list, 2 = source IP block list). For `xdpfw-del`, mode 3 sweeps expired entries and mode 4 evicts a source’s shield and cached flows. Block GC uses bounded batches. Shield and flow sweeps stop with an error after twice the map capacity. |
| -i, --idx | `-i 3` | 1-based filter index. `xdpfw-add -i` replaces the entire rule and requires `--action`. Omitted fields use defaults. `xdpfw-del -i` deletes the rule. |
| -d, --ip | `-d 192.168.1.0/24` | The IP range or source IP when running in IP range drop list or source IP block list modes. |
| -v, --v6 | `-v` | Parses and adds the IP address as IPv6 when running in source IP block list mode. |

### The `xdpfw-add` Tool
This CLI tool allows you to add dynamic rules, IP ranges to the drop list, and source IPs to the block list. I'd recommend using `xdpfw-add -h` for more information.

#### Additional CLI Usage
The following CLI arguments are supported.

| Name | Example | Description |
| ---- | ------- | ----------- |
| -e, --expires | `-e 60` | Mode 2 duration in seconds. Omit or use zero for an indefinite block. A successful block revokes the source IP shield. |
| --match-all | `--match-all --action 0` | Explicitly create a mode 0 rule with no match conditions. Required for a catch-all. |
| --allow-time | `--allow-time 60` | Cache eligible flows for this many seconds on ALLOW. |
| --enabled | `--enabled 0` | Enables or disables dynamic filter. |
| --action | `--action 1` | The action to perform on packets that match the filter (0 = drop, 1 = allow). |
| --log | `--log 1` | Enables or disables logging for the dynamic filter. |
| --block-time | `--block-time 60` | Source ban duration in seconds for a DROP. Zero disables the direct ban and leaves independent scan detection enabled when configured. |
| --sip | `--sip 192.168.1.0/24` | The source IPv4 address/range to match with the dynamic filter. |
| --dip | `--dip 10.90.0.0/24` | The destination IPv4 address/range to match with the dynamic filter. |
| --sip6 | `--sip6 2001:db8::1` | The source IPv6 address to match with the dynamic filter. |
| --dip6 | `--dip6 2001:db8::2` | The destination IPv6 address to match with the dynamic filter. |
| --min-ttl | `--min-ttl 0` | The IP's minimum TTL to match with the dynamic filter. |
| --max-ttl | `--max-ttl 6` | The IP's maximum TTL to match with the dynamic filter. |
| --min-len | `--min-len 42` | The packet's mimimum length to match with the dynamic filter. |
| --max-len | `--max-len 96` | The packet's maximum length to match with the dynamic filter. |
| --tos | `--tos 1` | Match the IPv4 ToS or IPv6 Traffic Class byte. |
| --ip-pps | `--ip-pps 10000` | The minimum PPS rate of a source IP to match with the dynamic filter. |
| --ip-bps | `--ip-bps 126000` | The minimum BPS rate of a source IP to match with the dynamic filter. |
| --flow-pps | `--flow-pps 3000` | The minimum PPS rate of a source flow to match with the dynamic filter. |
| --flow-bps | `--flow-bps 26000` | The minimum BPS rate of a source flow to match with the dynamic filter. |
| --tcp | `--tcp 1` | Enables or disables TCP matching with the dynamic filter. |
| --tsport | `--tsport 22` | The TCP source port to match with the dynamic filter. |
| --tdport | `--tdport 443` | The TCP destination port to match with the dynamic filter. |
| --urg | `--urg 1` | Enables or disables TCP URG flag matching with the dynamic filter. |
| --ack | `--ack 1` | Enables or disables TCP ACK flag matching with the dynamic filter. |
| --rst | `--rst 1` | Enables or disables TCP RST flag matching with the dynamic filter. |
| --psh | `--psh 1` | Enables or disables TCP PSH flag matching with the dynamic filter. |
| --syn | `--syn 1` | Enables or disables TCP SYN flag matching with the dynamic filter. |
| --fin | `--fin 1` | Enables or disables TCP FIN flag matching with the dynamic filter. |
| --ece | `--ece 1` | Enables or disables TCP ECE flag matching with the dynamic filter. |
| --cwr | `--cwr 1` | Enables or disables TCP CWR flag matching with the dynamic filter. |
| --udp | `--udp 1` | Enables or disables UDP matching with the dynamic filter. |
| --usport | `--usport 53` | The UDP source port to match with the dynamic filter. |
| --udport | `--udport 27015` | The UDP destination port to match with the dynamic filter. |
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
By default, the firewall attaches to the Linux kernel's XDP hook using **DRV** mode (AKA native; occurs before [SKB creation](http://vger.kernel.org/~davem/skb.html)). If the host's network configuration or network interface card (NIC) doesn't support DRV mode, the program will attempt to attach to the XDP hook using **SKB** mode (AKA generic; occurs after SKB creation which is where IPTables and NFTables are processed via the `netfilter` kernel module). You may use overrides through the command-line to force SKB or offload modes.

Reasons for a host's network configuration not supporting XDP's DRV mode may be the following.

* Running an outdated kernel that doesn't support your NIC's driver.
* Your NIC's driver not yet being supported. [Here's](https://github.com/iovisor/bcc/blob/master/docs/kernel-versions.md#xdp) a NIC driver XDP support list. With enough Linux kernel development knowledge, you could try implementing XDP DRV support into your non-supported NIC's driver (I'd highly recommend giving [this](https://www.youtube.com/watch?v=ayFWnFj5fY8) video a watch!).
* You don't have enough RX/TX queues (e.g. not enabling multi-queue) or your RX/TX queue counts aren't matching. From the information I gathered, it's recommended to have one RX and TX queue per CPU core/thread. You could try learning how to use [ethtool](https://man7.org/linux/man-pages/man8/ethtool.8.html) and try altering the NIC's RX/TX queue settings ([this](https://www.linode.com/docs/guides/multiqueue-nic/) article may be helpful!).

#### Offload Information
Offloading your XDP/BPF program to your system's NIC allows for the fastest packet processing you can achieve due to the NIC dropping the packets with its hardware. However, for one, there are **not** many NIC manufacturers that do support this feature **and** you're limited to the NIC's memory/processing (e.g. your BPF map sizes will be extremely limited). Additionally, there are usually stricter BPF verifier limitations for offloaded BPF programs, but you may try reaching out to the NIC's manufacturer to see if they will give you a special version of their NIC driver raising these limitations (this is what I did with one manufacturer I used).

As of this time, I am not aware of any NIC manufacturers that will be able to offload this firewall completely to the NIC due to its BPF complexity. To be honest, in the current networking age, I believe it's best to leave offloaded programs to BPF map lookups and minimum packet inspection. For example, a BPF blacklist map lookup for malicious source IPs or ports. However, XDP is still very new and I would imagine we're going to see these limitations loosened or lifted in the next upcoming years. This is why I added support for offload mode on this firewall. 

### BPF Loop Support + Performance Notes
The dynamic filter rules feature requires general loop support along with support for the [`bpf_loop()`](https://docs.ebpf.io/linux/helper-function/bpf_loop/) function. Older kernels will not support general loops and output an error such as the following.

```vim
libbpf: load bpf program failed: Invalid argument
libbpf: -- BEGIN DUMP LOG ---
libbpf:
back-edge from insn 113 to 100

libbpf: -- END LOG --
libbpf: failed to load program 'xdp_prog'
libbpf: failed to load object '/etc/xdpfwd/xdp_prog.o'
```

It looks like general BPF loop [support](https://lwn.net/Articles/794934/) was added in kernel 5.3. Therefore, you'll need kernel 5.3 or above for this tool to run properly.

With that said, the `bpf_loop()` function was added in kernel `5.17`, but *may* still require `6.4` or above due to support for open coded iterators. If you do not wish to upgrade your kernel to 6.4 or above, you will need to disable/comment out the `USE_NEW_LOOP` constant in the [`config.h`](./src/common/config.h) file. Please note if you do this, you will be **extremely limited** in how many filter rules you can create at once (I recommend up to 60). Therefore, it is recommended you use `bpf_loop()` since you will be able to create many more filter rules (over 1000)!

#### Performance With Loops & Dynamic Filters
Due to the usage of a [`for` loop](https://github.com/gamemann/XDP-Firewall/blob/master/src/xdp/prog.c#L339) inside the XDP program that handles looping through all filtering rules inside of a BPF array map, performance will be impacted depending on how many filtering rules you have configured (ultimately, the firewall **doesn't scale** that well). This firewall was designed to be as flexible as possible regarding configuration and is most effective when configured to add malicious source IPs to the block map for a certain amount of time which are then dropped at the beginning of the XDP program for the best performance.

Unfortunately, we can't really eliminate the `for` loop with the current amount of flexibility we allow (especially minimum/maximum TTL, packet lengths, IDs, etc.), unless if we were to create more BPF maps and insert many more entries which would result in a lot more memory consumed and isn't ideal at all. If we were to remove flexibility, the best approach would be to store filtering rules inside a hashed BPF map using the packet's destination IP/port as the entry's key in my opinion (this would then eliminate flexibility related to being able to specify a filtering rule to match against a single destination IP without a port, unless if we implemented multiple BPF map lookups inside the XDP program which would then impact performance). However, there are currently no plans to switch to this format due to the amount of flexibility lost and also not having the time on my side (if somebody else creates a PR to implement this, I'd be willing to have a separate branch with the new functionality for others to use if the current branch isn't working out for their needs).

The firewall is still decent at filtering non-spoofed attacks, especially when a block time is specified so that malicious IPs are filtered at the beginning of the program for some time.

### Rate Limiting
Both source IP and flow counters are enabled by default. The allow cache
requires both. High source or port churn can increase LRU replacement work.
See [rate rules and cached traffic](#rate-rules-and-cached-traffic) for
thresholds and cache behavior.

### Filter Logging
The XDP program sends events through a ring buffer. Sampling limits some
events, including uncached ALLOW decisions and soft drops. There is no
single global log limit. Monitor processing and disk usage when enabling
logging on busy rules. To disable filter logging at build time, comment
out `ENABLE_FILTER_LOGGING` in [config.h](./src/common/config.h).

### LibBPF Logging
When loading the BPF/XDP program through LibXDP/LibBPF, logging is disabled unless if the `verbose` log setting is set to `5` or higher.

If the tool fails to load or attach the XDP program, it is recommended you set `verbose` to 5 or above so LibXDP outputs specific warnings and errors.

## ❓ F.A.Q.
### I receive an error related to failing to load shared libraries. How do I fix this?
If you receive an error similar to the one below when running the program and have built the program using the no static option, make sure you have LibXDP globally installed onto your system via [XDP Tools](https://github.com/xdp-project/xdp-tools). You can execute `make libxdp && sudo make libxdp_install` to build and install both LibXDP and LibBPF onto your system separately.

```bash
./xdpfw: error while loading shared libraries: libxdp.so.1: cannot open shared object file: No such file or directory
```

If you still run into issues, try adding `/usr/local/lib` to your `LD_LIBRARY_PATH` since that's where LibXDP installs the shared objects from my testing. Here's an example.

```bash
export LD_LIBRARY_PATH=/usr/local/lib

sudo xdpfw
```

### I receive an error related to toolchain hardening. How do I fix this?
As stated in issue [#38](https://github.com/gamemann/XDP-Firewall/issues/38) by [g00g1](https://github.com/g00g1), if you have toolchain hardening enabled, you may receive the following error when compiling.

```
error: <unknown>:0:0: in function xdp_prog_main i32 (ptr): A call to built-in function '__stack_chk_fail' is not supported.
```

In order to fix this, you'll need to pass the `-fno-stack-protector` flag to Clang when building LibBPF and the firewall itself. You'll want to modify the `Makefile` for each project to add this flag. Patches for this may be found [here](https://github.com/gamemann/XDP-Firewall/issues/38#issuecomment-1547965524)!

### I have issues running the firewall on Ubuntu 20.04. What could be the cause?
If you have issues on Ubuntu 20.04 or earlier, please refer to the reply on [this](https://github.com/gamemann/XDP-Firewall/issues/41#issuecomment-1758701008) issue.

Basically, Clang/LLVM 12 or above is required and I'd recommend running Linux kernel 5.3 or above.

### Will you make this firewall stateful?
At this time, there are no plans to make this firewall stateful. There is a chance I may make a separate firewall with basic connection tracking, but I have no ETA on that and haven't started its development. With that said, I cannot share code for things like layer-7 filters or a full TCP proxy with SYN cookies support.

## 🌟 My Other XDP Projects
I just wanted to share other open source projects I've made which also utilize XDP and AF_XDP sockets for those interested. I hope code from these other projects help programmers trying to utilize XDP in their own projects!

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
