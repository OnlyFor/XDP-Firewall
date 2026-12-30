> **English** | [简体中文](./README.zh-CN.md)

The main [`install.sh`](../install.sh) script calls the build, installation, cleanup, and objdump helpers. Run `make check-host` separately before deployment.

* [`check-host.sh`](./check-host.sh) reads preprocessed build settings from `make check-host` and checks the host without attaching XDP.
* [`xdpfw-port-tune.sh`](./xdpfw-port-tune.sh) is stamped with preprocessed build-time defaults (from `src/common/config.h` and any `OUTBOUND_PORT_MIN`/`OUTBOUND_PORT_MAX` overrides) into `build/xdpfw-port-tune` by `make port-tune`, then installed to `/usr/bin/xdpfw-port-tune` by `make install` (and invoked via `systemd` `ExecStartPre`) to configure and persist outbound ephemeral port and TCP `TIME_WAIT` sysctls. Supports `/etc/xdpfw/port-tune.conf` (override path via `XDPFW_PORT_TUNE_CONF`) and higher-priority env overrides `XDPFW_AUTO_TUNE_SYSCTL`, `XDPFW_OUTBOUND_PORT_MIN`, `XDPFW_OUTBOUND_PORT_MAX`, `XDPFW_OUTBOUND_TCP_TIMESTAMPS`, `XDPFW_OUTBOUND_TCP_TW_REUSE`, and `XDPFW_SYSCTL_FILE` (or pass `make install AUTO_TUNE_SYSCTL=0` to disable by default).
* Installation runs the tuning helper immediately by default. `sudo make tune-sysctl` runs the build-directory copy independently of the install-time opt-out. The configuration file is sourced as Bash code, so use only a trusted file.

* [`build.sh`](./build.sh) - Builds the XDP Firewall tool (accepts an optional positional `STATIC` flag, default `1`; all 7 build/install/clean/libxdp/objdump wrappers honor the `ROOT` environment variable).
* [`install.sh`](./install.sh) - Installs the XDP Firewall tool to system.
* [`clean.sh`](./clean.sh) - Cleans the XDP Firewall tool's build files.
* [`libxdp_build.sh`](./libxdp_build.sh) - Builds the LibXDP library.
* [`libxdp_install.sh`](./libxdp_install.sh) - Installs the bundled LibBPF and LibXDP libraries.
* [`libxdp_clean.sh`](./libxdp_clean.sh) - Cleans the XDP Tools and LibBPF build files.
* [`objdump.sh`](./objdump.sh) - Dumps the XDP/BPF object file using `llvm-objdump` as assembly in `objdump.asm`.
* [`update-xdp-tools.sh`](./update-xdp-tools.sh) / [`update-xdp-tools.bat`](./update-xdp-tools.bat) - Checks (`--check` / `make check-xdp-tools`) or updates (`make update-xdp-tools`, optional `XDP_TOOLS_TAG=vX.Y.Z`) `modules/xdp-tools` and its nested `libbpf` submodule to the latest upstream stable release tag without auto-committing (use `.bat` from Windows CMD/PowerShell to invoke Git Bash directly).
* [`bpf-stack.py`](./bpf-stack.py) - Rootless static BPF stack-frame and deepest call-chain estimator (`make check-stack`, optional `STACK_OBJ=...`) via `llvm-objdump -dr`; treat final kernel stack depth from `sudo make check-verifier` as authoritative.
* [`bpf-cpu.sh`](./bpf-cpu.sh) - Live runtime CPU, memory, and attach-mode health report (`sudo make check-cpu`, optional `DURATION=30`; also installed by `make install` to `/usr/local/bin/xdpfw-cpu`). Temporarily toggles `kernel.bpf_stats_enabled` (restoring it on exit), reports `xdp_dispatcher`/`xdp_prog_main` (timing may include dispatcher overhead under libxdp), `xdpfw_sockops`, daemon RSS, and BPF map memory with diagnostic thresholds. Traffic paths are grouped by final verdict reason; per-path latency estimates represent full-packet execution cost via multi-window NNLS (omitted when samples are sparse, collinear, or attribution is ambiguous); hardware PMU profiling uses a separate sampling window evaluated against that window's own traffic rate and can be disabled with `--no-profile`. Run `python3 tests/check-bpf-cpu.py` for offline script tests.
