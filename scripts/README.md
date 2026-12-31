> **English** | [简体中文](./README.zh-CN.md)

The main [`install.sh`](../install.sh) script calls the build, installation, cleanup, and objdump helpers. Run `make check-host` separately before deployment.

* [`check-host.sh`](./check-host.sh) reads preprocessed build settings from `make check-host` and checks the host without attaching XDP.

* [`build.sh`](./build.sh) - Builds the XDP Firewall tool (accepts an optional positional `STATIC` flag, default `1`; all 7 build/install/clean/libxdp/objdump wrappers honor the `ROOT` environment variable).
* [`install.sh`](./install.sh) - Installs the XDP Firewall tool to system.
* [`clean.sh`](./clean.sh) - Cleans the XDP Firewall tool's build files.
* [`libxdp_build.sh`](./libxdp_build.sh) - Builds the LibXDP library.
* [`libxdp_install.sh`](./libxdp_install.sh) - Installs the bundled LibBPF and LibXDP libraries.
* [`libxdp_clean.sh`](./libxdp_clean.sh) - Cleans the XDP Tools and LibBPF build files.
* [`objdump.sh`](./objdump.sh) - Dumps the XDP/BPF object file using `llvm-objdump` as assembly in `objdump.asm`.
* [`update-xdp-tools.sh`](./update-xdp-tools.sh) / [`update-xdp-tools.bat`](./update-xdp-tools.bat) - Checks (`--check` / `make check-xdp-tools`) or updates (`make update-xdp-tools`, optional `XDP_TOOLS_TAG=vX.Y.Z`) `modules/xdp-tools` and its nested `libbpf` submodule to the latest upstream stable release tag without auto-committing (use `.bat` from Windows CMD/PowerShell to invoke Git Bash directly).
* [`bpf-stack.py`](./bpf-stack.py) - Rootless static BPF stack-frame and deepest call-chain estimator (`make check-stack`, optional `STACK_OBJ=...`) via `llvm-objdump -dr`; treat final kernel stack depth from `sudo make check-verifier` as authoritative.
* [`bpf-cpu.sh`](./bpf-cpu.sh) - Live runtime CPU, memory, and attach-mode health report (`sudo make check-cpu`, optional `DURATION=30`; also installed by `make install` to `/usr/local/bin/xdpfw-cpu`). Temporarily toggles `kernel.bpf_stats_enabled` (restoring it on exit), reports `xdp_dispatcher`/`xdp_prog_main` (timing may include dispatcher overhead under libxdp), `xdpfw_sockops`, daemon RSS, and BPF map memory with diagnostic thresholds. Traffic paths are grouped by final verdict reason; per-path latency estimates represent full-packet execution cost via multi-window NNLS (omitted when samples are sparse, collinear, or attribution is ambiguous); hardware PMU profiling uses a separate sampling window evaluated against that window's own traffic rate and can be disabled with `--no-profile`. For per-reason measured latency with histogram percentile estimates, per-CPU breakdowns, or live packet capture, use `/usr/local/bin/xdpfw-trace` (see [`docs/observability.md`](../docs/observability.md)). Run `python3 tests/check-bpf-cpu.py` for offline script tests.
* [`xdpfw-report.py`](./xdpfw-report.py) - Offline `[ROLLUP]` ledger summarizer (Python 3 standard library only; installed by `make install` to `/usr/local/bin/xdpfw-report`). Reads `/var/lib/xdpfw-state/*/stats.log` by default (24h or 7d window, optional `--end` cutoff) without requiring a running daemon, separating `Background` vs `Other` drops with independent peak attribution. Run `python3 tests/check-observation.py` for offline regression tests (also compiles the userspace packet-decoder test `tests/trace.c`, requiring Clang and libbpf development headers).
