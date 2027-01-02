> [English](./README.md) | **简体中文**

根目录的 [`install.sh`](../install.sh) 调用构建、安装、清理和反汇编辅助脚本。部署前请单独运行 `make check-host`。

* [`check-host.sh`](./check-host.sh) 读取 `make check-host` 传入的预处理构建设置，检查宿主机，不挂载 XDP。

* [`build.sh`](./build.sh) 构建 XDP Firewall，可传位置参数 `STATIC`，默认为 `1`。以下含本项在内的 7 个封装脚本都支持用环境变量 `ROOT` 指定工作目录。
* [`install.sh`](./install.sh) 将 XDP Firewall 安装到系统。
* [`clean.sh`](./clean.sh) 清理 XDP Firewall 的构建产物。
* [`libxdp_build.sh`](./libxdp_build.sh) 构建 LibXDP。
* [`libxdp_install.sh`](./libxdp_install.sh) 安装随仓库提供的 LibBPF 和 LibXDP。
* [`libxdp_clean.sh`](./libxdp_clean.sh) 清理 XDP Tools 和 LibBPF 的构建产物。
* [`objdump.sh`](./objdump.sh) 用 `llvm-objdump` 反汇编 XDP/BPF 对象文件，结果写入 `objdump.asm`。
* [`update-xdp-tools.sh`](./update-xdp-tools.sh) / [`update-xdp-tools.bat`](./update-xdp-tools.bat) 检查（`--check` / `make check-xdp-tools`）或将 `modules/xdp-tools` 及其内嵌 `libbpf` 子模块更新到上游最新正式 release tag（`make update-xdp-tools`，可选 `XDP_TOOLS_TAG=vX.Y.Z`），不自动提交 commit；Windows CMD/PowerShell 下可直接运行 `.bat` 自动调用 Git Bash。
* [`bpf-stack.py`](./bpf-stack.py) 无 root 的 BPF 单函数栈帧与最深调用链静态估算脚本（`make check-stack`，可选 `STACK_OBJ=...`），基于 `llvm-objdump -dr` 汇总原始栈帧，最终内核栈深以 `sudo make check-verifier` 为准。
* [`reason_table.py`](./reason_table.py) 从 [`reasons.h`](../src/common/reasons.h) 读取路径分类和背景丢包标记。单独复制工具时，请使用 `make observation-tools` 在 `build/trace/` 下生成的 `xdpfw-cpu` 和 `xdpfw-report`。
* [`bpf-cpu.sh`](./bpf-cpu.sh) 在线运行时 CPU、内存与挂载模式体检脚本（`sudo make check-cpu`，可选 `DURATION=30`；`make install` 同步安装至 `/usr/local/bin/xdpfw-cpu`）。临时开启并在退出时自动恢复 `kernel.bpf_stats_enabled`，汇总 `xdp_dispatcher`/`xdp_prog_main`（使用 libxdp Dispatcher 时计时可能包含调度开销）、`xdpfw_sockops`、`xdpfw_udp_tx`/`xdpfw_udp_rx`/`xdpfw_udp_new`、用户态 RSS 与 BPF Map 内核内存占比并附三档诊断指引；流量路径按最终判决原因分类，单路径耗时表示对应类别的整包执行成本，由多窗口 NNLS 估算（样本不足、共线或归属不明确时自动省略）；硬件 PMU 使用独立采样窗口及该窗口自身负载水平进行诊断，支持 `--no-profile` 关闭。如需逐原因实测延迟及分位数估算、分核统计或实时报头抓包，请使用 `/usr/local/bin/xdpfw-trace`（详见 [`docs/zh-CN/observability.md`](../docs/zh-CN/observability.md)）。离线自测可运行 `python3 tests/check-bpf-cpu.py`。
* [`xdpfw-report.py`](./xdpfw-report.py) 离线 `[ROLLUP]` 账本汇总脚本（仅依赖 Python 3 标准库；`make install` 安装至 `/usr/local/bin/xdpfw-report`）。默认读取 `/var/lib/xdpfw-state/*/stats.log`（支持 24 小时 / 7 天窗口及 `--end` 历史截止时间），不依赖运行中的防火墙，支持 `Background` 与 `Other` 丢包分离及独立峰值归因。离线自测可运行 `python3 tests/check-observation.py`（同时编译用户态抓包报头解析测试 `tests/trace.c`，需 Clang 与 libbpf 开发环境）。
* [`xdpfw-recovery.py`](./xdpfw-recovery.py) 离线 TCP/UDP 丢包与恢复分析脚本（仅依赖 Python 3 标准库，支持 `.gz` 轮转日志；`make install` 安装至 `/usr/local/bin/xdpfw-recovery`）。默认读取 `/var/log/xdpfw.log`，结合 `Attached XDP program` 重启时间点与 `[OUTBOUND]` / `[FILTER]`（`[tcp-no-owner]`、`[udp-no-grant]`）事件，自动区分重启窗口抖动与稳态异常丢包。由 `python3 tests/check-observation.py` 覆盖自测。
