> [English](../testing.md) | **简体中文**

# 测试与内核验证

## 无 Root 回归测试

初始化子模块并安装编译依赖后即可运行 `make test`。全部回归测试使用模拟 BPF Map/Helper，无需 root 权限或挂载网卡，默认开启 ASan/UBSan（若编译器不支持可覆盖 `TEST_FLAGS`）。服务测试会绑定临时 Unix 套接字。沙箱若限制本地 `bind()` 或 LeakSanitizer 的进程跟踪，测试可能无法完成。

支持通过 `TESTS=...` 或独立目标按需只跑修改涉及的测试：

```bash
# 运行全部无 root 回归测试
make test

# 按需运行指定套件
make test TESTS="userspace packets-abuse"
make test-local-ips
make test-packets-outbound UDP_SOCKET_ID=0
make test-packets-outbound UDP_SOCKET_ID=1
make test-packets-prefilter
make test-packets-abuse
```

测试套件列表（每个套件均支持直达目标 `make test-<suite>`；另有 `make check-xdp-env` 与 `make check-host` 用于构建环境与宿主机检查）：
* `userspace` — 配置解析、校验、审计规则、日志与统计格式化
* `maps` — Map GC、手动封禁/解封、IPv4 `/24` 与 IPv6 `/64` 前缀统计与并发守卫
* `cli` — `xdpfw-add` 参数校验、模式 0/1/2 编辑与错误处理
* `service` — systemd 服务归属记录与 `--cleanup-service` 恢复逻辑、混合激活描述符与 FDSTORE 传递
* `local-ips` — 网卡挂载/回滚、`my_ips`/`my_ip6s` 快照与 `sock_ops` 生命周期
* `blocks` — 封禁快照保存/恢复、目录迁移与时钟回拨处理
* `packets` — 拆分为 `packets-outbound`、`packets-prefilter` 与 `packets-abuse`（含 TCP 主动/被动建立、四元组复用、UDP TX/RX 授权、过期与策略回滚）

### 差分报文追踪（`TEST_PACKET_TRACE`）

对 `tests/packets_outbound.c`、`tests/packets_prefilter.c` 或 `tests/packets_abuse.c` 任一文件使用相同的测试夹具和特性开关、附加 `-DTEST_PACKET_TRACE` 编译运行两个版本，再用 `cmp` 对比标准输出，可逐包比对长度、判决、socket 查询与释放次数、规则/缓存/护盾查询、封禁写入、日志提交、`cnt[]` 原因计数器与 5 个封禁计数器（`ban_busy`、`ban_full`、`ban_error`、`ban_applied`、`ban_cancelled`）。

### TCP 标志位剪枝与审计脚本

* `sh tests/check-tcp-pruning.sh` — 编译运行 `tests/tcp_pruning.c` 与 `tests/pruning_rules.c`，穷举全部 6,561 种 TCP 标志位规则组合与 256 种线缆标志位，在 4 组特性配置（`default`、`no-bypass`、`no-tcp-junk`、`no-udp-junk`）下验证剪枝前后判决一致。
* `sh tests/check-audit.sh build/loader/xdpfw` — 验证 `--audit` 退出码与冲突参数组合。
* `python3 tests/check-bpf-cpu.py` — 无 root 验证 `scripts/bpf-cpu.sh` 的原因分类与 PMU/Map 报表解析。
* `python3 tests/check-observation.py` — 编译运行 `tests/trace.c`（`xdpfw-trace` 直方图、TCP 事件与双栈 CIDR 过滤），并验证 `scripts/xdpfw-report.py` 离线 `[ROLLUP]` 账本汇总逻辑。

## 编译矩阵与内核 Verifier 验证

* `make check-configs`（共 25 组变体；或 `make check-configs-fast` 仅跑 7 组核心正交变体）— 在多种特性裁剪组合下验证 XDP 编译，并对其中 24 组 `run_cfg` 变体的全部用户态源码（`USER_SOURCES`）及 `no-half-syn` 变体下的 `tests/packets_abuse.c` 执行 `-fsyntax-only` 语法检查（另 1 组 `run_def` 宏覆盖变体 `mem-tier-1g` 仅编译 XDP；无需 root）。支持 `CHECK_USER=0`（仅编 XDP BPF）、`CONFIG_FILTER="<ERE>"`（按名称筛选变体）与 `CHECK_CONFIGS_JOBS=<N>`（默认 `nproc`，1G 内存 VPS 可设为 `1`）。
* `make check-verifier MEM_TIER=1g` — 需要 BPF 加载权限与系统 libbpf 开发包。对共享与 Per-CPU 变体分别测试 `bpf_for` 与 `bpf_loop`（不挂载、不 pin），并输出 `verified_insns`、`xlated_slots`、`jit_bytes`、主栈帧、调用链峰值栈深（对照 512 字节 XDP 限制），以及 `sockops_insns`、`udp_tx_insns` 与各自主栈帧/峰值栈深。测 v3 可加 `BPF_CPU=v3`。 分别用 `UDP_SOCKET_ID=0` 和支持该能力的内核上的 `UDP_SOCKET_ID=1` 复测，后者还报告 `udp_rx_insns`、`udp_new_insns` 与对应栈深。
  启用 `ENABLE_RODATA_MY_IP` 时，若存在 `/etc/xdpfw/xdpfw.conf`，默认按该配置检查（需要 libconfig 开发包）。可用 `VERIFIER_CONFIG=路径` 指定其他配置，或用 `VERIFIER_CONFIG=` 测试含溢出回退在内的模拟地址组合。加 `VERIFIER_OBJ=/etc/xdpfw/xdp_prog.o` 可在目标内核上只检查已安装的对象。
* `sh tests/check-variants.sh`（及 `BPF_CPU=v3 sh tests/check-variants.sh`）— 验证特性裁剪变体（含仅追踪对端的 `sock_ops`、关闭日志后的循环与计数组合、关闭未连接 UDP 旁路、无动态规则、按 `/128` 追踪 IPv6 的 `ipv6-host`，以及彼此独立的单预算握手变体：关闭 `ENABLE_WG_PREFILTER` 的 `quic-global-only`、`wg-global-only`、`syn-global-only`）的内核 verifier 通过性。
* `sh tests/check-policy-maps.sh` — 需要 BPF 权限；验证写锁互斥、中断暂存、服务端口银行切换与回滚、只读 Map 句柄回滚（含异常表清理未完成时中止 `abuse_profile` 收紧并回滚）、重启全表扫描恢复阶梯历史、`map_sockops_active` 持久性，以及 ALLOW/DROP 日志快照与缓存/封禁命中去重回归。

### 对比数据面重构前后

固定内核、Clang、BPF ISA、内存档位和配置，在两个版本分别运行 `make check-verifier`，使用不同的 `BUILD_DIR` 保存产物。按变体独立对比 `verified_insns`（验证工作量）、`xlated_slots`（加载后指令槽）、`jit_bytes`、`main_frame` 和最大栈深。结构体字段排列（即便总大小相同）、短路条件顺序与 `barrier_var()` 位置都可能显著影响验证器状态数和栈占用；改动规则上下文或匹配条件后，应同时覆盖两种规则循环（`bpf_for` / `bpf_loop`）与两种 LRU 模式（`shared` / `percpu`）。`llvm-objdump -dr` 可对比指令及重定位，忽略输出中的文件路径。调试行号变化会改变 ELF 文件内容。

[验证工具](../../tests/verifier.c)以 100 万条验证指令为参考预算报告余量。全局子程序可减少验证器的重复分析。仅凭 `verified_insns` 降低，无法判断报文吞吐量、Map 内存或峰值栈深的变化。

每种循环与计数模式组合单列一行，随结果记录内核、编译器、指令集、功能开关与内存档位。即使主栈帧变小，也要用最深调用链对照 512 B 上限。栈深不可用时记为未知。若构建了 `xdpfw_sockops` 或 `xdpfw_udp_tx`，需分别检查。

## 真内核 `BPF_PROG_TEST_RUN` 策略测试

在真实内核 Map 上对比原始与剪枝策略、跨协议封禁及 UDP 重新准入（不挂载网卡、不 pin Map）：

```bash
mkdir -p build/tests/xdp
make xdp MEM_TIER=1g BUILD_DIR=build/tests
clang -O2 -DXDPFW_MEM_TIER=1 -ffunction-sections -fdata-sections -Wl,--gc-sections -Isrc \
  tests/policy.c src/loader/utils/{config,helpers,xdp,logging,audit,blocks,stats}.c \
  -lxdp -lbpf -lconfig -lelf -lz -o build/tests/policy
sudo build/tests/policy build/tests/xdp/xdp_prog.o
```
