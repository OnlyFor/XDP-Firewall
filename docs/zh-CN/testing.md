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
make test-packets-outbound
make test-packets-prefilter
make test-packets-abuse
```

测试套件列表：
* `userspace` — 配置解析、校验、审计规则、日志与统计格式化
* `maps` — Map GC、手动封禁/解封、`/24` 前缀统计与并发守卫
* `cli` — `xdpfw-add` 参数校验、模式 0/1/2 编辑与错误处理
* `service` — systemd 服务归属记录与 `--cleanup-service` 恢复逻辑
* `local-ips` — 网卡挂载/回滚、`my_ips`/`my_ip6s` 快照与 `sock_ops` 生命周期
* `blocks` — 封禁快照保存/恢复、目录迁移与时钟回拨处理
* `packets` — 拆分为 `packets-outbound`、`packets-prefilter` 与 `packets-abuse`

### 差分报文追踪（`TEST_PACKET_TRACE`）

对 `tests/packets_outbound.c`、`tests/packets_prefilter.c` 或 `tests/packets_abuse.c` 任一文件使用相同的测试夹具和特性开关、附加 `-DTEST_PACKET_TRACE` 编译运行两个版本，再用 `cmp` 对比标准输出，可逐包比对长度、判决、socket 查询与释放次数、规则/缓存/护盾查询、封禁写入、日志提交、`cnt[]` 原因计数器与 5 个封禁计数器（`ban_busy`、`ban_full`、`ban_error`、`ban_applied`、`ban_cancelled`）。

### TCP 标志位剪枝与审计脚本

* `sh tests/check-tcp-pruning.sh` — 编译运行 `tests/tcp_pruning.c` 与 `tests/pruning_rules.c`，穷举全部 6,561 种 TCP 标志位规则组合与 256 种线缆标志位，在 4 组特性配置（`default`、`no-bypass`、`no-tcp-junk`、`no-udp-junk`）下验证剪枝前后判决一致。
* `sh tests/check-audit.sh build/loader/xdpfw` — 验证 `--audit` 退出码与冲突参数组合。
* `sh tests/check-port-tune.sh` — 无 root 验证 `scripts/xdpfw-port-tune.sh`：`XDPFW_AUTO_TUNE_SYSCTL=0` 与 `ENABLED=0` 关闭开关（断言不生成文件）、`min > max` 倒置区间与 `70000` 越界端口拦截、非法 `tcp_timestamps` / `tcp_tw_reuse` 参数值拦截、放行 `tcp_timestamps=2`，以及 `bash -n` 语法检查。

## 编译矩阵与内核 Verifier 验证

* `make check-configs`（共 25 组变体；或 `make check-configs-fast` 仅跑 7 组核心正交变体）— 在多种特性裁剪组合下验证 XDP 编译，并对其中 23 组 `run_cfg` 变体的全部用户态源码（`USER_SOURCES`）及 `no-half-syn` 变体下的 `tests/packets_abuse.c` 执行 `-fsyntax-only` 语法检查（另 2 组 `run_def` 宏覆盖变体仅编译 XDP；无需 root）。支持 `CHECK_USER=0`（仅编 XDP BPF）、`CONFIG_FILTER="<ERE>"`（按名称筛选变体）与 `CHECK_CONFIGS_JOBS=<N>`（默认 `nproc`，1G 内存 VPS 可设为 `1`）。
* `make check-verifier MEM_TIER=1g` — 需要 BPF 加载权限与系统 libbpf 开发包。对共享与 Per-CPU 变体分别测试 `bpf_for` 与 `bpf_loop`（不挂载、不 pin），并输出 `verified_insns`、`xlated_slots`、`jit_bytes`、主栈帧、调用链峰值栈深（对照 512 字节 XDP 限制）以及 `sockops_insns`。测 v3 可加 `BPF_CPU=v3`。
* `sh tests/check-variants.sh`（及 `BPF_CPU=v3 sh tests/check-variants.sh`）— 验证另外 7 组特性裁剪变体（含无日志、无动态规则）的内核 verifier 通过性。
* `sh tests/check-policy-maps.sh` — 需要 BPF 权限；验证写锁互斥、中断暂存、只读 Map 句柄回滚与 `map_sockops_active` 持久性。

### 对比数据面重构前后

固定内核、Clang、BPF ISA、内存档位和配置，在两个版本分别运行 `make check-verifier`，使用不同的 `BUILD_DIR` 保存产物。对比每组的 `verified_insns`（验证工作量）、`xlated_slots`（加载后指令槽）、`jit_bytes` 和栈峰值。`llvm-objdump -dr` 可对比指令及重定位，忽略输出中的文件路径。调试行号变化会改变 ELF 文件内容。

评估全局子程序改动时，对比 `8d00c2d` 和 `7bd78e3`。[验证工具](../../tests/verifier.c)以 100 万为 `verified_insns` 的工作量参考上限。该数值的降幅不能直接换算为运行时 CPU、Map 内存或栈占用的降幅。下段历史数据来自另一组提交。

在 Clang 19.1.7、WSL2 Linux 6.18.58.1、默认 v4 构建下，`9429618` 与 `58c434c` 的四组指标相同。`bpf_for` 栈峰值 464 B，`bpf_loop` 为 496 B，后者仅余 16 B。此结果只适用于本次环境。

## 真内核 `BPF_PROG_TEST_RUN` 策略测试

在真实内核 Map 上对比原始与剪枝策略、跨协议封禁及 UDP 重新准入（不挂载网卡、不 pin Map）：

```bash
mkdir -p build/tests/xdp
make xdp MEM_TIER=1g BUILD_DIR=build/tests
clang -O2 -DXDPFW_MEM_TIER=1 -ffunction-sections -fdata-sections -Wl,--gc-sections -Isrc \
  tests/policy.c src/loader/utils/{config,helpers,xdp,logging,audit,blocks}.c \
  -lxdp -lbpf -lconfig -lelf -lz -o build/tests/policy
sudo build/tests/policy build/tests/xdp/xdp_prog.o
```
