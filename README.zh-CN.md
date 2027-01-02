[![XDP Firewall Build Workflow](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/build.yml/badge.svg)](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/build.yml) [![XDP Firewall Run Workflow](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/run.yml/badge.svg)](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/run.yml)

> [English](./README.md) | **简体中文**

XDP Firewall 在 Linux 宿主机的网络协议栈最早入口（XDP 驱动层）对入站以太网流量进行过滤。它结合了无状态报头/协议前置过滤、本机内核 socket 查询、`BPF_PROG_TYPE_SOCK_OPS` 握手与断连信号、cgroup v2 UDP 套接字身份追踪、动态限速感知五元组放行缓存以及自动/手动源 IP 封禁——无需 conntrack，也不依赖固定出站临时端口段。

![Demo Run](./images/run.gif)

## 文档导航

| 文档 | 内容说明 |
|---|---|
| **[架构与过滤流水线](./docs/zh-CN/architecture.md)** | Stage 0–7 + Fast Path 总表、限速生效范围表、TCP/QUIC/WG 前置策略、`sock_ops`、`abuse_profile` 计分与豁免总表、`block_time`/`allow_time` 交互矩阵、Map 容量与 BPF 循环选型 |
| **[数据包全生命周期与分支决策流转图](./docs/zh-CN/packet_flow.md)** | 按报文顺序追踪预过滤、旁路、规则、最终原因码与 `sock_ops` 回调 |
| **[数据面函数与反向调用链](./docs/zh-CN/hotspot_callchains.md)** | 函数索引、调用点、封禁参数、缓存代次与循环上界 |
| **[配置参考](./docs/zh-CN/configuration.md)** | `xdpfw.conf` 完整配置项与规则语法、IP/TCP/UDP/ICMP 选项、本机地址校验、配置示例、核心编译期参数索引（[`src/common/config.h`](./src/common/config.h)） |
| **[运维、CLI 与排障调参](./docs/zh-CN/operations.md)** | `make check-host`、`xdpfw --audit`、**常见误伤/冲突场景与调参表**、systemd/logrotate、热重载与封禁快照、`xdpfw-add`/`xdpfw-del` 用法、FAQ |
| **[日志、`[STATS]` 与原因码手册](./docs/zh-CN/observability.md)** | `[STATS]` 累计/速率模式格式、`[ROLLUP]` 增量账本（`stats.log`）、实时事件标签（`[FILTER]`、`[ABUSE]`、`[PORT_SCAN]`、`[OUTBOUND]`）、全量 XDP 原因码字典 |
| **[代码结构与模块开发指南](./docs/zh-CN/codebase.md)** | `src/` 全量目录与文件职责（`common`/`xdp`/`loader`/`rule_add`/`rule_del`）、模块依赖关系图与新功能落点速查表 |
| **[测试与内核验证](./docs/zh-CN/testing.md)** | 无 root 回归测试（`make test TESTS=...`）、差分包追踪、`check-configs`、内核 `check-verifier`、`BPF_PROG_TEST_RUN` 策略测试 |

## 核心特性

编译前可在 [`src/common/config.h`](./src/common/config.h) 中裁剪功能开关；运行期策略在 `/etc/xdpfw/xdpfw.conf` 中配置。

* **XDP 多阶段流水线（Stage 0–7）** — 在规则匹配前完成 ARP/NDP、bogon、LAND 攻击、IP 分片、封禁表、垃圾/反射端口、畸形 TCP SYN、UDP 443 QUIC 与 UDP 51820 WireGuard 首部粗筛。
* **无端口段出站旁路与动态五元组缓存** — 在入站策略前通过 `sock_ops`（TCP）与 cgroup 套接字身份钩子（已连接/未连接 UDP，完整覆盖 QUIC/DNS/NTP/WG）识别本机出站回包，彻底摆脱 conntrack 与固定临时端口段限制；支持 systemd `FDSTORE` 跨重启平滑恢复对端状态，并通过随生效限速 DROP 规则自动派生的动态 `map_cache_caps` 防止放行缓存架空限速规则。
* **自动异常积分与端口扫描防护** — 结合跨协议 `PORT_SCAN`（TCP/UDP 共享）、支持热重载的 `abuse_profile`（`relaxed` / `balanced` / `strict`）以及 `sock_ops` 半连接退分、空连或短回复断连计分与主动出站护盾预热。
* **动态规则与静态 CIDR 拦截** — 支持 IPv4/IPv6 首条命中即停规则、单 IP 与单流 PPS/BPS 限速、规则表双缓冲原子切换，以及可选 Stage 2 静态 IPv4/IPv6 CIDR 拦截树（`ENABLE_IP_RANGE_DROP`）。
* **可观测性与在线管理工具** — 实时 `[STATS]`（含单规则内联命中明细与 RX 放行/丢弃字节数）、256 KiB ringbuf 事件日志、跨重启封禁快照（`preserve_blocks`）、pinned-map CLI（`xdpfw-add`、`xdpfw-del`）及配套观测分析工具（`xdpfw-trace`、`xdpfw-cpu`、`xdpfw-report`、`xdpfw-recovery`）。

## 防御能力盘点表

下表概述默认构建下的各项检查；是否计分与封禁还取决于报文资格、白名单/豁免规则及写表结果（详见[架构说明](./docs/zh-CN/architecture.md)）。

| 威胁 / 扫描类型 | 常见工具 / 特征 | 覆盖情况与机制 |
|---|---|---|
| **L3 畸形包 / 分片 / LAND 攻击** | Bogon、`TTL=0`、`src==dst`、IP 分片、Smurf | **Stage 1 + 4** — 规则前直接丢弃畸形 IP、IPv4 分片与 Next Header 为 44 的 IPv6 包，Stage 4 另行校验 ICMP 目标地址 |
| **ICMP 洪水 / 假 PMTUD / OS 指纹** | Ping 洪水、伪造 ICMP 拆链、`Echo code!=0` | **Stage 4** — 校验类型、代码与内嵌引用报头，先单源共享 20 PPS 限额、再走 Echo 与 Error 独立全局限速（无法验证发送者身份） |
| **畸形 TCP Flags 与原始 SYN 扫描** | `nmap -sN/-sF/-sX`、`masscan`、`zmap`、`hping3` | **Stage 5** — 直接丢弃非法标志组合；纯 SYN 选项异常可记 `+3` 分，命中伪造源端口列表可直接请求封禁 |
| **TCP 半连接隐蔽扫描** | `nmap -sS`（发 SYN 不完成握手） | **Stage 5/7 + `sock_ops`** — 垃圾端口可直接请求封禁，关闭端口可计入 `PORT_SCAN`；`sock_ops` 活跃时合格监听端口 SYN 可记 `+2` `HALF_SYN`（SYN 本身不缓存） |
| **TCP 全连接空扫 / 端口探活** | `nmap -sT`、建连后 0 字节断开 | **`sock_ops`** — 对 `rx==0` 的被动关闭可记 `+2` 分（冷却 2s），达阈值后由后续符合条件的报文触发封禁 |
| **TCP ACK / Window 扫描与孤儿洪水** | `nmap -sA/-sW/-sM`、伪造 ACK/RST 洪水 | **Stage 7** — 符合条件的孤儿 ACK 共享全局 100 PPS 预算，被丢弃的孤儿包可记 `+2` 分 |
| **SYN+ACK 反射与 SYN 洪水** | 反射 SYN+ACK、异常 AccECN、SYN Flood | **快路径 A + Stage 5/7** — 拦截未通过出站校验的 SYN+ACK，全局 1.5k PPS（与 QUIC/WG 500 PPS 隔离）+ 单 IP 15/40/200 PPS + SYN Cookie 感知 |
| **UDP 反射放大与协议端口探测** | DNS/NTP/SSDP/Memcached 放大、UDP 443/51820 探测 | **Stage 6** — `UDP_AMP_*`、`UDP_JUNK_PORTS`、QUIC v1/v2（443）与 WireGuard（51820）粗筛（非法记 `+3` 分） |
| **跨协议慢速/混合端口扫描** | 跨 TCP/UDP 慢速/混合扫多个端口 | **Stage 7** — 默认 `PORT_SCAN` 在 600 秒内累计三次有效计分时请求封禁，TCP 与 UDP 共用最近两个已计分目的端口记录 |
| **建连后带宽 / 包速率洪水** | 已建连发垃圾流打满网卡 | **Fast Path → Stage 7** — 达到动态 `map_cache_caps`（随生效限速 DROP 规则自动派生）或超过 `ALLOW_CACHE_MAX_*` 会踢出五元组缓存并重扫规则，命中丢弃规则或其他守卫时拦截 |
| **非法 SNI / IP 直连 HTTPS / WAF 拒连** | 扫证书、NGINX `return 444`、TLS Alert 拒握 | **`sock_ops`** — 将 `acked <= 16 B` 作为计分信号（本身无法识别 SNI 或 WAF 的具体应用判决） |
| **L7 密码爆破 / 慢速应用层滥用** | SSH 爆破、HTTP 404 扫目录、Slowloris | **L7 边界** — 需结合应用日志与 `Fail2Ban`/`CrowdSec` 等外部工具识别，可调用 `xdpfw-add -m 2` 下沉封禁 |

## 快速开始

### 1. 克隆与构建

连同子模块一起克隆（已有仓库请运行 `git submodule update --init --recursive`）：

```bash
git clone --recursive https://github.com/OnlyFor/XDP-Firewall.git
cd XDP-Firewall
```

**系统动态库** — 默认 `BPF_CPU=v4` 面向启用内核 BTF 的 Linux 6.6+ 和 Clang 18+。在 Linux < 6.15 上使用 Clang 21+ 时，请参阅 [BPF 循环选型](./docs/zh-CN/architecture.md#bpf-循环选型)。

> [示例配置](./xdpfw.conf.example) 使用 `ens18` 和一条 `allow_time = 60` 的兜底 ALLOW 规则，启动前请核对这两项。

```bash
sudo apt install -y build-essential clang llvm libconfig-dev libelf-dev zlib1g-dev libbpf-dev libxdp-dev
make LIBXDP_STATIC=0
sudo make install
```

**或使用 [`install.sh`](./install.sh)**（底层调用同一套 Makefile；默认 `LIBXDP_STATIC=1`，全新子模块需加 `--libxdp` 先构建自带 LibXDP，或加 `--no-static` 链接系统 `libxdp`/`libbpf`）：

```bash
./install.sh --libxdp                   # 构建自带 LibXDP 并静态编译安装
./install.sh --no-static --no-install   # 仅动态链接构建（使用系统 libxdp/libbpf）
./install.sh --no-static                # 动态链接构建并使用 sudo 安装
```

| `install.sh` 参数 | 作用 |
| ---- | ------ |
| `--libxdp` | 先构建仓库自带的 LibXDP（若启用安装则同步安装库文件）。 |
| `--no-install` | 仅编译，不执行安装。 |
| `--clean` | 清理防火墙构建产物并退出（加 `--libxdp` 可同时清理 XDP Tools）。 |
| `--no-static` | 将 loader 和 CLI 工具链接到系统共享库。 |
| `--objdump` | 将已构建的 `build/xdp/xdp_prog.o` 反汇编输出到 `objdump.asm` 并退出。 |
| `--help` | 打印帮助并退出。 |

### 2. 上线前检查、配置与启动

```bash
# 1) 检查内核版本、bpffs、cgroup2fs 及 XDP/BPF 支持
make check-host

# 2) 编辑 /etc/xdpfw/xdpfw.conf（参考 xdpfw.conf.example 与 docs/zh-CN/configuration.md）
sudo nano /etc/xdpfw/xdpfw.conf

# 3) 启动前审计配置与本机网卡地址
sudo xdpfw --audit -c /etc/xdpfw/xdpfw.conf

# 4) 启用并启动 systemd 服务
sudo systemctl daemon-reload
sudo systemctl enable --now xdpfw
sudo systemctl status xdpfw
```

> `make install` 会保留已有的 `/etc/xdpfw/xdpfw.conf`、`/etc/systemd/system/xdpfw.service` 和 `/etc/logrotate.d/xdpfw`（若 unit 或 logrotate 文件与仓库版本有差异会打印 `[WARNING]`）。老版本升级前请先阅读 [升级、systemd 与日志轮转](./docs/zh-CN/operations.md#升级systemd-与日志轮转)。

## 相关上游项目

* **[XDP Proxy](https://github.com/gamemann/XDP-Proxy)** — 基于源端口映射的无状态 XDP NAT 代理。
* **[XDP Stats](https://github.com/gamemann/xdpstats-rs)** — 使用 XDP / AF_XDP 统计报文与字节的工具。
* **[Packet Batch (AF_XDP)](https://github.com/Packet-Batch/pktbatch-rs)** — 基于 AF_XDP 的高速发包与压测工具。
* **[Kilimanjaro](https://github.com/gamemann/Kilimanjaro)** — 支持 IPIP 隧道的 XDP/AF_XDP 报文处理项目。

## 致谢

* [Christian Deacon](https://github.com/gamemann) — 原作者。
* [Phil](https://github.com/Nasty07) — 贡献者。
* [Hatamiarash7](https://github.com/Hatamiarash7) — 大量改进与修复（PR [#91](https://github.com/gamemann/xdp-firewall/pull/91)）。

**AI 辅助开发**：本分支的架构演进、代码审查、BPF 验证器优化与双语文档同步在维护者审查与验证下，借助了 Gemini Neon、GPT Astra 6.3 与 DeepSeek 4.1 协助完成。
