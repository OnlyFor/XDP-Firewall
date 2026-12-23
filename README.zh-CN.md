[![XDP Firewall Build Workflow](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/build.yml/badge.svg)](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/build.yml) [![XDP Firewall Run Workflow](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/run.yml/badge.svg)](https://github.com/OnlyFor/XDP-Firewall/actions/workflows/run.yml)

> [English](./README.md) | **简体中文**

XDP Firewall 在 Linux 宿主机的网络协议栈最早入口（XDP 驱动层）对入站以太网流量进行过滤。它结合了无状态报头/协议前置过滤、本机内核 socket 查询、`BPF_PROG_TYPE_SOCK_OPS` 握手与断连信号、速率计数器、临时五元组放行缓存以及自动/手动源 IP 封禁。

![Demo Run](./images/run.gif)

## 文档导航

| 文档 | 内容说明 |
|---|---|
| **[架构与过滤流水线](./docs/zh-CN/architecture.md)** | Stage 0–7 + Fast Path 总表、TCP/QUIC 前置策略、限速生效范围表、`sock_ops`、`abuse_profile` 计分与豁免总表、`block_time`/`allow_time` 交互矩阵、Map 容量与 BPF 循环选型 |
| **[配置参考](./docs/zh-CN/configuration.md)** | `xdpfw.conf` 完整配置项与规则语法、IP/TCP/UDP/ICMP 选项、本机地址校验、配置示例、核心编译期参数索引（[`src/common/config.h`](./src/common/config.h)） |
| **[运维、CLI 与排障调参](./docs/zh-CN/operations.md)** | `make check-host`、`xdpfw --audit`、**常见误伤/冲突场景与调参表**、systemd/logrotate、热重载与封禁快照、`xdpfw-add`/`xdpfw-del` 用法、FAQ |
| **[测试与内核验证](./docs/zh-CN/testing.md)** | 无 root 回归测试（`make test TESTS=...`）、差分包追踪、`check-configs`、内核 `check-verifier`、`BPF_PROG_TEST_RUN` 策略测试 |

## 核心特性

编译前可在 [`src/common/config.h`](./src/common/config.h) 中裁剪功能开关；运行期策略在 `/etc/xdpfw/xdpfw.conf` 中配置。

* **XDP 多阶段流水线（Stage 0–7）** — 在规则匹配前完成 ARP/NDP、bogon、IP 分片、封禁表、垃圾/反射端口、畸形 TCP SYN 与 UDP 443 QUIC 首部粗筛。
* **出站旁路与五元组放行缓存** — 无需 conntrack，直接通过内核 socket 查询放行本机主动出站的 TCP/UDP 回包，并缓存合法入站 TCP/UDP 流。
* **自动异常积分与端口扫描防护** — 结合跨协议 `PORT_SCAN`（TCP/UDP 共享）、支持热重载的 `abuse_profile`（`relaxed` / `balanced` / `strict`）以及 `sock_ops` 半连接退分、空连/444 断连计分与主动出站护盾预热。
* **动态规则与静态 CIDR 拦截** — 支持 IPv4/IPv6 首条命中即停规则、单 IP 与单流 PPS/BPS 限速、双 bank 原子热切换，以及可选 Stage 2 静态 IPv4 CIDR 拦截树（`ENABLE_IP_RANGE_DROP`）。
* **可观测性与在线管理工具** — 实时 `[STATS]`（含单规则内联命中明细与 RX 放行/丢弃字节数）、256 KiB ringbuf 事件日志、跨重启封禁快照（`preserve_blocks`）及 pinned-map CLI（`xdpfw-add`、`xdpfw-del`）。

## 快速开始

### 1. 克隆与构建

连同子模块一起克隆（已有仓库请运行 `git submodule update --init --recursive`）：

```bash
git clone --recursive https://github.com/OnlyFor/XDP-Firewall.git
cd XDP-Firewall
```

**使用系统动态库构建**（默认 `BPF_CPU=v4` 适用于 Linux 6.6+ 与 Clang 18+；更老内核请参考 [BPF 循环选型](./docs/zh-CN/architecture.md#bpf-循环选型)）：

```bash
sudo apt install -y build-essential clang llvm libconfig-dev libelf-dev zlib1g-dev libbpf-dev libxdp-dev
make LIBXDP_STATIC=0
sudo make install
```

**或使用 [`install.sh`](./install.sh)**（底层调用同一套 Makefile；默认 `LIBXDP_STATIC=1` 链接仓库自带的 LibXDP）：

```bash
./install.sh --no-static --no-install   # 仅构建不安装
./install.sh --no-static                # 构建并使用 sudo 安装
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
# 1) 检查内核版本、sysctl（ip_local_port_range / tcp_timestamps / tcp_tw_reuse）、bpffs、cgroup2fs 及端口占用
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
* **[Kilimanjaro](https://github.com/gamemann/Kilimanjaro)** — 支持 IPIP 隧道的 XDP 报文处理项目。

## 致谢

* [Christian Deacon](https://github.com/gamemann) — 原作者。
* [Phil](https://github.com/Nasty07) — 贡献者。
* [Hatamiarash7](https://github.com/Hatamiarash7) — 大量改进与修复（PR [#91](https://github.com/gamemann/xdp-firewall/pull/91)）。
