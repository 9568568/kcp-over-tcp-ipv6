# kcp-over-tcp-ipv6（IPv6 改造版）

> 本仓库是基于 [filefox/kcp-over-tcp](https://github.com/filefox/kcp-over-tcp) v1.4.0 的 IPv6 改造版，原作者 filefox，许可证 AGPL v3（见 LICENSE）。上游 v1 只支持 IPv4，本版为 Linux 双端（服务端+客户端）增加 IPv6 支持，IPv4 路径行为不变。

## 改了什么

- 地址类型全栈由 `[4]byte` 改为 `netip.Addr`，每层按地址族分支：以太帧模板（IPv6 74B 头、EtherType 0x86DD）、TCP 校验和伪首部（128 位）、cBPF 抓包过滤（0x86DD、Next Header、固定偏移）、会话表、配置解析（接受 `[IPv6]:port`）、防火墙规则（nft `ip6 saddr/daddr`、iptables 路径换 `ip6tables`）。
- MSS 按族调整（IPv4 1460 / IPv6 1440），KCP MTU 上限 IPv6 为 1415。
- IPv6 不做路由/ND 自动发现：客户端配置必须同时给 `interface` + `local_ip`（IPv6）+ `gateway_mac`；服务端给 `local_ip` 即可（网卡可按地址扫描）。
- REALITY 式握手 / KCP / FEC / crypto 零改动。Windows/macOS 未适配，只保证 `GOOS=linux` 构建。
- 改造细节、分支点与配置示例见 [IPV6_NOTES.md](IPV6_NOTES.md)。

## 部署方法（IPv6）

构建：`CGO_ENABLED=0 go build -o kcp-over-tcp ./cmd/kcp-over-tcp`

服务端配置示例：

```yaml
mode: server
psk: <自行生成，两端一致>
listen_addr: "[2001:db8::1]:40444"
interface: eth0
local_ip: "2001:db8::1"
gateway_mac: "fe:00:ba:75:46:d8"   # 默认网关的 MAC
```

客户端配置示例：

```yaml
mode: client
psk: <与服务端一致>
server_addr: "[2001:db8::1]:40444"
interface: eth0
local_ip: "2001:db8::2"            # 本机公网 IPv6
gateway_mac: "00:00:17:04:bb:23"   # 本机默认网关的 MAC
```

需要 root 运行（AF_PACKET 原始套接字 + nft 规则抑制内核 RST）。网关 MAC 可用 `ip -6 route` 看默认网关、再 `ip -6 neigh` 查其 MAC。

## 实测结果（2026-12-19）

纯 IPv6 VPS（euserv LXC，入向 UDP 被宿主机过滤）作服务端，另一台公网 IPv6 机器作客户端，RTT 约 165ms：握手与隧道正常，单流下载约 32–34 Mbps、上传约 23 Mbps，HTTPS TTFB 0.41–0.47s。证明 FakeTCP（TCP 形态）可绕过入向 UDP 过滤。单元/集成测试新增 5 个 IPv6 测试文件；全量 `go test ./...` 14 包通过，3 包失败与未改上游一致（本机 UDP 回环环境问题，非改造回归）。

## Android 客户端（root，2026-12-20）

`android/` 目录是真 FakeTCP 安卓客户端（必须 root：AF_PACKET 原始发包 + iptables 抑制 RST，非 root 做不到）：Java 单 Activity + VpnService + hev-socks5-tunnel tun2socks，core 以 `GOOS=android GOARCH=arm64` 交叉编译打包进 APK assets、su 拉起。当前 v0.1.4，实机（Redmi marble / Android 13 / Magisk）验证中：WiFi 路径优先，移动数据 rmnet 若为 raw-IP 形态仍需适配。

core 的 Android 适配（本轮同步）：firewall 把 `android` 当 linux 处理、走 iptables/ip6tables（失败降级 WARNING 并明说 RST 抑制未生效）；netenv 在 `/proc/net/route` 无默认路由（安卓策略路由）时改用 `ip route get`/`ip neigh` 自动发现，且按 server 字面量地址族显式带 `-4`/`-6`，src/via 族不符（NAT64/CLAT 合成地址）直接报错不静默换族；启动日志标注 `family=IPv4/IPv6`。构建方法与二进制来源见 [android/README.md](android/README.md)（APK、core 二进制、AAR、签名文件不随仓库分发）。

服务端双栈现状：同一台机器可双实例并存——IPv4 实例与 IPv6 实例各监听同端口（如 40443）、同 PSK；注意 nft 表名写死 `kcp_over_tcp`，双实例时只让一方开 `--auto-firewall`（inet 表规则按端口匹配、天然双栈），另一方关 auto-firewall，避免互相清表；停掉开防火墙的一方，另一方的 RST 抑制随之消失。

## 已知限制

- 无 IPv6 扩展头/分片支持（Next Header 必须直达 TCP），路径 MTU 按 1500 假设；MTU 更小时手动调小 `kcp.mtu`。
- IPv6 无自动发现，网关 MAC 变更需改配置。
- 一条连接内地址族必须一致。
- 与 IPv4 版同机混跑时注意 nft 表名写死 `kcp_over_tcp`：后启动的 auto-firewall 会删整表重建，连带清掉先启动一方的规则；混跑时一方关 auto-firewall、手动往表里加规则。

---

<div align="center">

# kcp-over-tcp

**High-Performance KCP-over-FakeTCP Proxy with Xray REALITY-Style TLS 1.3 Camouflage, Adaptive FEC, Zero-Alloc Pipeline & Cross-Platform Clash Support**

[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS%20(Demo)-lightgrey)](#quick-start-one-click-deployment)
[![Inbound](https://img.shields.io/badge/Inbound-VLESS%20%7C%20HTTP%20%7C%20SOCKS5%20%7C%20Forward-success)](docs/clash-and-firewall.md)

**English** | [简体中文](README.zh-CN.md)

</div>

---

`kcp-over-tcp` tunnels **KCP** (fast ARQ + adaptive Reed-Solomon FEC) inside a **stateful Fake-TCP** transport with **Xray REALITY-style TLS 1.3 camouflage**, delivering high single-thread throughput and low latency over high-loss WAN links and UDP-throttled networks without TCP-over-TCP meltdown or kernel `RST` storms.

## Key Features

- **Stateful Fake-TCP + L3/L4 Camouflage**: Full 3-way TCP handshake (`SYN`/`SYN-ACK`/`ACK`), RFC 1982 wrap-around `seq`/`ack`, dynamic `PSH` flags & receive window, randomized IP ID, jittered NAT keepalive, and graceful `FIN|ACK` teardown — bypasses ISP UDP QoS without Fake-TCP retransmission or HoL blocking.
- **Xray REALITY-Style TLS 1.3 Camouflage & Active-Probe Fallback**: Chrome 125+ `ClientHello` fingerprint (1-RTT X25519 + PSK auth), realistic 3-segment ~3–4 KB `ServerHello` flight, virtual multi-segment `17 03 03` TLS record framing, 8128-packet anti-replay window, and transparent active-probe fallback (`tls.fallback_addr`, returning real X.509 cert chains & HTTP/2 responses to scanners with 0% hot-path overhead).
- **Brutal Pacing, Adaptive FEC & Multi-Pipe Striping**: Shared host-level Brutal wire pacer across all client stripe slots with zero-delay ACK bypass, delivery-rate-aware overload self-protection, encrypted bandwidth auto-negotiation, **Zero-Compute Adaptive FEC Parity Skip (`kcp.auto_fec`, default on — skips Reed-Solomon encoding entirely when pruned to 0% while auto-restoring full 30% protection after 12s idle)**, `64 KiB`-aligned multi-pipe striping (`stripe_conns`), and **MPTCP-style opportunistic head-of-line reinjection (`ctrlOpCaps`)**.
- **Low-CPU, Low-RAM Zero-Allocation Pipeline (`0 B/op, 0 allocs/op`)**: Patched `O(1)` `parse_ack` / `O(K+N)` batched `parse_fastack` + `IKCP_FLUSH_NEW` fast send path + zero-map fixed-ring `fecDecoder`; Linux `SYS_SENDMMSG` batch TX + `PACKET_QDISC_BYPASS`; 64-bit hardware-carry IPv4/TCP checksum (`3.3×` faster); `aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305` with batched sealing, in-place AEAD decryption, and lock-free RX hot path; per-interface shared `RawLink` + `ClientMux` across multi-endpoint gateways (`-67%` RAM) with adaptive `GOMEMLIMIT`; assembly `fastcgo` (`3.17 ns/op`, 8.1× faster than CGO), pure-Go Linux `TPACKET_V3` static binary, zero-CGO Windows Npcap binary, and pure-Go macOS `/dev/bpf` + `pf` **Demo** client.
- **Native VLESS / HTTP / SOCKS5 / Clash Integration**: Single-process multi-endpoint gateway supporting per-node VLESS, local HTTP/HTTPS (`CONNECT`), SOCKS5, and TCP forward inbounds, plus `/clash.yaml`, `/merge.yaml`, and `/proxies.yaml` for OpenClash, Clash Verge Rev, and Mihomo Party.

---

## Quick Start (One-Click Deployment)

> **Download Prebuilt Releases**: Download the release archive for your platform from **GitHub Releases** (no Go toolchain required — archives include prebuilt binaries, `scripts/deploy.sh`, and `scripts/bench-bandwidth.sh`. For source builds, see [docs/architecture.md](docs/architecture.md#build-from-source)).

### 1. Deploy Server (Linux)

> **Tip**: `deploy.sh` auto-detects bundled binaries inside the extracted release directory and integrates the lightweight bandwidth sizing test (`~3 MiB` on `<=60M` small VPSes, `~43 MiB` on `>60M`). Interactive installs prompt `[y/N]` when `--bandwidth` is omitted (Enter skips with 0 test traffic and uses the safe `250 Mbps` default), or pass `--auto-bandwidth` to auto-tune immediately.

```bash
# 1) Download latest release archive (x86_64; for ARM64 use kcp-over-tcp-linux-arm64.tar.gz)
curl -fLO https://github.com/filefox/kcp-over-tcp/releases/latest/download/kcp-over-tcp-linux-amd64.tar.gz
tar -xzf kcp-over-tcp-linux-amd64.tar.gz && cd kcp-over-tcp-linux-amd64

# 2) Deploy server (auto-selects kcp-over-tcp-fastcgo; prompts [y/N] for optional bandwidth test)
sudo ./scripts/deploy.sh server --port 40443 --sni www.microsoft.com --fec 10/3

# Optional: auto-measure steady-state upload & configure optimal bandwidth_mbps / burst
sudo ./scripts/deploy.sh server --port 40443 --sni www.microsoft.com --fec 10/3 --auto-bandwidth

# Optional: zero-dependency static binary (older glibc < 2.32 / Alpine / low RAM; auto-selects kcp-over-tcp-static)
sudo ./scripts/deploy.sh server --no-cgo --port 40443 --sni www.microsoft.com --fec 10/3
```

### 2. Deploy Client / OpenClash Gateway (Linux)

After extracting the matching Linux release archive on your client or soft-router host:

```bash
# Built-in defaults: --bandwidth 250 --stripe 3 (both optional; auto-negotiated with server)
sudo ./scripts/deploy.sh client \
  --server 203.0.113.10:40443 \
  --psk "<PSK_FROM_SERVER>" \
  --sni www.microsoft.com \
  --fec 10/3 \
  --vless-port 10811 \
  --clash-port 18080

# Standalone bandwidth test / status / clean uninstall
./scripts/deploy.sh bench server --fec 10/3
sudo ./scripts/deploy.sh status
sudo ./scripts/deploy.sh uninstall
```

### 3. Deploy Client on Windows (No Linux / No Soft Router) + Clash

Download and extract `kcp-over-tcp-windows-amd64.zip` from **GitHub Releases**, double-click **`一键安装.bat`** (interactive wizard), or run PowerShell inside the extracted directory (auto-elevates via UAC while preserving parameters; supports `-Hosts` alias):

```powershell
# Interactive wizard (checks/installs Npcap, registers background task, launches Clash import)
.\install-windows.ps1

# Non-interactive multi-node install + one-click Clash Verge Rev / Mihomo Party import
.\install-windows.ps1 -ServerAddr "jp=203.0.113.10:40443,hk=203.0.113.20:40443" -PSK "<PSK_FROM_SERVER>" -SNI "www.microsoft.com" -OpenClash

# Status & logs / clean uninstall
.\install-windows.ps1 -Status
.\install-windows.ps1 -Uninstall
```

Local Clash URLs exposed automatically: `http://127.0.0.1:18080/clash.yaml` (standalone), `/merge.yaml` (override), `/proxies.yaml` (provider).

### 4. Deploy Client on macOS (Demo — Untested on Real Mac)

> **DEMO Notice**: macOS (`darwin/arm64` Apple Silicon & `darwin/amd64` Intel) support is a **Demo** build cross-compiled with pure Go (`CGO_ENABLED=0`, `/dev/bpfN` + `pf` anchor) and has **not yet been tested on physical Apple hardware**. Client mode only; requires `sudo` for raw `/dev/bpf*` access and `pfctl`.

Download and extract `kcp-over-tcp-darwin-arm64-demo.tar.gz` (Apple Silicon) or `kcp-over-tcp-darwin-amd64-demo.tar.gz` (Intel) from **GitHub Releases**, then run:

```bash
# Interactive or non-interactive LaunchDaemon install + Clash Verge Rev / Mihomo Party import
sudo ./install-macos.sh --hosts "jp=203.0.113.10:40443,hk=203.0.113.20:40443" --psk "<PSK_FROM_SERVER>" --open-clash

# Status & logs / clean uninstall (removes LaunchDaemon and flushes com.apple/kcp-over-tcp pf anchor)
sudo ./install-macos.sh status
sudo ./install-macos.sh uninstall
```

---

## Single-Thread Performance & CPU/Memory Efficiency (`v1.4.0` vs `v1.3.2` vs Direct TCP+TLS)

`v1.4.0` focuses on **weak 1–2 vCPU servers and low-RAM gateways**: replacing KCP's `O(N²)` ACK/flush scans with `O(1)` `parse_ack` + `O(K+N)` `parse_fastack_batch` + `IKCP_FLUSH_NEW`, sinking `auto_fec` into `fecEncoder` to skip unused Reed-Solomon math, moving `fecDecoder` to a fixed 8-slot ring, adding Linux `SYS_SENDMMSG` batch TX + `PACKET_QDISC_BYPASS`, pooling zero-alloc `WriteBatch` buffers, adding `aes-128-gcm` (10-round AES-NI + AES-128 HP), in-place AEAD decryption, 64-bit checksums (`3.3×` faster), and sharing one `RawLink` + `ClientMux` per interface across multi-endpoint clients (`-67%` RAM).

### Controlled `netns` A/B (`v1.4.0` vs `v1.3.2` vs Direct TCP+TLS, `1-stream`, server `GOMAXPROCS=1`)

Same `x86_64` host, TLS 1.3 camouflage, `FEC 10/3` + `auto_fec: true`, `auto_tune: true`:

| Scenario (`1-stream`, Server `1 vCPU`) | Direct TCP+TLS | `v1.3.2` (`aes-256`) | `v1.4.0` (`aes-128`) | `v1.4.0` vs `v1.3.2` |
| :--- | ---: | ---: | ---: | :---: |
| **`40ms` / `0%` loss / `1000M`** (`stripe: 3`) | `86.85 MB/s` | `70.61 MB/s` (`42.6%` CPU) | **`121.53 MB/s`** (`47.5%` CPU) | **`+72.1%` speed**, **`-35%` CPU/GB** |
| **`40ms` / `10%` loss / `600M`** (`stripe: 3`) | `0.10 MB/s` | `68.18 MB/s` (`60.7%` CPU) | **`73.13 MB/s`** (**`33.4%`** CPU) | **`+7.3%` speed**, **`-45.0%` CPU** (`usr -55.6%`) |
| **`160ms` / `15%` bidir loss / `600M`** (`stripe: 3`) | `0.01 MB/s` | `20.04 MB/s` (`31.0%` CPU) | **`24.96 MB/s`** (**`14.4%`** CPU) | **`+24.5%` speed**, **`-53.5%` CPU** (`usr -65.3%`) |
| **`180ms` / `0%` loss / `600M→1000M`** (`256 MiB`, `stripe: 1`) | `17.45 MB/s` | `29.32 MB/s` (`42.0%` CPU) | **`33.87 MB/s`** (**`10.0%`** CPU) | **`+15.5%` speed**, **`-76.2%` CPU** (`usr -86.4%`) |

### Live WAN Single-Thread (`1-stream`, 32 MiB HTTPS, 7 Production VPSes, `aes-128-gcm`)

| Anonymized Node (`1-stream`, 32 MiB) | Direct TCP+TLS | `kcp-over-tcp v1.4.0` (CF / EU) | Peak CPU / RAM vs `v1.3.2` |
| :--- | :---: | :---: | :--- |
| **US VPS A** (`1000M`, 1 vCPU, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`28.72`** / **`7.00 MB/s`** (`22×` / `407×`) | — |
| **HK VPS C** (`200M`, 2 vCPU, `stripe: 1`) | `1.30` / `0.02 MB/s` | **`17.36`** / **`5.25 MB/s`** (`13×` / `306×`) | — |
| **HK VPS A** (`1000M`, 1 vCPU, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`15.65`** / **`7.43 MB/s`** (`12×` / `432×`) | Server peak CPU **`51.9% → 35.9%`** (**`-31%`**; avg `usr 7.1%`) |
| **JP VPS B** (`1000M`, 2 vCPU, 10% loss, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`11.24`** / **`7.11 MB/s`** (`9×` / `414×`) | Server peak CPU **`79.9% → 31.9%`** (**`-60%`**; `usr -72%`, RSS `-21%`) |
| **JP VPS A** (`1000M`, 1 vCPU, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`9.82`** / **`3.45 MB/s`** (`8×` / `201×`) | — |
| **HK VPS B** (`250M`, 2 vCPU, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`8.03`** / **`3.66 MB/s`** (`6×` / `213×`) | — |
| **US VPS B** (`200M`, 1 vCPU, `static`, `stripe: 1`) | `1.30` / `0.02 MB/s` | **`6.78`** / **`6.24 MB/s`** (`5×` / `363×`) | 7-endpoint Gateway RSS **`304.4 → 100.9 MiB`** (**`-67%`**) |

Full A/B tables, `static` vs `fastcgo` numbers, micro-benchmarks, and historical `v1.3.0`/`v1.2.3` results: **[docs/benchmarks.md](docs/benchmarks.md)**.

---

## Documentation

| Document | Contents |
| :--- | :--- |
| **[Benchmarks (`v1.4.0` vs `v1.3.2` vs Direct)](docs/benchmarks.md)** | Single-thread (`1-stream`) `netns` A/B & 7-node live WAN benchmarks, CPU/RAM reduction metrics, Adaptive FEC recovery, and micro-benchmarks |
| **[Architecture & Build Guide](docs/architecture.md)** | System architecture diagram, Fake-TCP / REALITY TLS 1.3 / Brutal / Adaptive FEC protocol deep-dive, and source compilation instructions |
| **[Bandwidth Sizing & Tuning](docs/bandwidth-tuning.md)** | `kcp.bandwidth_mbps` sizing formula, `scripts/bench-bandwidth.sh` (`server` / `probe` / `sweep`), and 20M–50M metered/lossy VPS tuning |
| **[Clash Integration & Firewall](docs/clash-and-firewall.md)** | OpenClash / Mihomo `proxy-providers` & `dialer-proxy` setup, Windows Clash URLs, and Linux/Windows `RST` suppression firewall rules |

## Configuration Examples

- [configs/server.example.yaml](configs/server.example.yaml) — Linux server (TLS 1.3 SNI allowlist, REALITY fallback, Brutal & `auto_fec`)
- [configs/client.example.yaml](configs/client.example.yaml) — Single-endpoint SOCKS5 client
- [configs/client.clash-multi.example.yaml](configs/client.clash-multi.example.yaml) — Multi-endpoint VLESS gateway + OpenClash `proxy-providers`
- [configs/client.windows-clash.example.yaml](configs/client.windows-clash.example.yaml) — Windows desktop multi-endpoint VLESS + Clash Verge Rev / Mihomo Party
- [configs/client.macos-clash.example.yaml](configs/client.macos-clash.example.yaml) — macOS desktop (**Demo**, untested on real Mac) multi-endpoint VLESS + Clash Verge Rev / Mihomo Party

## License

Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE).
