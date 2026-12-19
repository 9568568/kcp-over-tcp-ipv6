# IPv6 最小版改造说明（Linux 双端）

基于 filefox/kcp-over-tcp v1.4.0（AGPL）只读副本改造。目标：Linux 服务端与客户端
均可走 IPv6 原始以太帧；IPv4 路径行为不变。REALITY 式握手/KCP/FEC/crypto 零改动。

## 设计分支点

统一用 `netip.Addr` 承载地址（替代全栈 `[4]byte`），在每一层按 `Is4()/Is6()` 分支：

- `internal/packet/frame.go`：`HeaderTemplate` 按地址族构建 54B（IPv4）或 74B
  （IPv6，EtherType 0x86DD、40B 定长头、无头校验和/ID、payload length 字段）头；
  暴露 `HeaderLen()` / `MaxPayload()`（1460 / 1440）/ `MaxPlaintext(tls)`
  （1435·1431 / 1415·1411）；SYN/SYN-ACK 的 MSS 选项按族 patch（1460 / 1440）。
  `parseFrameInternal` 按 EtherType 分支解析，`ParsedFrame.SrcIP/DstIP` 为
  `netip.Addr`。IPv6 扩展头（Next Header ≠ TCP）一律按非 TCP 拒绝。
- `internal/packet/checksum.go`：`PseudoHeaderSum(netip.Addr, netip.Addr, proto)`
  双栈；IPv6 伪首部 128 位地址和 + next header，长度仍由 `TCPChecksum` 加段长。
- `internal/config/config.go`：新增 `ParseHostPort`（接受 `[IPv6]:port` 与
  `IPv4:port`，拒绝主机名与 zone，4-in-6 unmap）；`ParseIPv4HostPort` 保留为
  兼容包装。`local_ip` 接受双栈且必须与 server/listen 同族。KCP MTU 上限按族：
  IPv6 为 1415（`MaxPlaintextMTU6`，比 IPv4 少 20），TLS/FEC 开销在其上再扣。
- `internal/rawlink/rawlink.go`：`NetEnv` / `RemotePeer` / `FilterSpec` 地址改
  `netip.Addr`；pcap 过滤串双栈（IPv6 加 `ip6 and` 前缀）。
- `internal/rawlink/bpfprog.go`：新增 `buildFlowBPF6` cBPF 程序——EtherType
  0x86DD、Next Header 偏移 20 == TCP、地址四字比较（src 偏移 22、dst 偏移 38）、
  TCP 端口固定偏移 54/56；多 peer 上限 20（每 peer 10 条指令，保 jump offset
  在 uint8 内），超限回落为 localIP+TCP 匹配（与 IPv4 版同策略）。
- `internal/rawlink/netenv_linux.go`：IPv6 不做路由/ND 自动发现，靠手动
  override——客户端必须同时给 `interface` + `local_ip`（IPv6）+ `gateway_mac`，
  缺哪项报错点名；服务端给 `local_ip`（IPv6）即可，`interface` 缺省时按地址
  扫描网卡，`gateway_mac` 可选存入。IPv4 仍走原 /proc/net/route + ARP 发现。
- `internal/faketcp/`：`PeerKey` / `PeerAddr` / `ClientConfig.ServerIP` 改
  `netip.Addr`（`PeerAddr.String()` 对 IPv6 带方括号）；所有 payload 写入偏移
  由写死的 `packet.FixedHeaderLen` 改为 `tpl.HeaderLen()`（client/server/batch/
  fallback 共 6 处）；明文上限取 `min(cipher 上限, tpl.MaxPlaintext(tls))`。
  服务端回包 dst MAC 仍取入帧 SrcMAC（即网关 MAC），客户端 dst MAC 取配置的
  `gateway_mac`，与目标部署一致。
- `internal/firewall/rules.go`：客户端 nft 规则按族用 `ip`/`ip6` saddr/daddr；
  iptables 路径 IPv6 换 `ip6tables`（含服务端：`main` 现在把 listen IP 传给
  规则渲染以选族）；nft inet 表服务端按端口匹配天然双栈。
- `cmd/kcp-over-tcp/main.go`：改用 `ParseHostPort`；服务端把 `gateway_mac`
  配置传给 `DiscoverNetEnv`（原先传空串）。

Windows/macOS 文件（`netenv_windows.go`、`netenv_darwin.go`、`wpcap_windows.go`、
`bpf_darwin.go` 等）未动、未删；因共享类型改为 `netip.Addr`，这两个平台的构建
预期会失败，本版只保证 `GOOS=linux`。`netenv_other.go` 同理。

## 配置示例（目标部署）

服务端（18519，eth0）：

```yaml
mode: server
psk: <...>
listen_addr: "[2a02:180:6:1::348c]:40443"
interface: eth0
local_ip: "2a02:180:6:1::348c"
gateway_mac: "fe:00:ba:75:46:d8"
kcp:
  mtu: 1350   # 默认值即可；IPv6 上限 1415
```

客户端（x86a，公网 IPv6）：

```yaml
mode: client
psk: <...>
server_addr: "[2a02:180:6:1::348c]:40443"
interface: <出口网卡>
local_ip: "<本机公网 IPv6>"
gateway_mac: "<网关 MAC>"
```

## 已知限制

- 无 IPv6 扩展头支持：发送不产生、接收拒绝（Next Header 必须直达 TCP），
  因此也不支持 IPv6 分片；路径 MTU 按 1500 假设，MSS 1440、KCP MTU 上限 1415。
  若路径实际 MTU < 1500（如隧道套隧道），需手动调小 `kcp.mtu`。
- IPv6 无自动发现：客户端三项 override 缺一不可；网关 MAC 变化（如网关
  更换）需改配置。`GatewayIP` 在 IPv6 路径为空（只用 MAC）。
- 一条连接/一个 mux 组内地址族必须一致；多 endpoint 混 v4/v6 时按 local IP
  分组，各走各的族（local_ip 须与各自 server 同族，配置校验会拦）。
- TLS 伪装 ClientHello 仍是单段发送：三种指纹实测 ≤1440 可装入 IPv6 段
  （测试已把上限断言收紧到 1440）；超长 SNI 可能顶破，与 IPv4 时同类限制。
- firewall 的 pf（macOS）/netsh（Windows）规则串未做 IPv6 适配验证；
  Linux nftables/iptables 已覆盖并有测试。
- 未在真实双机 IPv6 路径上验证（本机无 CAP_NET_RAW，AF_PACKET 打不开）；
  验证范围为单元/集成测试（mock 双端 v6 握手+数据）与配置校验/规则渲染。

## 测试

- 改后全量 `go test -count=1 -timeout 200s ./...`：14 包通过；3 包失败且
  与未改上游副本在本机逐项一致，属本机环境既存问题（UDP 回环不通），非改造
  回归——`cmd` 的 TestEndToEndSOCKS5OverFakeTCPKCP（UDP 超时）与
  TestEndToEndVLESSOverFakeTCPKCPTLS（150s EOF）、`internal/socks5` 的
  TestSOCKS5UDPAssociate（UDP 超时）、`internal/vless` 挂起至超时。已在
  pristine 副本上串行复跑这三处，失败签名与耗时一致。
- 新增 v6 测试文件：
  `internal/packet/frame_ipv6_test.go`、`internal/config/config_ipv6_test.go`、
  `internal/rawlink/bpf_ipv6_test.go`、`internal/faketcp/faketcp_ipv6_test.go`、
  `internal/firewall/rules_ipv6_test.go`。
- `config_test.go` 原「ipv6 server addr 应报错」用例已改为「hostname server
  addr 应报错」（IPv6 现在合法，主机名仍拒绝），IPv6 合法性由新测试覆盖。
- 现有测试仅做类型机械更新（`[4]byte{...}` → `netip.AddrFrom4(...)` 等），
  断言不变；`tls_camouflage_test.go` 的 ClientHello 段长断言 1460→1440。
