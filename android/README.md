# kcp-over-tcp 安卓 root 版客户端

基于 [9568568/kcp-over-tcp-ipv6](https://github.com/9568568/kcp-over-tcp-ipv6)（上游 filefox/kcp-over-tcp v1.4.0，AGPL v3）的真 FakeTCP 安卓客户端。**必须 root**：AF_PACKET 原始发包、iptables 抑制内核 RST 都要 root 权限，非 root 做不到（见可行性分析）。

## 当前状态（2026-12-20，v0.1.4）

- v0.1.4：实机日志发现终点变成 IPv6（server=2602:f3f2:...、local 为 wlan0 IPv6、BPF ip6）且 core 约 6–12 秒重启循环。修复：地址族严格跟随 server 字面量——App 校验只收 IP 字面量（IPv6 须方括号）、local_ip 手填族必须与 server 一致、预设 Spinner 首次回调不再覆盖已保存服务器；core netenv 的 `ip route get`/`ip neigh` 按族显式 `-4`/`-6`，src/via 族不符（NAT64/CLAT 合成）直接报错不静默换族；core 启动日志加 family=。重启循环：App 加启动重入 guard、启动前清残留 core（防 SOCKS5 端口冲突退出并清防火墙）、monitor 先判 core 进程死活（活着不盲目 kill、亮日志尾部，退出报退出码）、重拉退避 10s→120s 且限 5 次、启动失败状态不再被 stopAll 覆盖。状态区显示终点地址族与 local IP。

- v0.1.3：实机（Redmi marble/Android 13）确认 su 已授权可用；core 修 Android 适配——firewall 把 android 当 linux 走 iptables（此前报 unsupported os "android"）、netenv 在 /proc/net/route 无默认路由时改用 `ip route get`/`ip neigh` 自动发现（IPv4+IPv6，含 wlan0/rmnet 解析测试）、firewall 失败降级为 WARNING 继续运行并明说 RST 抑制未生效；诊断页判读改为任一 su exit=0 且 uid=0 即 root 可用。App 内 su 为主路径，外部 core 模式保留。
- v0.1.2：su 诊断页 + 外部 core 模式（Termux 拉 core）+ 导出 core/配置/start-core.sh。

- ✅ APK 已构建：`kcp-faketcp-debug.apk` 9.6MB，debug 签名，包名 eu.oonn.kcptcp。v0.1.1 修复 Magisk su 验证：绝对路径探测 su（/sbin/su 等）、15 秒超时等授权弹窗、失败显示退出码与原始输出、点启动先验 root 再走 VPN、core 失败日志尾部直接显示；清单补 foregroundServiceType=specialUse。
- Magisk 注意：在「超级用户」列表给本 App 授权，不要把本 App 勾进 DenyList（排除列表），否则 su 被隐藏/拒绝。
- ⏳ 实机验证待用户反馈（WiFi 先测 acck，再测移动数据 rmnet 形态）。

- ✅ Core 交叉编译成功：`GOOS=android GOARCH=arm64 CGO_ENABLED=0`，strip 后 9.2MB，`core/kcp-over-tcp-android-arm64`（SHA256 见汇报）。Go 的 android 目标满足 linux build tag，rawlink/firewall 代码直接编入。
- ⏳ 实机探针待跑：`probe/probe.sh`，确认 rmnet 接口类型、路由/ARP、iptables 可用性、SELinux 状态。
- ⏳ APK 壳待建：本机无 Android SDK/NDK/Gradle，下载约 0.5–1GB（cmdline-tools + platform + build-tools + NDK + Gradle），等确认后下载构建。
- tun2socks 选型：heiher/hev-socks5-tunnel（MIT，维护活跃，有预编译 Android AAR，SocksTun/v2rayNG 同款），VpnService TUN fd 转本地 SOCKS5。

## 关键不确定点

1. **rmnet 接口形态**：移动数据接口多为 ARPHRD_RAWIP（type=530），无以太头、无网关 MAC。现有帧构造假设以太帧（14B 头+网关 MAC）。若探针确认 raw-IP，需给 rawlink/packet 加 raw-IP 模式：帧偏移 0、BPF 偏移平移、gateway_mac 用 dummy。WiFi（wlan0，以太形态）大概率可直接用现有代码。
2. **策略路由**：安卓 /proc/net/route 只有 main 表，实际走 fwmark 策略路由；自动发现可能选错接口，配置里手动指定 interface/local_ip 更稳。
3. **RST 抑制**：安卓一般有 iptables（无 nft），core 的 --auto-firewall 需确认走 iptables 后端且规则在安卓 netd 下不被冲掉。
4. **SELinux**：root shell（su）上下文通常可发 AF_PACKET；App 内 su 拉起 core 同理，需实机验证。
5. **IPv6**：移动网络 IPv6 可用性、rmnet v6 地址与邻居发现，实机为准；先通 acck IPv4 再攻 18519 IPv6。

## 实机试跑（探针+core 直跑，不等 APK）

```sh
# 电脑上推送（或用文件管理器拷到手机再 su 操作）
adb push core/kcp-over-tcp-android-arm64 /data/local/tmp/kcp-over-tcp
adb push probe/probe.sh /data/local/tmp/probe.sh
adb shell
su
chmod +x /data/local/tmp/kcp-over-tcp
sh /data/local/tmp/probe.sh   # 输出发回
# 填好 configs/client-acck.example.yaml 的 PSK 后：
/data/local/tmp/kcp-over-tcp client --auto-firewall -c /data/local/tmp/client-acck.yaml
# 另开 shell 测 SOCKS5：
curl -x socks5h://127.0.0.1:11080 https://ipinfo.io/ip
```

## APK 壳设计（待 SDK）

Kotlin 单 Activity：服务器选择（acck/18519）、PSK 输入、启停按钮、状态/日志区；VpnService 建 TUN（MTU 1500、DNS、排除自身包名防回环），hev-socks5-tunnel AAR 接 TUN fd → 127.0.0.1:11080；core 二进制打包进 assets，首次运行解压到 filesDir，su 拉起并下发/清理 iptables 规则；debug 签名自用，adb install 或直接装 APK。

## 限制

- 仅 root、仅 arm64；移动/WiFi 切换需重启隧道（接口变化）。
- PSK 只存手机本地配置，不进仓库。
- 是否推 GitHub 等用户定。

## APK 壳（2026-12-19 已构建，未实机测试）

- `kcp-faketcp-debug.apk`（9.6MB，debug 签名，arm64，minSdk 26/targetSdk 34）：Java 单 Activity + VpnService，
  hev-socks5-tunnel 2.21.0 预编译 AAR（MIT）做 tun2socks，core 打包在 assets/kcp-core，启动时释放到私有目录、
  su 拉起（`--auto-firewall` 下发 iptables RST 抑制），TUN 双栈路由、排除自身包名防回环，
  core 掉线自动重连（SOCKS5 端口探活），配置界面含 acck/18519 预设、PSK、SNI、interface/local_ip/gateway_mac 手填、状态与 core 日志。
- 构建不用 Gradle（内存紧）：`build-apk.sh` 手动 aapt2+javac(JDK17)+d8+zipalign+apksigner，限堆 512m。
  工具链：Android cmdline-tools 11076708、platform android-34、build-tools 34.0.0、platform-tools（Google 官方 dl.google.com），
  Temurin JDK 17.0.21.1+2（JDK25 与旧 d8 不兼容）。
- 安装：把 APK 传到手机直接点装（允许未知来源），或 `adb install kcp-faketcp-debug.apk`。
  首次启动授予 VPN 权限和 root 权限，填 PSK 后启动；先 WiFi 测 acck，再测移动数据。
- 未实测项：实机安装/启动、su 拉 core、iptables 规则、rmnet raw-IP 形态（探针输出待回，界面已预留 interface 手填）、
  IPv6 直连 18519、移动/WiFi 切换。PSK 只存手机本地 SharedPreferences，不进仓库。

## v0.1.2（2026-12-20）：su 被隐藏的诊断+外部 core 绕行

实机反馈：Magisk 超级用户列表看不到本 App、裸 su error=13 Permission denied——请求根本没到 Magisk，
su 对本 App 被隐藏（DenyList 强制执行 / Shamiko 白名单模式 / Zygisk 隐藏 / 双开空间等均可造成）。
本版三件套：

1. **su 诊断按钮**：逐个候选 su 路径（/sbin/su、/system/bin/su、/system/xbin/su、/debug_ramdisk/su、
   /data/adb/magisk/su、KernelSU/APatch 路径、裸 su）显示 exists/canExecute/length 与 exec 原始异常，
   外加 PATH、App uid、SELinux enforce、Android 版本与指纹，截图即可定位。
2. **外部 core 模式（绕行主方案）**：勾选「core 由外部 root 启动」后 App 不调 su、不验 root，
   只探活 SOCKS5 127.0.0.1:11080 并建 TUN+hev tun2socks；停止时不杀外部 core。
   探活不通会明确提示先在 Termux 启动 core。
3. **导出+一键脚本**：填好服务器/PSK 点「导出 core+配置+start-core.sh」，文件落到
   `/sdcard/Android/data/eu.oonn.kcptcp/files/`（client.yaml 含 PSK 明文，别外发）。
   Termux（已授权 root）里：
   ```sh
   su
   sh /sdcard/Android/data/eu.oonn.kcptcp/files/start-core.sh start   # stop/status/log 同理
   ```
   脚本查 root、校验 PSK 非占位、后台拉 core（--auto-firewall 自动下发 iptables RST 抑制规则）、
   写 pidfile、打印日志尾部。core 起来后回 App 勾外部模式点启动，先 WiFi 测 acck 再测移动数据。

### 长期方案评估：Magisk 模块（service.d 拉 core）

- 形态：模块 zip 内含 core+client.yaml+service.sh，Magisk 以 root 在开机后（late_start service.d）
  拉起 core，App 只做 VPN 控制（即外部 core 模式常驻化），彻底绕开 App 调 su 被隐藏问题。
- 优点：开机自启、不用每次开 Termux、权限上下文最干净（magiskd 直接拉，SELinux 友好）。
- 代价：配置改动要改模块目录文件或 App 导出后覆盖；core 常驻耗电/流量需开关（可用模块 disable 标记或 App 写标志文件控制 service.sh 启停）；模块更新要重刷 zip。
- 结论：先用外部模式+Termux 测通隧道（尤其 rmnet raw-IP 形态），测通后再做模块 zip，不提前投入。

## 从源码构建（仓库版说明，2026-12-20 同步）

本目录只含文本源码；以下二进制不随仓库分发，构建前自行准备：

1. **core 二进制**：在仓库根目录交叉编译
   `GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build -o android/app/src/main/assets/kcp-core ./cmd/kcp-over-tcp`
   （build-apk.sh 期望 core 在 assets/kcp-core）。
2. **hev-socks5-tunnel AAR**：heiher/hev-socks5-tunnel 2.21.0 预编译 AAR（MIT 许可），
   从上游 https://github.com/heiher/hev-socks5-tunnel 的 Release 下载，
   放到 `android/app/libs/hev-socks5-tunnel.aar`
   （本机所用副本 SHA256 `1bbdf035cf1185bcff63a3c8396b4949cff8cf385023d3f4d16dff786902ad34`）。
3. **工具链**：Android cmdline-tools + platform android-34 + build-tools 34.0.0（Google 官方），
   Temurin JDK 17；构建走 `build-apk.sh`（手动 aapt2+javac+d8+zipalign+apksigner，不用 Gradle），
   签名 keystore 自行生成 debug 密钥（仓库不含任何签名文件）。
4. APK 成品、core 二进制、AAR/.so、keystore 均不进仓库；PSK 只存手机本地，不进仓库。
