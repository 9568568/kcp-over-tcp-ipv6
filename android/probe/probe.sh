#!/system/bin/sh
# kcp-over-tcp 安卓 root 实机探针：在 root shell 里运行 sh probe.sh，把输出发回
# 只读检查，不改任何配置（iptables -L 只列规则）
echo "=== id / uname ==="; id; uname -a; getprop ro.build.version.release; getprop ro.product.model
echo "=== ip link ==="; ip link show 2>/dev/null || cat /proc/net/dev
echo "=== ip addr ==="; ip addr show 2>/dev/null
echo "=== ip route ==="; ip route show table all 2>/dev/null | head -40
echo "=== ip -6 route ==="; ip -6 route show table all 2>/dev/null | head -40
echo "=== /proc/net/route ==="; cat /proc/net/route
echo "=== /proc/net/arp ==="; cat /proc/net/arp
echo "=== ip neigh ==="; ip neigh show 2>/dev/null
echo "=== 接口类型(1=ethernet 530=rawip 772=loopback) ==="
for d in /sys/class/net/*; do echo "$d type=$(cat $d/type 2>/dev/null) addr=$(cat $d/address 2>/dev/null) mtu=$(cat $d/mtu 2>/dev/null)"; done
echo "=== iptables/nft 可用性 ==="; which iptables ip6tables nft; iptables -L -n 2>&1 | head -5
echo "=== SELinux ==="; getenforce 2>/dev/null
echo "=== core 二进制能否运行 ==="; ls -l /data/local/tmp/kcp-over-tcp 2>/dev/null && /data/local/tmp/kcp-over-tcp 2>&1 | head -5
echo "=== done ==="
