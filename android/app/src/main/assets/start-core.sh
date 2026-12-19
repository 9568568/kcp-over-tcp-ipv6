#!/system/bin/sh
# kcp-over-tcp 外部 core 启动脚本：在已授权 root 的 Termux / root shell 里运行。
# 用法: sh start-core.sh [start|stop|status|log]
# 前置: 同目录有 kcp-core 与 client.yaml（App 点「导出」生成，或手动拷贝；
#       client.yaml 里 psk 填与服务端一致的值，socks5 listen 127.0.0.1:11080）。
# core 带 --auto-firewall，自动下发 iptables RST 抑制规则（安卓走 iptables 后端），
# 停止 core 时规则由 core 自行清理；异常残留可手动查 iptables -S | grep -i rst。
DIR=$(cd "$(dirname "$0")" && pwd)
CORE="$DIR/kcp-core"
CFG="$DIR/client.yaml"
LOG="$DIR/core.log"
PIDF="$DIR/core.pid"
[ -x "$CORE" ] || CORE=/data/local/tmp/kcp-core
[ -f "$CFG" ] || CFG=/data/local/tmp/client.yaml

need_root() {
  if [ "$(id -u)" != "0" ]; then
    echo "需要 root：先在 Termux 里执行 su 再跑本脚本"
    exit 1
  fi
}
alive() { [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; }

case "${1:-start}" in
  start)
    need_root
    [ -f "$CORE" ] || { echo "找不到 core: $CORE（先在 App 里点导出，或把 kcp-core 拷到本目录）"; exit 1; }
    [ -f "$CFG" ] || { echo "找不到配置: $CFG"; exit 1; }
    grep -q CHANGE_ME "$CFG" && { echo "client.yaml 里 PSK 还是 CHANGE_ME，先填真实 PSK"; exit 1; }
    chmod 755 "$CORE"; chmod 600 "$CFG"
    if alive; then echo "core 已在运行 pid=$(cat "$PIDF")"; exit 0; fi
    pkill -f 'kcp-core client' 2>/dev/null; sleep 1
    nohup "$CORE" client --auto-firewall -c "$CFG" >> "$LOG" 2>&1 &
    echo $! > "$PIDF"
    sleep 3
    if alive; then
      echo "core 已启动 pid=$(cat "$PIDF")，SOCKS5 应在 127.0.0.1:11080"
      echo "日志尾部:"; tail -n 15 "$LOG"
      echo "下一步: 回 App 勾选「外部 core 模式」点启动。"
      echo "单独测出口（Termux 有 curl 时）: curl -x socks5h://127.0.0.1:11080 https://ipinfo.io/ip"
    else
      echo "core 启动失败，日志尾部:"; tail -n 30 "$LOG"; exit 1
    fi
    ;;
  stop)
    need_root
    if alive; then kill "$(cat "$PIDF")" 2>/dev/null; fi
    pkill -f 'kcp-core client' 2>/dev/null
    rm -f "$PIDF"; echo "core 已停止（iptables RST 规则由 core 清理）"
    ;;
  status)
    if alive; then echo "运行中 pid=$(cat "$PIDF")"; else echo "未运行"; fi
    tail -n 15 "$LOG" 2>/dev/null
    ;;
  log) tail -n 50 "$LOG" ;;
  *) echo "用法: sh start-core.sh [start|stop|status|log]"; exit 1 ;;
esac
