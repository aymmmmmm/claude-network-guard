#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ANCHOR_NAME="com.claude.killswitch"
ANCHOR_SRC="$SCRIPT_DIR/$ANCHOR_NAME"
ANCHOR_DST="/etc/pf.anchors/$ANCHOR_NAME"
PF_CONF="/etc/pf.conf"
PLIST_DST="/Library/LaunchDaemons/com.claude.pf-killswitch.plist"

if [[ $EUID -ne 0 ]]; then
  echo "请使用 sudo 运行此脚本：sudo bash \"$0\""
  exit 1
fi

echo "1. 校验规则语法..."
pfctl -nf "$ANCHOR_SRC"

echo "2. 安装锚点规则到 $ANCHOR_DST ..."
install -m 644 -o root -g wheel "$ANCHOR_SRC" "$ANCHOR_DST"

echo "3. 挂载锚点到 ${PF_CONF}（首次安装自动备份）..."
if [[ ! -f "${PF_CONF}.bak-before-claude-killswitch" ]]; then
  cp "$PF_CONF" "${PF_CONF}.bak-before-claude-killswitch"
fi

if ! grep -q "anchor \"$ANCHOR_NAME\"" "$PF_CONF"; then
  cat >> "$PF_CONF" <<EOF

# Claude / Anthropic 防直连泄漏熔断
anchor "$ANCHOR_NAME"
load anchor "$ANCHOR_NAME" from "$ANCHOR_DST"
EOF
fi

echo "4. 校验完整 $PF_CONF 语法并加载启用..."
pfctl -nf "$PF_CONF"
pfctl -f "$PF_CONF"
pfctl -e 2>/dev/null || true

echo "5. 配置开机自动启用 pf（LaunchDaemon）..."
cat > "$PLIST_DST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.claude.pf-killswitch</string>
  <key>ProgramArguments</key>
  <array>
    <string>/sbin/pfctl</string>
    <string>-ef</string>
    <string>/etc/pf.conf</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
EOF
chmod 644 "$PLIST_DST"
chown root:wheel "$PLIST_DST"
launchctl bootout system "$PLIST_DST" 2>/dev/null || true
launchctl bootstrap system "$PLIST_DST"

echo ""
echo "✅ 安装完成！当前已生效的 Claude 防直连规则："
pfctl -a "$ANCHOR_NAME" -sr
echo ""
echo "当前 pf 状态："
pfctl -s info | head -n 3
