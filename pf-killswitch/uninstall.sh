#!/bin/bash
set -euo pipefail

ANCHOR_NAME="com.claude.killswitch"
ANCHOR_DST="/etc/pf.anchors/$ANCHOR_NAME"
PF_CONF="/etc/pf.conf"
PLIST_DST="/Library/LaunchDaemons/com.claude.pf-killswitch.plist"

if [[ $EUID -ne 0 ]]; then
  echo "请使用 sudo 运行此脚本：sudo bash \"$0\""
  exit 1
fi

echo "1. 卸载开机自启 LaunchDaemon..."
launchctl bootout system "$PLIST_DST" 2>/dev/null || true
rm -f "$PLIST_DST"

echo "2. 恢复 $PF_CONF 并删除锚点..."
if [[ -f "${PF_CONF}.bak-before-claude-killswitch" ]]; then
  cp "${PF_CONF}.bak-before-claude-killswitch" "$PF_CONF"
else
  sed -i '' "/# Claude \/ Anthropic 防直连泄漏熔断/d; /anchor \"$ANCHOR_NAME\"/d; /load anchor \"$ANCHOR_NAME\"/d" "$PF_CONF"
fi
rm -f "$ANCHOR_DST"

echo "3. 重新加载默认规则..."
pfctl -f "$PF_CONF"

echo "✅ 已完整卸载并恢复原状。"
