#!/bin/bash
# macOS 微信首次安全取密交互向导（基于 wechat-chatlog-decrypt-export / chatlog-keeper 私有调试副本方案）
# 特点：不修改 /Applications/WeChat.app、不关闭 SIP、无需 sudo、无需重新扫码登录。

set -u
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SOURCE_DIR="${1:-}"
CIPHER_VER="${2:-auto}"

export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/go/bin:$HOME/.local/bin:$PATH"

if command -v uv >/dev/null 2>&1; then
  PY_RUN=(uv run python)
else
  PY_RUN=(python3)
fi

clear
echo "================================================================"
echo "     微信聊天记录导出助手 · macOS 安全取密向导（WeChat 4.x）"
echo "================================================================"
echo "原理：使用 chatlog-keeper 构建隔离的私有调试副本捕获主密钥，"
echo "      不改动 /Applications/WeChat.app，无需 sudo，无需重新扫码。"
echo ""

cd "$PROJECT_DIR" || exit 1

"${PY_RUN[@]}" -c "
import sys
from pathlib import Path
from wx_exporter.mac_key_extractor import check_macos_wechat_env

info = check_macos_wechat_env(Path(sys.argv[1]), sys.argv[2])
print('【本机环境自检】')
print('  · 微信版本：', info.get('version') or '未检测到', f\"(build {info.get('build') or '-'})\" )
print('  · clang 编译工具：', '就绪' if info.get('clang_ok') else '缺失 (请运行 xcode-select --install)')
print('  · 签名 Entitlement 安全校验：', '通过' if info.get('entitlements_ok') else '不通过')
if info.get('entitlement_problems'):
    for p in info['entitlement_problems']:
        print('    -', p)
print('  · 已有缓存密钥：', '是' if info.get('cached_key_found') else '否')
print('  · 结论：', info.get('summary'))
" "$PROJECT_DIR" "$SOURCE_DIR"

echo ""
if [ -n "$SOURCE_DIR" ]; then
  echo "准备开始自动提取密钥（若微信正在运行会临时退出，保留登录态）。"
  echo "按回车键开始自动取密；若已有 64 位密钥或 all_keys.json，请直接粘贴后回车："
  read -r MANUAL_OR_ENTER
else
  echo "未指定微信数据目录，请粘贴 64 位密钥或拖入 all_keys.json 后回车（留空退出）："
  read -r MANUAL_OR_ENTER
fi

MANUAL_OR_ENTER="${MANUAL_OR_ENTER//\'/}"
MANUAL_OR_ENTER="$(echo "$MANUAL_OR_ENTER" | xargs)"

if [ -n "$MANUAL_OR_ENTER" ]; then
  "${PY_RUN[@]}" -c "
import sys
from pathlib import Path
from wx_exporter.key_store import save_key_for_dir
save_key_for_dir(Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4])
print('✅ 已保存手动导入的密钥！')
" "$PROJECT_DIR" "$SOURCE_DIR" "$MANUAL_OR_ENTER" "$CIPHER_VER"
else
  if [ -n "$SOURCE_DIR" ]; then
    "${PY_RUN[@]}" -c "
import sys
from pathlib import Path
from wx_exporter.mac_key_extractor import extract_macos_wechat_key
from wx_exporter.key_store import save_key_for_dir

res = extract_macos_wechat_key(
    source_dir=sys.argv[2],
    project_root=Path(sys.argv[1]),
    quit_wechat=True,
    progress_cb=lambda msg: print('==>', msg, flush=True),
)
save_key_for_dir(Path(sys.argv[1]), sys.argv[2], res['hex_key'], res.get('cipher_version', '4'))
print('✅ 密钥提取并验真成功！方法：', res.get('method'))
" "$PROJECT_DIR" "$SOURCE_DIR"
  else
    echo "已退出向导。"
    exit 0
  fi
fi

echo ""
echo "================================================================"
echo "🎉 完成！请切回浏览器，点击「⚡ 一键自动解锁并读取」"
echo "================================================================"
echo "按回车键关闭此窗口..."
read -r
