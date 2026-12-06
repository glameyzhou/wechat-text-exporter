#!/bin/bash
cd "$(dirname "$0")" || exit 1
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$PATH"

if command -v uv >/dev/null 2>&1; then
  exec uv run python app.py ui
elif command -v python3 >/dev/null 2>&1; then
  exec python3 app.py ui
else
  echo "未检测到 Python 3，请先安装 Python 3.9+ 或 uv。"
  read -r -p "按回车键退出..."
  exit 1
fi
