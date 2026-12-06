#!/usr/bin/env python3
"""
跨平台独立可执行程序打包脚本（基于 PyInstaller）。
打包后，未安装 Python 的 Windows / macOS 用户均可直接双击运行。

Windows 推荐（在 Windows 机器或 windows-latest CI 中执行）：
  pip install pyinstaller pycryptodome zstandard pilk
  python build_app.py
"""

from __future__ import annotations

import argparse
import importlib.util
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parent

WIN_README_TEXT = """微信聊天记录导出工具（Windows 免安装绿色版）

使用步骤：
1. 先在电脑上登录并保持 Windows 版微信处于在线状态；
2. 双击运行 WeChatTextExporter.exe；
3. 工具会自动启动本地网页界面（默认 127.0.0.1:8765，若端口被占用会自动顺延）；
4. 如需自动提取微信数据库密钥，请在页面点击「一键安全取密」；
   - 若提示权限不足，可尝试右键 WeChatTextExporter.exe 选择「以管理员身份运行」；
5. 全程纯离线本地运行，不连接任何外部网络。导出结果与解密缓存存放在：
   %APPDATA%\\WeChatTextExporter\\
6. 若 Windows Defender / SmartScreen 弹出「已保护你的电脑」，点击「更多信息」->「仍要运行」即可。
"""


def _has_module(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ModuleNotFoundError, ValueError):
        return False


def _inspect_bundle_env(system: str) -> Tuple[List[str], List[str]]:
    """检查当前打包环境中已安装的可选解密/转码库与缺失提醒。"""
    hidden_imports: List[str] = []
    warnings: List[str] = []

    if _has_module("Crypto.Cipher.AES"):
        hidden_imports.append("Crypto.Cipher.AES")
    elif _has_module("Cryptodome.Cipher.AES"):
        hidden_imports.append("Cryptodome.Cipher.AES")
    elif system == "Windows":
        warnings.append("未安装 pycryptodome：纯净 Windows 无内置 OpenSSL，建议先 pip install pycryptodome")

    if _has_module("compression.zstd"):
        hidden_imports.append("compression.zstd")
    elif _has_module("zstandard"):
        hidden_imports.append("zstandard")
    elif system == "Windows":
        warnings.append("未安装 zstandard 且非 Python 3.14+：新版微信 4.x 压缩消息需要 pip install zstandard")

    if _has_module("pilk"):
        hidden_imports.append("pilk")
    elif not ((ROOT / "bin" / ("silk_decoder.exe" if system == "Windows" else "silk_decoder")).is_file()):
        warnings.append("未检测到 pilk 或 bin/silk_decoder：语音消息播放需要 pip install pilk（或放入 bin/silk_decoder）")

    return hidden_imports, warnings


def build_package(mode: str = "auto", make_zip: bool = True) -> int:
    if shutil.which("pyinstaller") is None and not _has_module("PyInstaller"):
        print("未检测到 pyinstaller，请先执行：pip install pyinstaller")
        return 1

    system = platform.system()
    resolved_mode = mode
    if resolved_mode == "auto":
        resolved_mode = "onedir" if system == "Windows" else "windowed"

    sep = ";" if system == "Windows" else ":"
    static_arg = f"{ROOT / 'wx_exporter' / 'static'}{sep}wx_exporter/static"

    pyinstaller_cmd = [sys.executable, "-m", "PyInstaller"] if _has_module("PyInstaller") else ["pyinstaller"]
    cmd = pyinstaller_cmd + [
        "--noconfirm",
        "--clean",
        "--name",
        "WeChatTextExporter",
        "--add-data",
        static_arg,
    ]

    hidden_imports, warnings = _inspect_bundle_env(system)
    for mod in hidden_imports:
        cmd.extend(["--hidden-import", mod])

    # 若 bin/ 下存在预编译工具（如 silk_decoder.exe / ffmpeg.exe），自动一并打包
    bin_dir = ROOT / "bin"
    if bin_dir.is_dir():
        for exe in sorted(bin_dir.iterdir()):
            if exe.is_file() and not exe.name.startswith("."):
                cmd.extend(["--add-binary", f"{exe}{sep}bin"])

    if resolved_mode == "onefile":
        cmd.append("--onefile")
    elif resolved_mode == "onedir":
        cmd.append("--onedir")
    elif resolved_mode == "windowed":
        cmd.append("--windowed")

    if warnings:
        print("打包前环境提示：")
        for w in warnings:
            print(f"  - {w}")

    cmd.append(str(ROOT / "app.py"))
    print("执行打包命令：", " ".join(cmd))
    res = subprocess.run(cmd, cwd=str(ROOT), check=False)
    if res.returncode != 0:
        return res.returncode

    dist_dir = ROOT / "dist"
    print(f"\n打包完成！产物位于：{dist_dir}")
    if system == "Windows" and resolved_mode == "onedir":
        bundle_dir = dist_dir / "WeChatTextExporter"
        if bundle_dir.is_dir():
            (bundle_dir / "使用说明.txt").write_text(WIN_README_TEXT, encoding="utf-8")
            if make_zip:
                archive_base = dist_dir / "WeChatTextExporter-win64"
                zip_path = shutil.make_archive(str(archive_base), "zip", root_dir=str(dist_dir), base_dir="WeChatTextExporter")
                print(f"已生成小白绿色免安装压缩包：{zip_path}")
    elif system == "Windows":
        print("Windows 用户可直接双击 dist/WeChatTextExporter.exe 启动。")
    elif system == "Darwin":
        print("macOS 用户可直接双击 dist/WeChatTextExporter.app 启动。")
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="构建免 Python 环境的独立可执行发行包")
    parser.add_argument(
        "--mode",
        choices=["auto", "onedir", "onefile", "windowed"],
        default="auto",
        help="打包模式（Windows 默认推荐 onedir 绿色文件夹版，启动快且不易被误杀）",
    )
    parser.add_argument("--no-zip", action="store_true", help="Windows onedir 模式下不额外生成 .zip 压缩包")
    args = parser.parse_args(argv)
    return build_package(mode=args.mode, make_zip=not args.no_zip)


if __name__ == "__main__":
    raise SystemExit(main())
