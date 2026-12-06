"""Windows 平台纯 Python（ctypes）只读内存扫描取密模块（零第三方依赖）。"""

from __future__ import annotations

import platform
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Tuple

from .decryptor import pick_sample_encrypted_db, verify_key_against_db

_HEX64_RE = re.compile(rb"x'([0-9a-fA-F]{64})'|([0-9a-fA-F]{64})")


def is_windows_auto_extract_supported() -> bool:
    return platform.system() == "Windows"


def _find_windows_wechat_pids() -> List[Tuple[int, str]]:
    """通过 tasklist 查找正在运行的微信进程（WeChat.exe / Weixin.exe）。"""
    pids: List[Tuple[int, str]] = []
    for proc_name in ("Weixin.exe", "WeChat.exe"):
        try:
            out = subprocess.check_output(
                ["tasklist", "/FI", f"IMAGENAME eq {proc_name}", "/FO", "CSV", "/NH"],
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="ignore",
            )
            for line in out.splitlines():
                parts = [p.strip().strip('"') for p in line.split(",")]
                if len(parts) >= 2 and parts[0].lower() == proc_name.lower() and parts[1].isdigit():
                    pids.append((int(parts[1]), proc_name))
        except Exception:
            continue
    return pids


def extract_windows_wechat_key(source_dir: str) -> Dict[str, object]:
    """
    在 Windows 上对运行中的微信进程执行只读内存扫描，自动提取并验证 64 位十六进制密钥。
    """
    if not is_windows_auto_extract_supported():
        raise RuntimeError(
            "自动内存取密仅支持 Windows 电脑版微信；macOS 受系统安全保护，请在高级向导中导入首次获取的密钥（之后会自动记住，无需重复获取）。"
        )

    src = Path(source_dir).expanduser().resolve()
    sample_db, cipher_ver = pick_sample_encrypted_db(src)
    if sample_db is None:
        raise FileNotFoundError(f"在 {src} 中未找到需要解密的微信数据库文件。")

    pids = _find_windows_wechat_pids()
    if not pids:
        raise RuntimeError("未检测到正在运行的电脑版微信，请先登录 Windows 微信后再点一键读取。")

    import ctypes
    from ctypes import wintypes

    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_VM_READ = 0x0010
    MEM_COMMIT = 0x1000
    PAGE_READWRITE = 0x04

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_void_p),
            ("AllocationBase", ctypes.c_void_p),
            ("AllocationProtect", wintypes.DWORD),
            ("RegionSize", ctypes.c_size_t),
            ("State", wintypes.DWORD),
            ("Protect", wintypes.DWORD),
            ("Type", wintypes.DWORD),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    mbi = MEMORY_BASIC_INFORMATION()
    seen_candidates = set()

    for pid, proc_name in pids:
        handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if not handle:
            continue
        try:
            addr = 0
            max_addr = 0x7FFFFFFFFFFF
            while addr < max_addr:
                res = kernel32.VirtualQueryEx(
                    handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)
                )
                if not res:
                    break
                region_size = mbi.RegionSize or 4096
                if (
                    mbi.State == MEM_COMMIT
                    and mbi.Protect == PAGE_READWRITE
                    and 4096 <= region_size <= 32 * 1024 * 1024
                ):
                    buf = ctypes.create_string_buffer(region_size)
                    bytes_read = ctypes.c_size_t(0)
                    if kernel32.ReadProcessMemory(
                        handle, ctypes.c_void_p(addr), buf, region_size, ctypes.byref(bytes_read)
                    ):
                        raw = buf.raw[: bytes_read.value]
                        for m in _HEX64_RE.finditer(raw):
                            hex_bytes = m.group(1) or m.group(2)
                            if not hex_bytes:
                                continue
                            hex_str = hex_bytes.decode("ascii").lower()
                            if hex_str in seen_candidates:
                                continue
                            seen_candidates.add(hex_str)
                            if len(seen_candidates) > 600:
                                break
                            if verify_key_against_db(sample_db, bytes.fromhex(hex_str), cipher_ver):
                                return {
                                    "ok": True,
                                    "hex_key": hex_str,
                                    "cipher_version": str(cipher_ver),
                                    "process": proc_name,
                                    "sample_db": sample_db.name,
                                }
                addr += region_size
        finally:
            kernel32.CloseHandle(handle)

    raise RuntimeError(
        "已扫描运行中的微信内存，但未能匹配到当前目录的密钥。请确认微信已完全登录并打开过至少一个聊天窗口后重试。"
    )
