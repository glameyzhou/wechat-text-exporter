"""macOS 微信 4.x 密钥自动检测与安全取密模块（基于 wechat-chatlog-decrypt-export / chatlog-keeper 私有调试副本路线）。

设计原则：
1. 绝不修改 /Applications/WeChat.app 官方签名，无需关闭 SIP，无需 sudo；
2. 先做严格的 entitlement 形状安全检查（fail-closed），通过后才允许为新 build 放行白名单；
3. 优先复用 chatlog-keeper 已提取缓存的密钥文件并用首页 HMAC 验真，避免重复启动调试副本；
4. 主项目保持零强制第三方依赖（仅在触发首次主动取密时于独立 ~/wx-macos-work/venv 中安装 chatlog-keeper 运行时依赖）。
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from .decryptor import _clean_hex_key, pick_sample_encrypted_db, verify_key_against_db

WECHAT_APP_PATH = Path("/Applications/WeChat.app")
WECHAT_BUNDLE_ID = "com.tencent.xinWeChat"
WECHAT_TEAM_ID = "5A4RE8SF68"
WECHAT_APP_ID = f"{WECHAT_TEAM_ID}.{WECHAT_BUNDLE_ID}"

DEFAULT_WORKDIR = Path.home() / "wx-macos-work"
CHATLOG_KEEPER_SECRETS_DIR = (
    Path.home() / "Library" / "Application Support" / "chatlog-keeper" / "secrets"
)

_CHATLOG_KEEPER_ZIP_URL = (
    "https://github.com/labazhou2024/chatlog-keeper/archive/refs/heads/main.zip"
)
_CHATLOG_KEEPER_ZIP_MIRRORS = (
    _CHATLOG_KEEPER_ZIP_URL,
    f"https://gh-proxy.com/{_CHATLOG_KEEPER_ZIP_URL}",
    f"https://ghfast.top/{_CHATLOG_KEEPER_ZIP_URL}",
)


def is_mac_auto_extract_supported() -> bool:
    return platform.system() == "Darwin"


def infer_account_and_data_root(source_dir: str) -> Tuple[str, Optional[Path]]:
    """
    从 db_storage 或账号目录推断 `(account_id, xwechat_files_root)`。
    例如 `.../xwechat_files/wxid_abc_1234/db_storage` -> `("wxid_abc_1234", Path(".../xwechat_files"))`。
    """
    if not source_dir:
        return "", None
    src = Path(source_dir).expanduser().resolve()
    if src.name == "db_storage":
        acc = src.parent
        return acc.name, acc.parent
    if (src / "db_storage").is_dir():
        return src.name, src.parent
    if src.parent.name == "xwechat_files":
        return src.name, src.parent
    return src.name, None


def inspect_wechat_entitlements(entitlements: Dict[str, object]) -> List[str]:
    """
    校验官方 WeChat.app 的 entitlement 形状是否符合私有调试副本安全放行条件。
    返回问题描述列表；空列表表示校验通过。
    """
    problems: List[str] = []
    app_id = entitlements.get("com.apple.application-identifier")
    if app_id != WECHAT_APP_ID:
        problems.append(f"application-identifier={app_id!r}，期望 {WECHAT_APP_ID!r}")

    if entitlements.get("com.apple.security.app-sandbox") is not True:
        problems.append("缺少 com.apple.security.app-sandbox=true")

    groups = entitlements.get("com.apple.security.application-groups")
    if groups != [WECHAT_APP_ID]:
        problems.append(f"application-groups={groups!r}，期望 [{WECHAT_APP_ID!r}]")

    team_id = entitlements.get("com.apple.developer.team-identifier")
    if team_id is not None and team_id != WECHAT_TEAM_ID:
        problems.append(f"team-identifier={team_id!r}，期望 {WECHAT_TEAM_ID!r} 或缺失")

    restricted = [
        k
        for k in entitlements
        if (
            (k.startswith(("com.apple.private.", "com.apple.developer.")) and k != "com.apple.developer.team-identifier")
            or "keychain" in k.lower()
        )
    ]
    if restricted:
        problems.append("存在未支持的受限声明: " + ", ".join(sorted(restricted)))

    return problems


def _read_wechat_version(app_path: Path = WECHAT_APP_PATH) -> Tuple[str, str]:
    plist_path = app_path / "Contents" / "Info.plist"
    if not plist_path.is_file():
        return "", ""
    data = plistlib.loads(plist_path.read_bytes())
    ver = str(data.get("CFBundleShortVersionString") or "").strip()
    build = str(data.get("CFBundleVersion") or "").strip()
    return ver, build


def _read_wechat_entitlements(app_path: Path = WECHAT_APP_PATH) -> Tuple[str, Dict[str, object]]:
    proc_sig = subprocess.run(
        ["codesign", "-dv", "--verbose=4", str(app_path)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    sig_text = (proc_sig.stdout or "") + "\n" + (proc_sig.stderr or "")
    identifier = ""
    for line in sig_text.splitlines():
        if line.startswith("Identifier="):
            identifier = line.split("=", 1)[1].strip()
            break

    proc_ent = subprocess.run(
        ["codesign", "-d", "--entitlements", ":-", "--xml", str(app_path)],
        capture_output=True,
        timeout=15,
        check=False,
    )
    raw = proc_ent.stdout or b""
    idx = raw.find(b"<?xml")
    if idx < 0:
        return identifier, {}
    parsed = plistlib.loads(raw[idx:])
    return identifier, parsed if isinstance(parsed, dict) else {}


def is_wechat_running() -> bool:
    if platform.system() != "Darwin":
        return False
    proc = subprocess.run(["pgrep", "-x", "WeChat"], capture_output=True, check=False)
    return proc.returncode == 0


def find_chatlog_keeper_keys(
    source_dir: str = "",
    secrets_dir: Optional[Path] = None,
) -> List[Path]:
    """
    扫描 chatlog-keeper 已提取并缓存的 `.key` 文件。
    若传入 `source_dir` 且目录下存在加密库，会使用首页 HMAC 自动验真，仅返回匹配该账号的密钥文件。
    """
    sec_root = secrets_dir or CHATLOG_KEEPER_SECRETS_DIR
    if not sec_root.is_dir():
        return []

    account_id, _ = infer_account_and_data_root(source_dir)
    ordered_candidates: List[Path] = []
    seen = set()

    def _add(p: Path) -> None:
        try:
            rp = p.resolve()
        except OSError:
            return
        if rp.is_file() and rp not in seen:
            seen.add(rp)
            ordered_candidates.append(rp)

    if account_id:
        digest = hashlib.sha256(account_id.encode("utf-8", errors="replace")).hexdigest()
        _add(sec_root / "wechat_accounts" / f"{digest}.key")

    acc_dir = sec_root / "wechat_accounts"
    if acc_dir.is_dir():
        for p in sorted(acc_dir.glob("*.key")):
            _add(p)
    _add(sec_root / "wechat_db.key")

    sample_db: Optional[Path] = None
    cipher_ver = 4
    if source_dir:
        src_path = Path(source_dir).expanduser().resolve()
        if src_path.exists():
            sample_db, cipher_ver = pick_sample_encrypted_db(src_path)

    verified: List[Path] = []
    for cand in ordered_candidates:
        try:
            hex_key = _clean_hex_key(cand.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue
        if not hex_key:
            continue
        if sample_db is not None:
            if verify_key_against_db(sample_db, bytes.fromhex(hex_key), cipher_version=cipher_ver):
                verified.append(cand)
        else:
            verified.append(cand)

    return verified


def read_key_file_hex(key_path: Path) -> str:
    """读取 `.key` 文件中的 64 位十六进制密钥。"""
    return _clean_hex_key(key_path.read_text(encoding="utf-8", errors="ignore"))


def find_chatlog_keeper_install(
    project_root: Optional[Path] = None,
    workdir: Optional[Path] = None,
) -> Tuple[Optional[Path], Optional[Path]]:
    """
    查找已就绪的 chatlog-keeper 源码目录与对应 Python 解释器。
    返回 `(src_dir, python_bin)`；未找到对应项时为 `None`。
    """
    wd = workdir or DEFAULT_WORKDIR
    src_candidates: List[Path] = []
    env_dir = os.environ.get("CHATLOG_KEEPER_DIR", "").strip()
    if env_dir:
        src_candidates.append(Path(env_dir).expanduser())
    if project_root is not None:
        src_candidates.append(project_root / "third_party" / "chatlog-keeper")
        src_candidates.append(project_root / "third_party" / "wechat-chatlog-decrypt-export" / "chatlog-keeper-main")
    src_candidates.append(wd / "chatlog-keeper-main")
    src_candidates.append(wd / "chatlog-keeper")

    src_dir: Optional[Path] = None
    for cand in src_candidates:
        if (cand / "chatlog_keeper" / "cli.py").is_file():
            src_dir = cand.resolve()
            break

    py_candidates: List[Path] = []
    if src_dir is not None:
        py_candidates.append(src_dir.parent / "venv" / "bin" / "python")
        py_candidates.append(src_dir / ".venv" / "bin" / "python")
    py_candidates.append(wd / "venv" / "bin" / "python")
    cli_bin = shutil.which("chatlog-keeper")
    if cli_bin:
        py_candidates.append(Path(cli_bin).resolve().parent / "python")

    py_bin: Optional[Path] = None
    for p in py_candidates:
        if p.is_file() and os.access(p, os.X_OK):
            py_bin = p
            break

    return src_dir, py_bin


def check_macos_wechat_env(
    project_root: Optional[Path] = None,
    source_dir: str = "",
    workdir: Optional[Path] = None,
) -> Dict[str, object]:
    """检测 macOS 本机微信版本、签名 entitlement 兼容性、clang、及缓存密钥状态。"""
    if platform.system() != "Darwin":
        return {
            "supported": False,
            "ready": False,
            "summary": "当前系统不是 macOS",
        }

    clang_bin = shutil.which("clang")
    clang_ok = False
    if clang_bin:
        proc = subprocess.run([clang_bin, "--version"], capture_output=True, text=True, check=False)
        clang_ok = proc.returncode == 0

    wechat_installed = WECHAT_APP_PATH.is_dir()
    version, build = _read_wechat_version(WECHAT_APP_PATH) if wechat_installed else ("", "")
    identifier = ""
    entitlement_problems: List[str] = []
    entitlements_ok = False

    if wechat_installed:
        try:
            identifier, ents = _read_wechat_entitlements(WECHAT_APP_PATH)
            if identifier != WECHAT_BUNDLE_ID:
                entitlement_problems.append(f"签名标识异常：{identifier or '<空>'}")
            if not ents:
                entitlement_problems.append("无法读取 WeChat.app entitlements")
            else:
                entitlement_problems.extend(inspect_wechat_entitlements(ents))
            entitlements_ok = len(entitlement_problems) == 0
        except Exception as exc:
            entitlement_problems.append(f"签名检测失败：{exc}")

    src_dir, py_bin = find_chatlog_keeper_install(project_root=project_root, workdir=workdir)
    cached_keys = find_chatlog_keeper_keys(source_dir)
    running = is_wechat_running()

    ready = bool(wechat_installed and clang_ok and entitlements_ok)
    if cached_keys:
        summary = f"已检测到兼容的微信 {version} ({build})，且本机已有缓存密钥"
    elif ready:
        summary = f"微信 {version} ({build}) 签名兼容，可通过私有调试副本安全取密（不修改原版微信）"
    elif not clang_ok:
        summary = "缺少 Xcode Command Line Tools (clang)，请先执行 xcode-select --install"
    elif not wechat_installed:
        summary = "未检测到 /Applications/WeChat.app"
    else:
        summary = "微信签名结构不匹配，已出于安全原因阻止自动放行"

    return {
        "supported": True,
        "ready": ready,
        "wechat_installed": wechat_installed,
        "version": version,
        "build": build,
        "bundle_identifier": identifier,
        "clang_ok": clang_ok,
        "entitlements_ok": entitlements_ok,
        "entitlement_problems": entitlement_problems,
        "wechat_running": running,
        "chatlog_keeper_ready": bool(src_dir and py_bin),
        "chatlog_keeper_dir": str(src_dir) if src_dir else "",
        "cached_key_found": len(cached_keys) > 0,
        "cached_key_files": [str(p) for p in cached_keys],
        "summary": summary,
    }


def patch_chatlog_keeper_whitelist(
    macos_debug_app_py: Path,
    version: str,
    build: str,
) -> str:
    """
    幂等放行当前已通过 entitlement 安全校验的微信 `(version, build)`。
    返回 `"already_ok"` 或 `"patched"`。
    """
    if not macos_debug_app_py.is_file():
        raise FileNotFoundError(f"找不到白名单文件：{macos_debug_app_py}")

    src = macos_debug_app_py.read_text(encoding="utf-8")
    pair_re = re.compile(
        r'\(\s*["\']' + re.escape(version) + r'["\']\s*,\s*["\']' + re.escape(build) + r'["\']\s*\)'
    )
    if pair_re.search(src):
        return "already_ok"

    if "_WECHAT_AD_HOC_POLICIES" in src:
        entry_re = re.compile(
            r'^\s*\("[^"]+",\s*"[^"]+"\):\s*_WeChatAdHocPolicy\([^\n]*\),\n',
            re.MULTILINE,
        )
        matches = list(entry_re.finditer(src))
        if not matches:
            raise ValueError("无法定位 _WECHAT_AD_HOC_POLICIES 插入位置")
        pos = matches[-1].end()
        new_line = f'    ("{version}", "{build}"): _WeChatAdHocPolicy(True, True),\n'
        macos_debug_app_py.write_text(src[:pos] + new_line + src[pos:], encoding="utf-8")
        return "patched"

    entry_re = re.compile(r'^\s*\("[^"]+",\s*"[^"]+"\),\n', re.MULTILINE)
    matches = list(entry_re.finditer(src))
    if not matches:
        raise ValueError("无法定位白名单列表插入位置")
    pos = matches[-1].end()
    new_line = f'        ("{version}", "{build}"),\n'
    macos_debug_app_py.write_text(src[:pos] + new_line + src[pos:], encoding="utf-8")
    return "patched"


def _clean_proxy_env() -> Dict[str, str]:
    env = os.environ.copy()
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
        env.pop(key, None)
    return env


def ensure_chatlog_keeper_ready(
    project_root: Optional[Path] = None,
    workdir: Optional[Path] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> Tuple[Path, Path]:
    """确保 chatlog-keeper 源码与独立 venv（含 pycryptodome/numpy/zstandard）已就绪。"""
    def _log(msg: str) -> None:
        if progress_cb:
            progress_cb(msg)

    wd = (workdir or DEFAULT_WORKDIR).expanduser().resolve()
    wd.mkdir(parents=True, exist_ok=True)

    src_dir, py_bin = find_chatlog_keeper_install(project_root=project_root, workdir=wd)

    if src_dir is None:
        zip_path = wd / "ck-main.zip"
        downloaded = False
        last_err = ""
        for url in _CHATLOG_KEEPER_ZIP_MIRRORS:
            _log(f"正在下载 chatlog-keeper 组件（{url.split('/https')[0]}）...")
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                req = urllib.request.Request(url, headers={"User-Agent": "WeChatTextExporter/1.0"})
                with opener.open(req, timeout=90) as resp:
                    data = resp.read()
                if data:
                    zip_path.write_bytes(data)
                    downloaded = True
                    break
            except Exception as exc:
                last_err = str(exc)
                continue
        if not downloaded:
            raise RuntimeError(f"下载 chatlog-keeper 失败：{last_err}")

        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(wd)
        src_dir = wd / "chatlog-keeper-main"
        if not (src_dir / "chatlog_keeper" / "cli.py").is_file():
            raise RuntimeError(f"解压后未找到 chatlog_keeper/cli.py：{src_dir}")

    venv_dir = wd / "venv"
    if py_bin is None:
        py_candidate = venv_dir / "bin" / "python"
        if not py_candidate.is_file():
            base_py = "/usr/bin/python3" if Path("/usr/bin/python3").is_file() else sys.executable
            _log(f"正在创建独立取密运行环境：{venv_dir}")
            proc = subprocess.run([base_py, "-m", "venv", str(venv_dir)], capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise RuntimeError(f"创建 venv 失败：{proc.stderr or proc.stdout}")
        py_bin = py_candidate

    chk = subprocess.run(
        [str(py_bin), "-c", "import Crypto, numpy, zstandard"],
        capture_output=True,
        check=False,
    )
    if chk.returncode != 0:
        _log("正在安装取密组件依赖（pycryptodome / numpy / zstandard）...")
        pip_bin = py_bin.parent / "pip"
        install_ok = False
        last_pip_err = ""
        for index_url in ("https://pypi.tuna.tsinghua.edu.cn/simple", "https://pypi.org/simple"):
            proc = subprocess.run(
                [
                    str(pip_bin),
                    "install",
                    "-q",
                    "--disable-pip-version-check",
                    "-i",
                    index_url,
                    "pycryptodome",
                    "numpy",
                    "zstandard",
                ],
                env=_clean_proxy_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                install_ok = True
                break
            last_pip_err = proc.stderr or proc.stdout
        if not install_ok:
            raise RuntimeError(f"安装取密运行依赖失败：{last_pip_err}")

    return src_dir, py_bin


def extract_macos_wechat_key(
    source_dir: str,
    project_root: Optional[Path] = None,
    workdir: Optional[Path] = None,
    quit_wechat: bool = True,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> Dict[str, object]:
    """
    在 macOS 上通过 wechat-chatlog-decrypt-export / chatlog-keeper「私有调试副本 + 启动期捕获」
    自动提取并验证当前微信账号的 64 位主密钥（不修改 /Applications/WeChat.app，无需 sudo）。
    """
    if not is_mac_auto_extract_supported():
        raise RuntimeError("macOS 自动取密仅适用于 Darwin 系统。")

    src = Path(source_dir).expanduser().resolve()
    sample_db, cipher_ver = pick_sample_encrypted_db(src)
    if sample_db is None:
        raise FileNotFoundError(f"在 {src} 中未找到需要解密的微信数据库文件。")

    # 1. 优先复用 chatlog-keeper 已有缓存密钥（若存在且通过本目录首页 HMAC 验真）
    cached = find_chatlog_keeper_keys(str(src))
    if cached:
        hex_key = read_key_file_hex(cached[0])
        if hex_key:
            return {
                "ok": True,
                "hex_key": hex_key,
                "cipher_version": str(cipher_ver),
                "method": "chatlog_keeper_cache",
                "saved_to": str(cached[0]),
                "fresh_extraction": False,
            }

    # 2. 环境与 entitlement 严格安全自检（fail-closed）
    env_info = check_macos_wechat_env(project_root=project_root, source_dir=str(src), workdir=workdir)
    if not env_info.get("clang_ok"):
        raise RuntimeError("本机缺少 clang（Xcode 命令行工具），请先在终端执行 xcode-select --install 后重试。")
    if not env_info.get("wechat_installed"):
        raise RuntimeError("未在 /Applications/WeChat.app 找到微信客户端。")
    if not env_info.get("entitlements_ok"):
        probs = "; ".join(env_info.get("entitlement_problems") or [])
        raise RuntimeError(f"微信签名 entitlement 不符合安全放行条件，已中止：{probs}")

    version = str(env_info.get("version") or "")
    build = str(env_info.get("build") or "")

    # 3. 准备 chatlog-keeper 源码与 venv，并放行当前微信 build 白名单
    ck_src, ck_py = ensure_chatlog_keeper_ready(
        project_root=project_root,
        workdir=workdir,
        progress_cb=progress_cb,
    )
    patch_chatlog_keeper_whitelist(ck_src / "chatlog_keeper" / "macos_debug_app.py", version, build)

    # 4. 正常退出正在运行的微信（保留登录态，无需重新扫码）
    if is_wechat_running():
        if not quit_wechat:
            raise RuntimeError("微信正在运行，取密前需要先临时退出微信（不会退出账号，无需重新扫码）。")
        if progress_cb:
            progress_cb("正在正常退出日常微信（保留登录态）...")
        subprocess.run(["osascript", "-e", 'tell application "WeChat" to quit'], capture_output=True, check=False)
        for _ in range(20):
            if not is_wechat_running():
                break
            time.sleep(1)
        if is_wechat_running():
            raise RuntimeError("微信未能自动退出，请手动点击菜单栏「微信 -> 退出微信」后重试。")

    account_id, data_root = infer_account_and_data_root(str(src))
    if data_root is None or not data_root.is_dir():
        data_root = (
            Path.home()
            / "Library"
            / "Containers"
            / "com.tencent.xinWeChat"
            / "Data"
            / "Documents"
            / "xwechat_files"
        )

    if progress_cb:
        progress_cb("正在构建/启动微信私有调试副本以捕获密钥（首次约需 1 分钟）...")

    proc = subprocess.run(
        [
            str(ck_py),
            "-m",
            "chatlog_keeper.cli",
            "extract-key",
            "--source",
            "wechat",
            "--method",
            "active",
            "--data-root",
            str(data_root),
        ],
        cwd=str(ck_src),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    json_payload: Dict[str, object] = {}
    brace_idx = combined.find("{")
    if brace_idx >= 0:
        try:
            json_payload = json.loads(combined[brace_idx:])
        except json.JSONDecodeError:
            json_payload = {}

    if proc.returncode != 0 or not json_payload.get("ok"):
        err_msg = str(json_payload.get("error") or combined.strip()[-400:] or "未知错误")
        raise RuntimeError(f"macOS 启动期取密未成功：{err_msg}")

    # 5. 从缓存文件读取并再次用本目录 sample_db 做 HMAC 验真
    key_candidates: List[Path] = []
    saved_to = str(json_payload.get("saved_to") or "").strip()
    if saved_to:
        p = Path(saved_to).expanduser()
        if p.is_file():
            key_candidates.append(p)
    key_candidates.extend(find_chatlog_keeper_keys(str(src)))

    for kp in key_candidates:
        hex_key = read_key_file_hex(kp)
        if hex_key and verify_key_against_db(sample_db, bytes.fromhex(hex_key), cipher_version=cipher_ver):
            return {
                "ok": True,
                "hex_key": hex_key,
                "cipher_version": str(cipher_ver),
                "method": "chatlog_keeper_active",
                "account": account_id,
                "saved_to": str(kp),
                "fresh_extraction": True,
            }

    raise RuntimeError("提取过程已结束，但未能验证到与当前目录匹配的密钥，请确认微信已完成登录后重试。")
