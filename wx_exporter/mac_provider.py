"""可扩展的第三方取密/解密模块插件架构（仅在 macOS 且尚未保存密钥时按需启用）。

设计原则：
1. 彻底与主业务（导出、预览、数据分析）解耦；
2. 删掉 third_party/ 目录或其中任意子模块，主程序零报错优雅降级；
3. 更换或新增第三方开源模块，只需放进 third_party/<模块名>/（可选附带 provider.json），无需修改主代码。
"""

from __future__ import annotations

import json
import platform
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional


@dataclass
class ProviderSpec:
    """第三方模块描述规范。"""

    provider_id: str
    dir_name: str
    label: str
    key_globs: List[str] = field(default_factory=lambda: ["all_keys.json", "**/all_keys.json", "keys.json", "*.key", "**/*.key"])
    decrypted_dirs: List[str] = field(default_factory=lambda: ["decrypted", "output/decrypted", "data/decrypted", "export"])
    script_rel_paths: List[str] = field(default_factory=list)
    recommended: bool = True
    note: str = ""


class BaseExternalProvider(ABC):
    """第三方模块抽象基类，便于后续自由替换或移除。"""

    @abstractmethod
    def is_applicable(self, system: str, has_saved_key: bool) -> bool:
        """判断当前系统与状态下是否应启用该提供者。"""

    @abstractmethod
    def inspect(self, project_root: Path) -> Optional[Dict[str, object]]:
        """检测该模块是否已安装及其可用产出（密钥文件 / 已解密目录）。"""


class DirectoryExternalProvider(BaseExternalProvider):
    """基于 third_party/<dir_name>/ 目录约定的通用插件实现。"""

    def __init__(self, spec: ProviderSpec):
        self.spec = spec

    def is_applicable(self, system: str, has_saved_key: bool) -> bool:
        return system == "Darwin" and not has_saved_key

    def inspect(self, project_root: Path) -> Optional[Dict[str, object]]:
        mod_dir = project_root / "third_party" / self.spec.dir_name
        if not mod_dir.is_dir():
            return None

        key_files: List[str] = []
        for pat in self.spec.key_globs:
            try:
                for p in mod_dir.glob(pat):
                    if p.is_file():
                        rp = str(p.resolve())
                        if rp not in key_files:
                            key_files.append(rp)
            except OSError:
                continue

        decrypted_dir = ""
        for rel in self.spec.decrypted_dirs:
            cand = mod_dir / rel
            if cand.is_dir() and any(cand.rglob("*.db")):
                decrypted_dir = str(cand.resolve())
                break

        script_path = ""
        for rel in self.spec.script_rel_paths:
            cand = mod_dir / rel
            if cand.is_file():
                script_path = str(cand.resolve())
                break

        return {
            "id": self.spec.provider_id,
            "label": self.spec.label,
            "path": str(mod_dir.resolve()),
            "key_files": key_files[:5],
            "decrypted_dir": decrypted_dir,
            "script_path": script_path,
            "recommended": self.spec.recommended,
            "note": self.spec.note,
            "has_output": bool(key_files or decrypted_dir),
        }


class ProviderRegistry:
    """插件注册表：支持内置约定 + third_party/*/provider.json 动态扩展。"""

    def __init__(self) -> None:
        self._builtin: Dict[str, ProviderSpec] = {}

    def register(self, spec: ProviderSpec) -> None:
        self._builtin[spec.dir_name] = spec

    def _discover_dynamic_specs(self, project_root: Path) -> List[ProviderSpec]:
        tp_root = project_root / "third_party"
        if not tp_root.is_dir():
            return []

        specs: List[ProviderSpec] = []
        seen_dirs = set()

        # 1. 优先读取显式声明的 provider.json（支持用户任意更换第三方模块）
        for child in sorted(tp_root.iterdir()):
            if not child.is_dir() or child.name.startswith("."):
                continue
            manifest = child / "provider.json"
            if manifest.is_file():
                try:
                    raw = json.loads(manifest.read_text(encoding="utf-8"))
                    specs.append(
                        ProviderSpec(
                            provider_id=str(raw.get("id") or child.name),
                            dir_name=child.name,
                            label=str(raw.get("label") or child.name),
                            key_globs=list(raw.get("key_globs") or ["all_keys.json", "**/all_keys.json"]),
                            decrypted_dirs=list(raw.get("decrypted_dirs") or ["decrypted"]),
                        )
                    )
                    seen_dirs.add(child.name)
                except (OSError, json.JSONDecodeError):
                    continue

        # 2. 补充内置约定模块
        for dir_name, spec in self._builtin.items():
            if dir_name not in seen_dirs:
                specs.append(spec)
                seen_dirs.add(dir_name)

        return specs

    def detect_active(
        self,
        project_root: Path,
        has_saved_key: bool = False,
        system: Optional[str] = None,
    ) -> List[Dict[str, object]]:
        cur_sys = system or platform.system()
        found: List[Dict[str, object]] = []
        for spec in self._discover_dynamic_specs(project_root):
            provider = DirectoryExternalProvider(spec)
            if not provider.is_applicable(cur_sys, has_saved_key):
                continue
            info = provider.inspect(project_root)
            if info:
                found.append(info)
        return found


# 默认全局注册表（后续增删模块无需动业务代码）
default_registry = ProviderRegistry()
default_registry.register(
    ProviderSpec(
        provider_id="wechat-chatlog-decrypt-export",
        dir_name="wechat-chatlog-decrypt-export",
        label="wechat-chatlog-decrypt-export",
        script_rel_paths=["scripts/macos_extract_key.sh"],
        recommended=True,
        note="推荐：基于 chatlog-keeper 私有调试副本捕获密钥，不改原版 WeChat.app、无需 sudo",
    )
)
default_registry.register(
    ProviderSpec(
        provider_id="chatlog-keeper",
        dir_name="chatlog-keeper",
        label="chatlog-keeper",
        key_globs=["data/secrets/wechat_accounts/*.key", "data/secrets/wechat_db.key", "*.key"],
        recommended=True,
        note="推荐：支持 macOS WeChat 4.x 启动期安全取密",
    )
)
default_registry.register(
    ProviderSpec(
        provider_id="wx-dump-mac",
        dir_name="wx-dump-mac",
        label="wx-dump-mac",
        recommended=False,
        note="需就地重签 /Applications/WeChat.app 并使用 sudo，WeChat 4.1.15+/4.2.0 商店版可能无法启动",
    )
)
default_registry.register(
    ProviderSpec(
        provider_id="chatlog",
        dir_name="chatlog",
        label="chatlog",
        decrypted_dirs=["decrypted", "data"],
        recommended=False,
    )
)


def is_mac_provider_needed(has_saved_key: bool) -> bool:
    """仅在 macOS 且尚未保存密钥时启用第三方模块槽位。"""
    return platform.system() == "Darwin" and not has_saved_key


def detect_third_party_providers(project_root: Path) -> List[Dict[str, object]]:
    """探测 third_party/ 下可用的第三方模块。"""
    return default_registry.detect_active(project_root, has_saved_key=False, system="Darwin")


def find_third_party_key_files(project_root: Path) -> List[Path]:
    """收集 third_party/ 下所有可被主程序自动识别的密钥文件。"""
    result: List[Path] = []
    for item in detect_third_party_providers(project_root):
        for kf in item.get("key_files", []):
            p = Path(str(kf))
            if p.is_file():
                result.append(p)
    return result
