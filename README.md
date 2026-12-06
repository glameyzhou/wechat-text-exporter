# 微信聊天记录导出与分析助手（WeChat Text Exporter）

> **100% 本地纯离线运行 · 零强制第三方依赖 · 解密与导出数据完全隔离保存在工程目录之外**

📖 **新手 / 普通用户推荐先看：[完整图文操作手册（含界面截图与常见问题排查）](docs/USER_GUIDE.md)**

一款跨平台（macOS / Windows）的微信聊天记录**解密、浏览器气泡预览、多媒体播放、统计分析与纯文本导出工具**。  
无需上传任何文件到云端，打开即可自动发现本机电脑版微信与 iPhone 本地备份，支持一键安全取密（macOS / Windows 自动分平台调度）、图片 / 语音 / 视频气泡内原样预览与播放，以及按好友、群聊、发言人、时间范围、关键词筛选后导出为 `TXT` / `JSONL` / `CSV` / `Markdown` 与分析报告。

---

## 界面预览（以下均为内置脱敏演示数据截图）

| 首页自动探测与安全取密 | 对话气泡预览（筛选/工具默认折叠） |
| :---: | :---: |
| ![首页界面](docs/images/01-home.png) | ![消息气泡预览](docs/images/02-chat-preview.png) |

| 展开筛选与多格式导出 | 发言排行、时段分布与关键词分析 |
| :---: | :---: |
| ![筛选与导出面板](docs/images/03-filter-export.png) | ![数据分析看板](docs/images/04-analytics.png) |

---

## 核心特性

### 1. 纯本地离线与隐私隔离
- **全程不联网**：本地 Web 界面仅监听 `127.0.0.1` 回环地址，所有数据库解密、图片解码、语音转码、消息检索与导出均在本机离线完成，不发起任何外部请求。
- **敏感数据外置存储**：密钥记录（`.wx_exporter_keys.json`，权限 `0600`）、解密后的明文数据库（`decrypted_cache/`）、多媒体转码缓存（`.media_cache/`）与本地导出目录（`exports/`）**统一存放在操作系统的用户应用数据目录**，不会污染源码工程或误提交到 Git 仓库。

### 2. 自动探测数据源与一键安全取密
- **Mac / Windows 双平台自动分流**：点击界面「一键安全取密」后，后端按当前操作系统自动执行对应策略：
  - **macOS**：集成 `wechat-chatlog-decrypt-export`（`chatlog-keeper`）调试副本取密机制与密钥自动校验——不修改官方微信 App 本体，无需关闭 SIP，支持内置或自定义 `all_keys.json` / `.key` 文件；首次取密按引导退出并重启一次调试版微信即可，后续自动记住密钥支持增量重同步。
  - **Windows**：通过标准库 `ctypes` 对运行中的 `Weixin.exe` / `WeChat.exe` 执行只读内存扫描与页面 HMAC 验真，**无需重启微信**，直接读取并保存密钥。
- **免密推荐方案（iPhone 本地备份）**：通过 macOS Finder 或 Windows iTunes 对 iPhone 做一次**未加密本地备份**，工具可自动识别并直接读取，无需任何密钥操作。
- **其他数据源**：支持直接打开已解密 SQLite 目录、连接 `chatlog` 本地 HTTP 服务，或加载内置演示数据库体验功能。

### 3. 完整消息解析与气泡内多媒体还原
- **双架构兼容**：完整适配新版微信 `4.x`（`WCDB` + `zstd` 压缩正文 + `packed_info_data`）以及旧版 `3.x` / iOS 备份，自动解析群名称、好友备注名、昵称，精准区分我方 / 对方发言与本地未同步 `MesSvrID = 0` 消息。
- **图片原样预览**：支持微信 `.dat` 文件（XOR / V1 AES+XOR / V2 AES+XOR / WXGF HEVC 转 JPEG）实时解密与灯箱放大；遇到 V2 加密图片时可自动从本机微信 `kvcomm` 缓存提取 UIN 派生密钥，或由用户在界面快捷解锁。
- **语音就地播放**：支持读取微信 `media_*.db` / `MediaMSG*.db` / iOS 备份音频，并将微信 **SILK v3** 编码实时解码为浏览器可直接播放的 **WAV** 音频（支持 `pilk` / `pysilk` / 本地 `silk_decoder` / `ffmpeg` AMR 兜底）。
- **视频缩略图与流畅拖动**：支持匹配微信本地视频文件与封面缩略图，并通过 HTTP `206 Partial Content` 字节范围流式传输，支持浏览器内直接播放与进度条拖动。
- **文件卡片与原文件下载**：支持识别聊天中的 Word / PDF / Excel / PPT / 压缩包文件并渲染为文件卡片，自动定位 `hardlink.db` 与本地 `msg/file` 原文件，支持一键下载原文件、PDF 在线预览，以及导出时**可选打包附件 ZIP**（含 `README_附件清单.txt`）。
  > 注意：图片、语音、视频及文档（Word/PDF/Excel/PPT）仅在当年通过电脑版微信点击加载或下载到本地后才存在硬盘实体；未在本机下载过的历史附件仅保留文字占位，无法查看或导出原文件。

### 4. 筛选、数据分析与多格式导出
- **清爽可折叠界面**：详情页顶部筛选面板与导出工具栏默认折叠，突出气泡对话主区域，按需展开。
- **多维度筛选**：支持按起始/结束日期（含近 7 天 / 近 30 天 / 今年快速预设）、群内指定发言人、消息关键词、过滤系统撤回/进群提示、仅保留纯文字，以及**仅看文件 / 按 Word·PDF·Excel·PPT 分类筛选**。
- **统计分析视图**：内置发言人排行（点击即可一键只看 TA）、24 小时活跃时段分布、TOP 高频关键词（点击定位上下文），并支持一键导出 Markdown 分析报告。
- **四种导出格式**：支持下载 `TXT`（适合阅读与发给 AI 总结）、`JSONL`（适合结构化分析与二次开发）、`CSV`（Excel UTF-8 BOM 兼容）、`Markdown`，也可一键保存到本地数据目录的 `exports/`。

### 5. 端口冲突自愈与免 Python 分发支持
- **防重复双开 + 自动递增端口**：默认监听 `127.0.0.1:8765`。若已被本工具另一个实例占用，会自动探测并打开已有页面后安静退出；若被其他软件占用，则自动向上顺延递增端口（`8766` ~ `8785`），极端情况兜底交由系统分配空闲端口，并在 Windows 启用 `SO_EXCLUSIVEADDRUSE` 防止端口欺骗绑定。
- **PyInstaller 独立打包**：提供 [build_app.py](build_app.py)，可在 Windows 下打成免装 Python 的 `--onedir` 绿色免安装压缩包，或在 macOS 下打成 `.app` 应用。

---

## 环境要求与可选加速依赖

| 功能模块 | 最低依赖 | 可选推荐增强（零强制依赖，装了更快/更全） |
| :--- | :--- | :--- |
| **核心与取密** | Python **3.9+** 标准库 | — |
| **数据库/图片解密** | macOS 原生 `CommonCrypto`<br>或系统 `openssl` | `pycryptodome`<br>（**Windows 打包强烈建议安装**） |
| **4.x 正文解压** | macOS `libzstd` / `zstd`<br>或 Python 3.14 `compression.zstd` | `zstandard`<br>（**Windows 打包建议安装**） |
| **语音 SILK 播放** | 项目 `bin/silk_decoder(.exe)` | `pilk`（纯 Python 安装即用，全平台支持） |
| **WXGF / AMR 转码** | 系统 `ffmpeg`（或 `bin/ffmpeg.exe`） | `ffmpeg` |

---

## 快速开始

### 1. 源码直接运行（推荐开发者 / macOS & Windows 已装 Python）

```bash
git clone git@github.com:glameyzhou/wechat-text-exporter.git
cd wechat-text-exporter
python3 app.py
```

也可以直接双击对应系统的启动脚本：
- **macOS**：双击 `start_mac.command`（优先使用 `uv`，其次系统 `python3`）
- **Windows**：双击 `start_win.bat`（自动调用 `python` 或 `py -3`）

启动后浏览器会自动打开本地页面（默认 `http://127.0.0.1:8765`）。

### 2. Windows 与 macOS 环境配置对照

| 配置项目 | Windows 平台 | macOS 平台 |
| :--- | :--- | :--- |
| **快速启动** | 双击 `WeChatTextExporter.exe`（打包版）<br>或 `start_win.bat`（源码版） | 双击 `WeChatTextExporter.app`（打包版）<br>或 `start_mac.command`（源码版） |
| **系统权限** | 通常免配；若微信以管理员运行，<br>则右键本工具「以管理员身份运行」；<br>SmartScreen 点「更多信息 → 仍要运行」 | **必须配置**：系统设置 → 隐私与安全性 →<br>**完全磁盘访问权限**，勾选你的终端<br>或 `WeChatTextExporter.app` |
| **路径查看** | 微信左下角 `≡ → 设置 → 文件管理`<br>（部分 4.x 新版为 `账号与存储`/`通用`），<br>可点击「打开文件夹」或自定义盘符 | 无路径设置入口（仅 `通用 / 账号与存储`<br>`→ 存储空间` 可清理空间），固定存放在<br>`~/Library/Containers/com.tencent.xinWeChat/` |
| **取密方式** | 只读扫描运行中的微信内存，<br>**无需重启微信** | 使用私有调试副本安全取密（不改原版、<br>不关 SIP），首次会**临时重启一次微信** |
| **数据存放** | `%APPDATA%\WeChatTextExporter\` | `~/Library/Application Support/WeChatTextExporter/` |

### 3. 聊天记录从哪里来 & 如何导入导出

1. **电脑版微信（最常用，自动扫描）**：
   - 登录本机电脑版微信后打开工具，首页会自动扫描默认目录（Windows：`文档\xwechat_files` 或 `WeChat Files`；macOS：`~/Library/Containers/com.tencent.xinWeChat/.../xwechat_files`）；若在 Windows 上改过存储位置（如改到了 `D:\` 盘），可在微信「设置 → 文件管理（部分 4.x 新版为 账号与存储）」查看路径后从「其他数据来源」手动指定。
   - 点击账号卡片上的 **「一键安全取密」**，自动解密并加载好友/群聊列表；之后重新开启工具可秒开缓存，手机迁移新记录后可直接增量重同步。
2. **记录只在手机上（免整机备份，最快方案）**：
   - 打开手机微信 **我 → 设置 → 通用 → 聊天记录迁移与备份 → 迁移 → 迁移到电脑**，仅勾选需要导出的群或好友，几分钟传到电脑后回到本工具刷新解锁即可。
3. **iPhone 本地未加密备份（免密钥）**：
   - 用数据线连接 iPhone，通过 Finder（Mac）或 iTunes（Windows）创建一次**未勾选加密**的本地备份（工具自动扫描 `MobileSync/Backup`），展开首页「其他数据来源」点击 **「直接打开」**。
4. **3 步导出**：左侧选人/群 → 右上角按需展开「🔍 搜索筛选」限定时间/发言人/关键词 → 点击「📦 导出工具」下载 `TXT` / `JSONL` / `CSV` / `Markdown`。

### 4. 导出后结合 AI 做深度分析（推荐用法）

工具导出的 `TXT` / `JSONL` / `Markdown` 已自动去除 XML 冗余代码、系统进退群干扰和重复消息，支持「只看某人」+「仅保留纯文字」高密度导出，非常适合直接交给 **ChatGPT / Gemini / Claude / DeepSeek / Kimi** 或本机离线大模型（Ollama / LM Studio）：

- **工作群纪要与 TODO 提炼**：直接把清理后的 `TXT` 丢给 AI，总结议题结论、争议卡点与待办责任人；
- **客户沟通 / 需求复盘**：按时间顺序还原承诺事项、需求变更线与风险点；
- **个人知识库 / 回忆年报**：配合「只看某人发言」筛选核心输出，提炼方法论或年度回忆金句。
- 详细图文查找指南与 **4 套可直接复制的 AI 提示词模板**，请查看：[📖 完整图文操作手册](docs/USER_GUIDE.md#七进阶玩法把导出结果喂给-ai-做深度分析)。

---

## 命令行（CLI）模式

除了网页图形界面，也支持通过命令行批量查询、解密与导出：

```bash
# 1. 启动本地 Web 界面（可自定义端口与是否自动弹窗）
python3 app.py ui --host 127.0.0.1 --port 8765

# 2. 生成内置演示数据库（用于体验或测试）
python3 app.py demo

# 3. 列出所有群聊或联系人
python3 app.py list --source sqlite --target "/path/to/decrypted_cache" --type group

# 4. 按群聊 + 指定发言人 + 时间范围 + 关键词导出多种格式
python3 app.py export \
  --source sqlite \
  --target "/path/to/decrypted_cache" \
  --chat "产品研发核心群" \
  --sender "晓雨" \
  --from 2026-01-01 \
  --to 2026-12-31 \
  --keyword "复盘" \
  --format txt,jsonl,csv,md

# 5. 命令行自动取密并解密本机微信 db_storage 目录
python3 app.py decrypt --source-dir "/path/to/db_storage" --auto
```

---

## 打包为免 Python 的独立发行版（适合分发给小白用户）

> 注：PyInstaller 不支持跨平台编译，Windows `.exe` 需在 Windows 环境（或 GitHub Actions `windows-latest`）下打包，macOS `.app` 需在 macOS 下打包。

### Windows 绿色版打包（推荐）

在 Windows 环境中安装打包与原生解码依赖后运行 `build_app.py`：

```bat
pip install pyinstaller pycryptodome zstandard pilk
python build_app.py
```

脚本会自动完成以下工作：
1. 检查并打包 `pycryptodome`、`zstandard`、`pilk` 及 `bin/` 下的辅助工具；
2. 默认使用 `--onedir` 绿色目录模式生成 `dist/WeChatTextExporter/`（启动快，降低单文件解压与杀毒误报率）；
3. 自动写入面向普通用户的 `使用说明.txt` 并生成 `dist/WeChatTextExporter-win64.zip`。

如需强制打成单文件 `.exe`，可传入 `--mode onefile`。

### macOS 应用打包

```bash
pip install pyinstaller pycryptodome zstandard pilk
python3 build_app.py
```

生成 `dist/WeChatTextExporter.app`。

---

## 数据存储目录与安全性

为了避免敏感聊天数据、解密库或密钥意外混入代码目录或被 Git 提交，所有运行期数据默认存放在系统用户数据目录下（不再写入项目源码文件夹）：

| 平台 | 默认运行数据目录 |
| :--- | :--- |
| **macOS** | `~/Library/Application Support/WeChatTextExporter/` |
| **Windows** | `%APPDATA%\WeChatTextExporter\` |
| **Linux** | `~/.local/share/WeChatTextExporter/` |

目录内文件结构（目录权限 `0700`，密钥文件 `0600`）：
- `.wx_exporter_keys.json`：已验证通过的数据库密钥与 V2 图片凭据缓存
- `decrypted_cache/`：解密后的明文 SQLite 数据库与 `.media_cache/` 媒体转码缓存
- `exports/`：通过网页“保存到本机数据目录”或命令行默认输出保存的导出文件

可通过环境变量自定义外部数据目录：

```bash
export WX_EXPORTER_DATA_DIR="/your/custom/safe/dir"
```

---

## 项目目录结构

```text
wechat-text-exporter/
├── app.py                        # 统一入口（ui / demo / list / export / decrypt）
├── build_app.py                  # 跨平台 PyInstaller 发行打包脚本
├── start_mac.command             # macOS 双击启动脚本
├── start_win.bat                 # Windows 双击启动脚本
├── scripts/
│   └── mac_get_key.sh            # macOS 辅助取密脚本
├── third_party/                  # 可选第三方取密模块扩展槽位说明
├── demo_data/
│   └── demo_wechat.db            # 内置安全脱敏示例库
├── tests/
│   ├── test_exporter.py          # 导出引擎、Web API、端口自愈与打包环境测试
│   ├── test_mac_decrypt.py       # SQLCipher 3/4 加解密、外置目录与跨平台调度测试
│   └── test_media.py             # .dat 解密、zstd 解压与媒体接口测试
└── wx_exporter/
    ├── web_ui.py                 # 本地线程 HTTP 服务、API 路由与端口冲突自愈
    ├── static/index.html         # 零构建单页交互前端（气泡预览/分析/灯箱/音视频）
    ├── data_paths.py             # 跨平台外部运行目录解析与旧数据自动迁移
    ├── discovery.py              # 本机微信数据源与 iPhone 备份智能发现
    ├── decryptor.py              # SQLCipher 3/4 页面验证与批量快速解密
    ├── key_store.py              # 密钥安全读写（0600 权限控制）
    ├── mac_key_extractor.py      # macOS chatlog-keeper 取密与校验集成
    ├── mac_provider.py           # 第三方取密结果（all_keys.json / key 文件）自动适配
    ├── win_key_extractor.py      # Windows 进程只读内存扫描取密（ctypes）
    ├── sqlite_adapter.py         # 微信 4.x / 3.x / iOS 备份数据库统一读取适配
    ├── http_adapter.py           # chatlog 本地 HTTP 服务适配器
    ├── contact_resolver.py       # 联系人备注、昵称、群名与 protobuf 解析
    ├── parsers.py                # XML/引用/系统消息解析、zstd 解压、媒体元数据提取
    ├── media_resolver.py         # 图片 .dat 解密、SILK->WAV 转码、视频与缩略图读取
    ├── exporter.py               # 消息去重过滤与 TXT/JSONL/CSV/MD 渲染保存
    └── analytics.py              # 发言排行、时段分布、关键词提取与报告生成
```

---

## 运行自动化测试

```bash
python3 -m unittest discover -s tests -v
```

测试全部使用临时目录（`tempfile.TemporaryDirectory`）与合成加密测试数据，不会读取或修改真实用户的微信数据目录。

---

## 常见问题（FAQ）

1. **为什么图片提示需要 V2 密钥解锁，或部分老图片/老语音打不开？**
   - 新版微信对本地 `.dat` 图片采用了 V2 AES+XOR 加密；工具会优先尝试从本机 `kvcomm` 缓存中自动读取 UIN 并派生密钥，无法自动命中时在页面顶部输入数字 UIN 或 16 位图片密钥即可解锁。
   - 若历史图片/语音/视频当年在电脑版微信中未点击加载查看过原图或未播放收听，本地硬盘上可能本来就没有缓存源文件，界面会保留占位提示。
2. **macOS「一键安全取密」为什么提示需要退出并重启微信？**
   - 由于 macOS 启用了 SIP 与代码签名强化机制，工具不会修改官方微信本体或要求关闭 SIP，而是通过独立的私有调试副本完成一次只读提取；密钥保存后即可切换回正常使用。
3. **工具会上传我的聊天记录或密钥吗？**
   - 不会。服务端仅绑定本机回环地址 `127.0.0.1`，代码全程无任何外网请求。

---

## 免责声明

本工具仅用于个人合法拥有的本地微信聊天记录备份、整理、个人数据分析与迁移归档。请勿将其用于任何未经授权获取他人隐私数据的行为；使用本工具产生的一切数据存储与处理均由使用者本人在本地独立控制与负责。
