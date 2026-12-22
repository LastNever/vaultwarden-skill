<div align="center">

# 🔐 Vaultwarden Skill

**面向 AI Agent 的跨平台、零明文暴露 Bitwarden / 自建 Vaultwarden 凭据管理 Skill**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B%20(仅标准库)-3776AB?logo=python&logoColor=white)](scripts/vault.py)
[![Platforms](https://img.shields.io/badge/OS-Windows%20%7C%20macOS%20%7C%20Linux%20(有头%20%26%20无头)-2ea44f)](#全平台与后端支持矩阵)
[![Backends](https://img.shields.io/badge/Backends-rbw%20%2B%20bw-175DDC?logo=bitwarden&logoColor=white)](#全平台与后端支持矩阵)
[![Agent Skills](https://img.shields.io/badge/Standard-Agent%20Skills%20(SKILL.md)-7c3aed)](SKILL.md)

[English](README.md) | **简体中文**

</div>

---

让你的 AI 编程助手（Claude Code、Kettu、Cursor、Codex、OpenClaw、Antigravity 等）安全、无感地使用 **Bitwarden** 或 **自建 Vaultwarden** 密码库 —— **全程不让任何一行明文密码进入大模型上下文、云端推理接口或对话日志。**

---

## 🚨 为什么 MCP 不适合 Bitwarden / Vaultwarden？

很多人第一反应是找一个 Bitwarden MCP Server，但实际落地会踩两个根本性的坑：

### 1. 安全模型硬伤：MCP 返回值会把密码明文直接喂给大模型

MCP 工具（如 `get_password`、`get_login`）的协议本质，是把查询结果作为 Tool Result **直接注入 LLM 的上下文窗口**：

```mermaid
flowchart LR
    subgraph BAD["❌ 常规 Bitwarden MCP Server"]
        direction LR
        V1[("Vaultwarden / Bitwarden")] -->|"明文密码"| M1["MCP Server"]
        M1 -->|"Tool Result（明文直出！）"| L1["大模型上下文 & 推理 API"]
        L1 -->|"落盘留存"| LOG1["对话历史 / 审计日志"]
    end

    subgraph GOOD["✅ Vaultwarden Skill（就地注入 · 零明文暴露）"]
        direction LR
        V2[("Vaultwarden / Bitwarden")] -->|"仅脱敏元数据"| A2["AI Agent / LLM"]
        A2 -->|"vault.py inject '条目' -- 命令"| S2["vault.py（本地子进程）"]
        V2 -.->|"凭据仅在本地内存流转"| S2
        S2 -->|"环境变量 / stdin 注入"| C2["目标命令（curl / docker / ssh）"]
        C2 -->|"输出自动 [REDACTED] 脱敏"| A2
    end
```

即便某些 MCP 在提示词里叮嘱模型“别把密码说出来”，**泄露在调用完成的那一刻就已经发生了**：
- 明文密码已经被发往模型服务商的推理接口；
- 明文已被写入本地会话记录（transcript）和日志，可能进入缓存；
- 不少 MCP 还要求在磁盘上建明文文件存放主密码和 API Secret（`*_FILE`）。

### 2. 生态兼容性硬伤：市面上绝大多数 Bitwarden MCP 根本连不上自建 Vaultwarden

| MCP Server 类型 | 代表项目 | 支持自建 Vaultwarden 吗？ | 能取个人密码库账号密码吗？ |
| :--- | :--- | :---: | :---: |
| **Bitwarden Public API 类** | `WYRE-AI`、`mrfentmen` | ❌ 不支持（企业组织管理 API） | ❌ 不能（只能查成员、群组、策略、审计日志） |
| **Secrets Manager (`bws`) 类** | `mguttmann/the-real-bitwarden` | ❌ 不支持（**Vaultwarden 不实现 `bws` 后端**） | ❌ 不能（独立付费企业产品） |
| **本地 `bw` 封装类** | `@foreverworks/mcp-bitwarden` | ⚠️ 勉强可用（依赖明文密码文件） | ⚠️ 能取 —— **但明文直接暴露给 LLM！** |
| **本 Skill（`vaultwarden-skill`）** | `LastNever/vaultwarden-skill` | ✅ **原生完美支持**（`rbw` + `bw`） | ✅ **仅就地注入消费，零明文暴露** |

> **核心设计原则**：AI Agent 只需要知道**有什么条目**（`search` / `get-meta`）以及**把哪个凭据注入给哪条命令**（`inject`），**永远不需要也不应该看到密码明文本身。**

---

## ✨ 核心特性

- **🔒 严格零暴露设计**：不提供任何明文 `get-password` 命令。密码仅在本地子进程内通过环境变量（`VAULT_SECRET`）或 `--stdin` 管道就地消费；非 TTY（Agent 调用）模式下，子进程输出还会自动将意外回显的密钥替换为 `[REDACTED]`。
- **⚡ 双后端自动适配（`rbw` + `bw`）**：
  - **Linux（有头桌面 & 无头服务器）/ macOS / WSL**：默认优先使用 **`rbw`**（Rust 编写、自带内存常驻 `rbw-agent`，响应极快），未装 `rbw` 时自动回退到官方 `bw`。
  - **Windows（原生）**：由于上游 [`doy/rbw#100`](https://github.com/doy/rbw/issues/100) 依赖 POSIX `daemonize`/Unix Socket 暂不支持原生 Windows，自动无缝切换为官方 **`bw` CLI**，对外命令与行为完全统一。
- **🤖 无感自动登录与解锁（含无头服务器）**：
  - 内置纯标准库实现的 **Assuan Pinentry 桥接器**（`scripts/rbw-pinentry`），精确对接 `doy/rbw` 协议（自动应答 `Master Password`、`API key client__id`、`API key client__secret`），并在收到 `SETERROR` 时立即熔断，避免错误密码反复重试触发封禁。
  - `bw` 后端全程通过 `--passwordenv` 与 `BW_CLIENTID`/`BW_CLIENTSECRET` 环境变量传参，主密码**绝不出现在命令行参数或 `ps` 进程列表中**。
- **🔑 全平台原生安全存储**：
  - **Windows**：纯 Python `ctypes` 直调 `Advapi32.dll` 读写 Windows 凭据管理器（DPAPI 加密，无需编译 C# 或 PowerShell）。
  - **macOS**：通过 `/usr/bin/security -i`（stdin 交互模式，不走命令行参数）读写 macOS Keychain。
  - **Linux 桌面版**：通过 `secret-tool` 接入 GNOME Keyring / KWallet。
  - **Linux 无头服务器**：优先支持 GPG 加密的 `pass`，或自动回退到 `0600` 权限锁定的凭据文件；容器/CI 场景支持 `VW_*` 环境变量覆盖。
- **🪶 零第三方依赖**：纯 Python 3.9+ 标准库实现，无需 `pip install` 或虚拟环境。

---

## 🖥️ 全平台与后端支持矩阵

| 运行环境 | 默认 CLI 后端 | 默认安全凭据库 | 自动解锁机制 |
| :--- | :---: | :---: | :--- |
| **Linux 无头服务器（SSH/CLI）** | `rbw` *（备选 `bw`）* | `pass`（GPG）→ `file`（`0600`） | 内置 `rbw-pinentry` Assuan 桥接 |
| **Linux 桌面（GNOME / KDE）** | `rbw` *（备选 `bw`）* | `secret-tool`（libsecret） | 内置 `rbw-pinentry` Assuan 桥接 |
| **macOS** | `rbw` *（备选 `bw`）* | macOS Keychain（`security`） | 内置 `rbw-pinentry` Assuan 桥接 |
| **Windows（WSL）** | `rbw` *（备选 `bw`）* | `pass` → `file`（`0600`） | 内置 `rbw-pinentry` Assuan 桥接 |
| **Windows（原生）** | `bw`（官方 CLI） | Windows 凭据管理器（DPAPI） | `bw unlock --passwordenv` |
| **CI / Docker 容器** | `rbw` 或 `bw` | `VW_*` 环境变量 | 临时内存注入，不落盘 |

---

## 📦 安装方式

### ⚡ 最省事：复制一句话发给你的 AI 自动装完

把下面这一句话直接发给 **Claude Code、Kettu、Cursor、Codex、OpenClaw 或 Antigravity**，AI 会全自动装好 Skill、自动安装适配当前系统的底层 CLI（`rbw` 或免 Node.js 的独立单文件版 `bw`，不需要管理员/`sudo` 权限），并跑通自检：

```text
帮我安装 https://github.com/LastNever/vaultwarden-skill 这个 Skill，自动运行 `vault.py install-cli` 装好当前系统合适的 CLI 后端并用 `vault.py doctor` 验证通过，最后把需要我在自己终端里运行的 `setup` 命令发给我。
```

> **安全说明**：AI 负责全自动安装和环境检查；只有最后一步 `setup`（输入 Vaultwarden 主密码 / API Key）由你**在自己的终端**执行，确保主密码绝不进对话。

### 手动命令行安装

```bash
# 1. 通过 Agent Skills CLI 安装 Skill（或手动 git clone）
npx skills add LastNever/vaultwarden-skill -g -y

# 2. 一键自动安装底层 CLI（自动适配系统，无需手动查包管理器）
#    - Linux / macOS：优先用包管理器装 `rbw`，无 sudo 时自动下载免 Node.js 独立版 `bw` 到托管 bin 目录
#    - Windows：直接从官方 Releases 下载独立 `bw.exe` 到 %APPDATA%\vaultwarden-skill\bin（免管理员、免 Node.js）
python3 scripts/vault.py install-cli
```

<details>
<summary>手动安装底层 CLI 命令（可选，仅在你想自行管理包时使用）</summary>

- **Linux（推荐 `rbw`）**：
  ```bash
  sudo apt install rbw        # Debian / Ubuntu（testing/forky）
  sudo pacman -S rbw          # Arch Linux
  sudo dnf install rbw        # Fedora / EPEL
  apk add rbw                 # Alpine
  cargo install --locked rbw  # 通用方式（Rust Cargo）
  ```
- **macOS（推荐 `rbw`）**：
  ```bash
  brew install rbw
  ```
- **Windows 原生（官方 `bw` CLI）**：
  ```powershell
  npm install -g @bitwarden/cli
  # 或：winget install Bitwarden.CLI / scoop install bitwarden-cli
  ```

</details>

---

## 🚀 引导式初始化与自动授权

在**你自己的终端**里运行一次配置向导（不要在 AI 对话里发密码）：

```bash
python3 scripts/vault.py setup
```

向导会自动完成：
1. 自动识别当前操作系统、是否有图形桌面、已安装的 CLI（`rbw`/`bw`）以及最优安全存储后端；
2. 引导填入 **服务地址**（官方 `https://vault.bitwarden.com` 或你的自建 Vaultwarden 地址）、**账号邮箱**、可选的 **Personal API Key** *（网页端 → 设置 → 安全 → 密钥，强烈推荐配置以实现免 CAPTCHA / 免 2FA 自动登录）* 和 **主密码**（隐藏输入）；
3. 将敏感凭据存入系统安全存储，将非敏感配置写入 `~/.config/vaultwarden-skill/config.json`（Windows 为 `%APPDATA%\vaultwarden-skill\config.json`）；
4. 自动配置 `rbw`（绑定 `scripts/rbw-pinentry`、自动 `register` / `login` / `unlock` / `sync`）或 `bw`（配置 server、API Key 登录、解锁并同步）。

运行自检命令确认状态：

```bash
python3 scripts/vault.py doctor
```

### 无头服务器 / 自动化免交互初始化

```bash
export VW_MASTER_PASSWORD="..."
export VW_CLIENT_ID="user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
export VW_CLIENT_SECRET="..."

python3 scripts/vault.py setup \
  --non-interactive \
  --server-url "https://vault.example.com" \
  --email "you@example.com" \
  --store pass
```

---

## 🛠️ 常用命令示例

### 脱敏检索（绝不返回密码）

```bash
# 搜索条目（仅返回 ID、名称、文件夹、用户名、URI）
python3 scripts/vault.py search "cloudflare"

# 查看单条目元数据（是否含密码/TOTP/备注、自定义字段名列表）
python3 scripts/vault.py get-meta "cloudflare-prod"
```

### 就地注入消费（零明文暴露）

```bash
# 1. Linux / macOS：将密码注入 $VAULT_SECRET
python3 scripts/vault.py inject "my-service-api" \
  --cmd 'curl -fsS -H "Authorization: Bearer $VAULT_SECRET" https://api.example.com/status'

# 2. Windows PowerShell：将密码注入 $env:VAULT_SECRET
python scripts/vault.py inject "my-service-api" \
  --cmd 'curl.exe -fsS -H "Authorization: Bearer $env:VAULT_SECRET" https://api.example.com/status'

# 3. 通过 stdin 管道直接传入（不经过 shell，最适合 docker login / gh auth）
python3 scripts/vault.py inject "ghcr-token" --stdin -- \
  docker login ghcr.io -u myuser --password-stdin

# 4. 同时注入密码、用户名和实时 TOTP 动态验证码
python3 scripts/vault.py inject "corp-vpn" \
  --field password --env-var VPN_PASS \
  --user-env VPN_USER \
  --totp-env VPN_OTP \
  --cmd './connect.sh'

# 5. 注入 Bitwarden 自定义字段
python3 scripts/vault.py inject "cloudflare-prod" \
  --field "field:api_token" \
  --env-var CLOUDFLARE_API_TOKEN \
  --cmd 'wrangler whoami'
```

### 多账号 Profile 切换

```bash
python3 scripts/vault.py --profile work setup
python3 scripts/vault.py --profile work search "aws"
```

---

## 🧪 运行测试

```bash
python3 -m unittest discover -s tests -v
```

---

## 📄 开源协议

[MIT](LICENSE)
