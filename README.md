# Isola

[English](./README_EN.md) | 简体中文

> macOS 多平台 AI 账号独享 IP 隔离与代理安全中枢（基于 Tauri v2 + React + Rust + `sing-box`）。

Isola 为 **Claude Code**、**Antigravity** 及可选的 **Docker 硬件隔离槽**、**Magpie** 提供**“一账号一独享出口 IP、Fail-Closed 零直连兜底”**的本地代理与进程隔离方案：统一管理节点池、本地 SOCKS5/HTTP 端口、内核级网络沙箱、24/7 健康巡检与 Clash 跳板自动故障切换、实时流量统计与 90 天历史曲线。

---

## 核心特性

### 1. 多层 Fail-Closed 安全护栏（L1 – L4）
- **L1 进程内核沙箱 (`sandbox-exec`)**：为隔离启动的 `claude` CLI 与 Antigravity 分流进程注入 Seatbelt 规则，仅允许访问其绑定的本地 `127.0.0.1:<port>`，阻止绕过代理直连外网。
- **L2 本机防火墙联动**：支持一键生成/更新 **LuLu** 规则，并可选安装常驻 `pf` 锚点护栏（`com.apple/claude-proxy-hub`），在代理断开时拦截高风险直连流量。
- **L3 Clash Verge 规则守护**：在已启用 Clash Verge 的环境中，以带边界标记的区块注入路由规则，确保目标 AI 流量不被误分流。
- **L4 `sing-box` 自身沙箱与零 `direct` 出站**：以 `sandbox-exec` 约束 `sing-box` 仅可连接配置白名单内的上游服务器/回环端口，配置内严格一对一 `inbound → outbound`、无 `direct` 出站，并拦截遥测域名。

### 2. 多平台账号与隔离环境
- **Claude Code 多账号并行**：为每个账号分配独立 `CLAUDE_CONFIG_DIR`、独立 macOS Keychain 凭据槽位、独立本地代理端口与隔离浏览器 Profile（或指纹浏览器链接模式）；支持 `claude-<别名>` 多开与默认 `claude` 垫片切换。
- **Antigravity 分流沙箱护栏**：通过 `isola-ag-launch` 与受管 `~/.zshrc` 区块把 `agy` CLI 和桌面端 Language Server 锁定到所选独享节点，支持与 Clash Verge 共存及应用自更新后的自动接管/一键还原。
- **Docker 硬件隔离槽（可选进阶）**：在独立 Linux 容器内封装独立硬件指纹、容器内 `sing-box`（严格 Fail-Closed）与隔离版 `claude`（经节点代理下载，不走本机直连），支持挂载到多账号网关。
- **统一 IP 节点池**：支持导入/解析 `VMess` / `VLESS` / `Trojan` / `Shadowsocks` / `Hysteria2` / `SOCKS5` / `HTTP` 住宅代理，支持单节点开启 Clash 跳板链式转发、独立本地 SOCKS5 网关、IP 纯净度/延迟实测与内置隔离测速视图。

### 3. 24/7 实时监控、自动切换与流量统计
- **实时健康巡检与瞬时 Clash 故障切换**：后台每 30 秒通过真实代理链路心跳检测全部活跃端口与 Clash 跳板节点；当检测到 Clash 跳板下线或代理探测失败时，立即自动探测候选组并切换到健康节点（内置冷却防抖）。
- **macOS 原生通知与精准跳转**：通过 `UNUserNotificationCenter` 推送异常/自动切换通知，点击通知直接拉起 Isola 主窗口并定位至对应的故障节点详情，不再依赖 `osascript`。
- **分节点 / 分出口 IP / 硬件槽流量统计**：实时汇总宿主机与容器槽的上传/下载速率、今日与累计流量、按出口 IP 拆分明细，并持久化保留 **90 天按日流量历史曲线**（支持按今日/累计切换与定向清零）。

---

## 系统架构

```mermaid
flowchart TD
    UI["Isola Desktop UI (React + Tailwind v4)"] --> IPC["Tauri v2 IPC Commands (Rust)"]
    IPC --> State["AppState & Storage (state.json / traffic.json)"]
    IPC --> Engine["sing-box Manager (L4 sandbox-exec, 1:1 inbound -> outbound)"]
    IPC --> Monitor["24/7 Health Monitor + Traffic Collector"]
    Monitor --> Notify["macOS UserNotifications + Menu Bar Tray"]
    Monitor --> Failover["Clash API Auto-Failover (Mihomo)"]

    Claude["Claude Code Accounts (L1 sandbox-exec + ~/.local/bin/claude)"] --> Engine
    AG["Antigravity CLI / Language Server (Split Sandbox Guard)"] --> Engine
    Docker["Optional Docker Hardware Slots (Isolated Container sing-box)"] --> Upstreams
    Engine --> Upstreams["Dedicated Proxy Nodes / Clash Detour"]
    PF["Optional L2 pf Anchor & LuLu Rules"] -.-> Claude
    PF -.-> AG
```

---

## 环境要求与可选集成

- **操作系统**：macOS 13.0 (Ventura) 及以上（Apple Silicon 与 Intel 均支持；应用内隔离 WebView 代理检测需要 macOS 14.0+）。
- **开发依赖**（仅从源码编译需要）：
  - Xcode Command Line Tools (`xcode-select --install`)
  - Rust toolchain (`stable`, `rustc` / `cargo`)
  - Node.js 22+ 与 `pnpm`
- **运行时内核 (`sing-box`)**：为遵循 MIT 协议与仓库轻量化，**本仓库不内嵌 `sing-box` 二进制文件**。首次启动 Isola 后，可在「环境引导」页一键从 [SagerNet 官方 Release](https://github.com/SagerNet/sing-box/releases) 下载对应架构的官方二进制并校验。

### 可选外部集成（均非强制）

| 外部工具 | 作用 | 是否必需 |
| --- | --- | --- |
| **Clash Verge Rev** | 为住宅代理提供前置跳板、Antigravity L3 规则联动与故障自动切节点 | 可选（直连节点无需安装） |
| **LuLu Firewall** | macOS 出站防火墙，防止 `claude` 绕过代理直连（L2 护栏） | 推荐 |
| **Google Chrome / AdsPower** | OAuth 登录与 IP 检测时的独立隔离浏览器环境 | 可选（任选其一） |
| **Docker Desktop / OrbStack** | 运行高级「Docker 硬件隔离槽」容器 | 可选 |
| **Magpie** | 多账号本地网关桥接与代理同步 | 可选 |

---

## 从源码构建与测试

```bash
# 1. 克隆仓库并安装前端依赖
git clone https://github.com/erywim/isola.git
cd isola
pnpm install

# 2. 开发模式运行（热重载前端 + Rust 后端）
pnpm tauri dev

# 3. 仅校验前端构建与 Rust 编译
pnpm build
cargo check --manifest-path src-tauri/Cargo.toml --tests

# 4. 运行单元测试（离线/CI 安全，跳过依赖本机环境的实时冒烟测试）
cargo test --manifest-path src-tauri/Cargo.toml --lib

# 5. （可选）在本机运行需要真实环境的冒烟测试
cargo test --manifest-path src-tauri/Cargo.toml --lib -- --ignored

# 6. 构建 macOS .app 安装包（产物位于 src-tauri/target/release/bundle/macos/Isola.app）
pnpm tauri build
```

### 首次运行未签名安装包（Gatekeeper 说明）

社区发布的 `.app` / `.dmg` 如未经过 Apple Developer ID 公证，macOS 可能会提示“已损坏”或“无法验证开发者”。确认安装包来自官方 Release 或本地自行编译后，可执行：

```bash
xattr -cr /Applications/Isola.app
```

---

## 系统权限与修改路径透明说明

由于 Isola 的职责是做网络与进程级隔离护栏，它在你**主动启用对应功能**时会读写以下明确路径。所有系统级修改均带边界标记，支持在应用内一键关闭或按下方命令彻底清理：

| 功能模块 | 触及路径 | 用途说明 |
| --- | --- | --- |
| 应用状态与二进制 | `~/Library/Application Support/ClaudeProxyHub/` | 保存节点配置、`state.json`、`traffic-stats.json`、下载的 `sing-box` 二进制、各账号独立 `CLAUDE_CONFIG_DIR` 与日志 |
| 后台引擎自启 | `~/Library/LaunchAgents/local.claude-proxy-hub.singbox.plist`<br>`~/Library/LaunchAgents/local.claude-proxy-hub.browser-broker.plist` | 用户级 LaunchAgent，用于开机自启代理引擎与浏览器代理桥接 |
| L2 `pf` 护栏（可选） | `/Library/LaunchDaemons/local.claude-proxy-hub.pfguard.plist`<br>`/Library/Application Support/ClaudeProxyHubGuard/` | 仅在用户点击安装 `pf` 护栏并输入管理员密码后创建，用于加载 `com.apple/claude-proxy-hub` 锚点规则 |
| Claude CLI 垫片（可选） | `~/.local/bin/claude`、`~/.local/bin/claude-<alias>` | 代理入口垫片；安装前会备份原有 `claude`，可在界面一键还原 |
| Antigravity 护栏（可选） | `~/.zshrc`（`# >>> isola antigravity >>>` 标记区块）<br>`/Applications/Antigravity.app/Contents/Resources/bin/` | 仅在开启「Antigravity 走节点」时生效；关闭开关会自动还原原始二进制（因此需要 macOS「App 管理」权限） |
| Clash Verge 护栏（可选） | Clash Verge 全局扩展 `Script.js`（`// >>> claude-proxy-hub guard` 区块） | 仅在主动应用 L3 Clash 护栏或 Antigravity 路由时注入，卸载/关闭时按标记区块完整移除 |

### 完全卸载与还原

1. 建议先在 Isola 界面中依次点击：关闭「Antigravity 走节点」、卸载 `pf` 护栏、还原旧版 `claude` 垫片、移除 Clash 护栏并停止引擎。
2. 如需通过终端一键彻底清理全部残留文件与后台项：

```bash
# 1. 卸载用户级 LaunchAgents
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/local.claude-proxy-hub.singbox.plist 2>/dev/null || true
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/local.claude-proxy-hub.browser-broker.plist 2>/dev/null || true
rm -f ~/Library/LaunchAgents/local.claude-proxy-hub.singbox.plist \
      ~/Library/LaunchAgents/local.claude-proxy-hub.browser-broker.plist

# 2. 若曾安装过 L2 pf 护栏，卸载 LaunchDaemon 并清空锚点（需 sudo）
sudo launchctl bootout system /Library/LaunchDaemons/local.claude-proxy-hub.pfguard.plist 2>/dev/null || true
sudo pfctl -a "com.apple/claude-proxy-hub" -F all 2>/dev/null || true
sudo rm -rf /Library/LaunchDaemons/local.claude-proxy-hub.pfguard.plist \
            "/Library/Application Support/ClaudeProxyHubGuard"

# 3. 清理 ~/.zshrc 中受管的 Antigravity 区块（如有）
sed -i '' '/# >>> isola antigravity >>>/,/# <<< isola antigravity <<</d' ~/.zshrc 2>/dev/null || true

# 4. 清理应用数据目录与安装包（注意：会删除本地节点与流量历史）
rm -rf ~/Library/Application\ Support/ClaudeProxyHub
rm -rf /Applications/Isola.app
```

---

## 安全策略与贡献

- 如发现安全漏洞或代理泄漏绕过风险，请参阅 [SECURITY.md](./SECURITY.md) 通过私密渠道报告。
- 欢迎提交 Issue 与 Pull Request，开发规范与代码目录说明请参阅 [CONTRIBUTING.md](./CONTRIBUTING.md)。

---

## 免责声明与开源协议

- **免责声明**：本项目为本地网络代理编排与多环境开发隔离工具，仅供合法合规的开发测试、网络隔离与隐私保护使用。请严格遵守所在地区法律法规及各 AI 服务商的服务条款（Terms of Service），使用本软件所产生的一切后果由使用者自行承担。
- **许可证**：基于 [MIT License](./LICENSE) 开源。外部按需下载的 `sing-box`、`LuLu` 等第三方组件分别遵循其各自的开源许可证。
