# Isola

[English](./README_EN.md) | 简体中文

> macOS 多平台 AI 账号独享 IP 隔离与代理安全中枢（基于 Tauri v2 + React + Rust + `sing-box`）。

Isola 为 **Claude Code**、**Antigravity** 及可选的 **Docker 硬件隔离槽**、**Magpie** 提供**“一账号一独享出口 IP、Fail-Closed 零直连兜底”**的本地代理与进程隔离方案：统一管理节点池、本地 SOCKS5/HTTP 端口、**一键按指定独享 IP 启动加固隔离浏览器登录**、内核级网络沙箱、24/7 健康巡检与 Clash 跳板自动故障切换、实时流量统计与 90 天历史曲线。

> [!IMPORTANT]
> **合规提示**：本项目仅为免费、开源的本地网络路由编排与进程沙箱隔离研究工具，**不提供、不内置、不推荐、不售卖任何代理节点、VPN 服务或翻墙/规避监管工具**。请在使用、编译或分发前务必完整阅读文末的[免责声明与合规告知](#免责声明与合规告知)，并严格遵守**中华人民共和国及使用者所在地全部适用法律法规**；如与当地法律冲突，请立即停止使用并删除全部副本。

---

## 界面预览

> 以下截图均由脱敏演示数据生成（使用 RFC 5737 文档保留 IP 段与示例账号，不含任何真实配置或个人信息）。

### Claude 多账号隔离与 Docker 硬件隔离槽

![Isola Claude 多账号隔离与硬件隔离槽](./docs/screenshots/claude-accounts.png)

### 一键指定独享 IP 启动隔离浏览器登录（Antigravity）

![一键指定独享 IP 启动 Antigravity 独立隔离 Chrome 登录](./docs/screenshots/antigravity-browser-login.png)

### IP 节点池与 90 天流量历史曲线

![Isola IP 节点池与流量统计曲线](./docs/screenshots/nodes-traffic.png)

| 多源并发 IP 纯净度与风险报告 | Antigravity 分流沙箱与多账号切换 |
| :---: | :---: |
| ![多源并发 IP 风险检测报告](./docs/screenshots/ip-risk-report.png) | ![Antigravity 分流配置与账号切换](./docs/screenshots/antigravity.png) |

| 环境引导与 L1–L4 内核护栏 | 全链路安全体检与实时代理日志 |
| :---: | :---: |
| ![环境引导与 L1-L4 内核防泄露护栏](./docs/screenshots/preflight-guards.png) | ![全链路安全体检与实时代理日志](./docs/screenshots/diagnostics-logs.png) |

---

## 核心特性

### 1. 多层 Fail-Closed 安全护栏（L1 – L4）
- **L1 进程内核沙箱 (`sandbox-exec`)**：为隔离启动的 `claude` CLI 与 Antigravity 分流进程注入 Seatbelt 规则，仅允许访问其绑定的本地 `127.0.0.1:<port>`，阻止绕过代理直连外网。
- **L2 系统级断网护栏（`pf`）**：内置 macOS 原生 `pf` 锚点护栏（`com.apple/claude-proxy-hub`，root LaunchDaemon 常驻，**免装 LuLu 等第三方防火墙**），在代理断开或进程绕过垫片时拦截本机直连 Anthropic 官方 IP 段。
- **L3 Clash Verge 规则守护**：在已启用 Clash Verge 的环境中，以带边界标记的区块注入路由规则，确保目标 AI 流量不被误分流。
- **L4 `sing-box` 自身沙箱与零 `direct` 出站**：以 `sandbox-exec` 约束 `sing-box` 仅可连接配置白名单内的上游服务器/回环端口，配置内严格一对一 `inbound → outbound`、无 `direct` 出站，并拦截遥测域名。

### 2. 多平台账号与隔离环境
- **一键指定 IP 启动隔离浏览器登录**：在 Antigravity（以及 Claude 独立账号、硬件隔离槽等）账号列表中，为账号选定任意独享 IP 节点后点击地球图标（`🌐`），即可一键启动严格绑定该节点出口 IP 的独立隔离 Chrome 完成网页登录，全程不触碰日常浏览器。每次启动前自动校验本地端口归属并拦截受限地区节点，自动分配独立 `--user-data-dir` Cookie 目录、按出口 IP 对齐 `TZ` 时区与 `en-US` 语言环境，并禁用本机 DNS 解析、WebRTC 非代理 UDP、QUIC、DoH 与后台同步；支持界面一键关闭浏览器，切换节点 IP 时也会自动提醒先关闭运行中的隔离浏览器（亦支持隐秘复制链接模式配合指纹浏览器使用）。
- **Claude Code 多账号并行**：为每个账号分配独立 `CLAUDE_CONFIG_DIR`、独立 macOS Keychain 凭据槽位、独立本地代理端口与隔离浏览器 Profile（或指纹浏览器链接模式）；支持 `claude-<别名>` 多开与默认 `claude` 垫片切换。
- **Antigravity 分流沙箱护栏**：通过 `isola-ag-launch` 沙箱启动器锁定 `agy` CLI，并通过受管 `~/.zshrc`（`ANTIGRAVITY_RESOLVING_ENVIRONMENT`）区块与 Clash Verge 进程规则将桌面版 `Antigravity.app` 的 Language Server 锁定到所选独享节点；全程不改动 `/Applications/Antigravity.app` 包内任何文件，完整保留应用代码签名、macOS Gatekeeper 校验与自动更新。
- **Docker 硬件隔离槽（可选进阶）**：在独立 Linux 容器内封装独立硬件指纹、容器内 `sing-box`（严格 Fail-Closed）与隔离版 `claude`（经节点代理下载，不走本机直连），支持挂载到多账号网关。
- **统一 IP 节点池**：支持导入/解析 `VLESS` / `VMess` / `SOCKS5` / `HTTP` 住宅代理，支持单节点开启 Clash 跳板链式转发、独立本地 SOCKS5 网关、IP 纯净度/延迟实测与内置隔离测速视图。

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
    PF["L2 Built-in pf Anchor Guard"] -.-> Claude
    PF -.-> AG
```

---

## 环境要求与可选集成

- **操作系统**：macOS 14.0 (Sonoma) 及以上（Apple Silicon 与 Intel 均支持，内嵌隔离 WebView 代理检测基于 macOS 14+ 原生 `Network.framework`）。
- **开发依赖**（仅从源码编译需要）：
  - Xcode Command Line Tools (`xcode-select --install`)
  - Rust toolchain (`stable`, 1.82+，`rustc` / `cargo`)
  - Node.js 22+ 与 `pnpm`
- **运行时内核 (`sing-box`)**：为遵循 MIT 协议与仓库轻量化，**本仓库不内嵌 `sing-box` 二进制文件**。首次启动 Isola 后，可在启动引导遮罩或「环境引导」页一键从 [SagerNet 官方 Release](https://github.com/SagerNet/sing-box/releases) 下载对应架构的官方二进制并校验。

### 可选外部集成（均非强制）

| 外部工具 | 作用 | 是否必需 |
| --- | --- | --- |
| **Clash Verge Rev** | 为住宅代理提供前置跳板、Antigravity L3 规则联动与故障自动切节点 | 可选（直连节点无需安装） |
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

# 6. 构建 macOS .app 安装包（产物位于 src-tauri/target/release/bundle/macos/Isola.app；如需同时生成 .dmg 可追加 --bundles app,dmg）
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
| 后台引擎自启 | `~/Library/LaunchAgents/local.claude-proxy-hub.singbox.plist`<br>`~/Library/LaunchAgents/local.claude-proxy-hub.split-relay.plist`<br>`~/Library/LaunchAgents/local.claude-proxy-hub.browser-broker.plist` | 用户级 LaunchAgent，用于开机自启代理引擎、日常分流中继与浏览器代理桥接 |
| L2 `pf` 护栏（可选） | `/Library/LaunchDaemons/local.claude-proxy-hub.pfguard.plist`<br>`/Library/Application Support/ClaudeProxyHubGuard/` | 仅在用户点击安装 `pf` 护栏并输入管理员密码后创建，用于加载 `com.apple/claude-proxy-hub` 锚点规则 |
| Claude CLI 垫片（可选） | `~/.local/bin/claude`、`~/.local/bin/claude-<alias>` | 代理入口垫片；安装前会备份原有 `claude`，可在界面一键还原 |
| Antigravity 护栏（可选） | `~/.local/bin/agy`、`~/.zshrc`（`# >>> isola antigravity >>>` 标记区块） | 仅在开启「Antigravity 走节点」时生效；不修改 `/Applications/Antigravity.app` 包内文件，关闭开关自动还原 `agy` 并移除受管区块 |
| Clash Verge 护栏（可选） | Clash Verge 全局扩展 `Script.js`（`// >>> claude-proxy-hub guard` 区块） | 仅在主动应用 L3 Clash 护栏或 Antigravity 路由时注入，卸载/关闭时按标记区块完整移除 |

### 完全卸载与还原

1. 建议先在 Isola 界面中依次点击：关闭「Antigravity 走节点」、卸载 `pf` 护栏、还原旧版 `claude` 垫片、移除 Clash 护栏并停止引擎。
2. 如需通过终端一键彻底清理全部残留文件与后台项：

```bash
# 1. 卸载用户级 LaunchAgents
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/local.claude-proxy-hub.singbox.plist 2>/dev/null || true
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/local.claude-proxy-hub.split-relay.plist 2>/dev/null || true
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/local.claude-proxy-hub.browser-broker.plist 2>/dev/null || true
rm -f ~/Library/LaunchAgents/local.claude-proxy-hub.singbox.plist \
      ~/Library/LaunchAgents/local.claude-proxy-hub.split-relay.plist \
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

## 免责声明与合规告知

请在使用、克隆、编译、修改或分发本项目前仔细阅读以下全部条款；**一旦下载、编译、运行或分发本软件，即视为你已完整阅读、充分理解并无条件接受本声明及全部合规义务**：

1. **法律合规与严格禁止用途（中华人民共和国法律法规特别告知）**
   - 本项目为免费、非商业化的开源软件，仅定位为**本地网络代理配置编排、进程级网络沙箱隔离与多开发环境诊断学习工具**。本项目**不提供、不内置、不推荐、不售卖任何代理服务器、节点、订阅链接、VPN 服务、第三方账号或任何形式的网络穿透、规避监管及风控绕过服务**。
   - 本项目仅限用于**合法合规的本地软件工程研发、个人技术学习与研究、已获合法授权的企业/内部网络环境隔离与防凭据泄露测试**。
   - **所有使用者（特别是位于中华人民共和国境内的使用者）须严格遵守《中华人民共和国网络安全法》《中华人民共和国数据安全法》《中华人民共和国计算机信息网络国际联网管理暂行规定》《中华人民共和国治安管理处罚法》《中华人民共和国刑法》以及使用者所在国家/地区的全部适用法律法规**。
   - **严禁**将本项目用于任何违反法律法规或监管规定的用途，包括但不限于：
     - 未经依法批准自行建立或使用非法信道进行国际联网（俗称“翻墙”）；
     - 从事非法网络代理经营、跨境网络加速、节点转售、账号代充或任何有偿违规网络服务；
     - 规避国家网络监管、绕过单位安全审计、侵入或干扰他人计算机信息系统；
     - 制作、复制、发布、传播违法违规信息，或从事任何损害国家安全、公共利益及他人合法权益的活动。
2. **纯开源学习定位与禁止非法二次分发**
   - 本项目仅用于计算机网络隔离、macOS 沙箱机制与本地路由编排的技术学习与交流。项目作者不依托本项目开展任何商业化代理、付费节点、代部署或牟利运营，亦无从知悉、更无法控制使用者的实际网络配置与流量去向。
   - **严禁**任何个人或组织基于本项目源码进行二次开发、重新打包、集成或包装为商业化违规代理/翻墙软件对外提供或传播。任何组织或个人因修改、分发、部署或使用本项目所产生的一切行政处罚、民事赔偿及刑事责任，均由实际行为人自行承担，与项目作者及贡献者无关。
3. **合规自查与立即停止使用义务**
   - 使用者在下载、编译、部署或使用本项目前，须自行核查并确认其具体使用场景完全符合**中华人民共和国及所在地现行有效法律法规**。若本项目的任何功能或你的使用方式与适用法律法规存在冲突，你必须**立即停止使用并彻底删除本软件、源码及全部本地副本**。
4. **第三方服务条款与账号风险**
   - 使用者须自行阅读并严格遵守 Anthropic（Claude / Claude Code）、Google（Antigravity）、OpenAI 以及所使用网络服务提供商的服务条款（Terms of Service）与可接受使用政策（AUP）。本项目**不承诺也不保证**能够规避任何平台的风控、人机验证、限流、封禁或订阅中止；因代理质量、配置方式、平台策略调整或账号行为引发的一切风险与损失均由使用者自行承担。
5. **按“现状”提供与系统修改/底层接口风险**
   - 尽管 Isola 设计了 L1–L4 多层 Fail-Closed 护栏以降低误直连与凭据串号风险，但本软件严格按**“现状（AS IS）”**提供，不附带任何明示或暗示的担保（包括但不限于绝对零泄露、零断网、适销性或特定用途适用性）。
   - 在你主动启用对应护栏或授权管理员/「App 管理」权限后，软件会写入或修改前文列明的系统与用户路径（如 `pf` 锚点、LaunchAgents/LaunchDaemons、`~/.zshrc`、CLI 垫片、Clash Verge `Script.js` 及受管应用启动器），并调用部分 macOS 底层/私有系统接口（如 `sandbox-exec`、`libproc`、`TCC` 状态检查）。macOS 大版本升级、目标应用自更新或手工修改系统规则均可能导致兼容性失效、网络阻断或配置冲突；建议在重要工作环境启用前做好备份，并知悉上方的「完全卸载与还原」步骤。
6. **本地隐私、外部服务与第三方组件**
   - Isola 本体**不包含任何统计上报、埋点遥测或云端回传**，所有配置与流量数据均仅存于本机。但当你主动触发「一键下载内核/工具」或「IP 纯净度检测 / 测速」时，软件会按你的操作向对应官方发布源或第三方检测服务发起网络请求，相关服务的可用性、准确性、限流策略及隐私政策由其各自运营方负责。按需下载的第三方组件（如 `sing-box`、Chrome、Docker 等）均遵循其各自的开源协议或最终用户许可协议。
7. **无官方关联、商标说明与责任限制**
   - 本项目为独立开源软件，与 Anthropic、Claude、Google、Antigravity、OpenAI、SagerNet（`sing-box`）、Clash Verge / Mihomo、Docker、Magpie、AdsPower 以及各第三方 IP 检测站**均无任何隶属、授权、赞助、合作或背书关系**。文档与界面中提及的商标、产品名和品牌均归其各自所有者所有，仅用于说明兼容性。
   - 在适用法律允许的最大范围内，项目作者及所有贡献者在任何情况下均不对因使用、滥用或无法使用本软件而产生的任何直接、间接、附带、特殊、衍生或惩罚性损害（包括但不限于数据丢失、账号封禁、网络中断、代理流量费用消耗、业务中断或行政/法律追责）承担任何法律或经济责任。

---

## 开源协议

本项目基于 [MIT License](./LICENSE) 开源。外部按需下载的第三方二进制组件（如 GPLv3 协议的 `sing-box` 等）不包含在本仓库与发布包中，并分别受其各自上游开源协议约束。
