# Isola (macOS)

多平台 AI 账号独享 IP 隔离与代理安全中枢（支持 Claude Code、Antigravity、Magpie 及硬件隔离槽），面向 macOS，内置官方 `sing-box` 代理内核（免手动脚本），与 **Magpie**、**Orca** 及 **AdsPower 等指纹浏览器**无缝共存。

## 核心能力

1. **环境自动体检与一键引导**
   - 自动检测 `sing-box`、Claude Code 原生 CLI、透明垫片、LuLu 防火墙、LuLu 网络扩展、规则文件、浏览器与 Magpie 共存状态；
   - 缺少 `sing-box` → 一键从 SagerNet 官方 Release 下载匹配芯片架构的二进制并校验；
   - 缺少 **LuLu** → 一键从 Objective-See 官方 Release 下载 `.dmg`、校验 Apple 代码签名并安装到 `/Applications/LuLu.app`；
   - 一键按本机 `claude` 代码签名生成防直连 `lulu-rules.json`；
   - 检测到旧版 `~/claude-proxy` 时支持无损一键导入旧节点，不改动原 Docker 2080 端口。

2. **多账号独立 IP 并行 + 手动一键切换 + 与 Magpie 共存**
   - 每个官方账号自动分配独立 `CLAUDE_CONFIG_DIR`（独立 `.claude.json` 与独立 macOS Keychain 凭据槽位）、独立本地端口（`127.0.0.1:2081+`）和独立 Chrome Profile / AdsPower 复制链接模式；
   - 单 `sing-box` 实例严格一对一 `inbound → outbound` 路由，零 `direct` 出站、拦截 11 个遥测域名、支持单节点开启 Clash 跳板兜底（`detour + urltest`）；
   - Magpie 独占默认 `~/.claude`，官方账号启动时自动清除 Magpie 环境变量，**无需再断开 Magpie 开关即可并行运行**；
   - 支持专属命令 `claude-<别名>` 并行多开，也支持在界面一键切换默认 `claude`（适配 Orca）或快速更换绑定节点。

3. **多账号并发隔离一键实测**
   - 并发探测全部已绑定账号的出口 IP、归属地/ASN、Anthropic API 401 连通性与遥测拦截，校验 IP 唯一性、目录隔离与 Keychain 隔离。

## 开发与打包

```bash
# 开发模式运行
pnpm tauri dev

# 构建 macOS .app 安装包
pnpm tauri build
```
