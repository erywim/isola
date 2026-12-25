# CLAUDE.md

Isola is a macOS (14.0+) Tauri v2 + React/Tailwind + Rust desktop app for multi-platform AI proxy and account isolation.

## 核心原则：极简低噪（Reduce Noise）

所有界面、文案、提示和交互改动必须优先**降噪**，遵循 macOS 系统设置的克制风格：

1. **一行一意，短文案**：每条设置或列表项最多「1 个短标题 + 1 句简短人话说明（尽量 ≤ 25 字）」，禁止整段说明书式解释或重复说明。
2. **控件即状态，少徽章**：开关（Toggle）或按钮本身已能表达开/关时，不要在旁边再叠加冗余状态标签（如「默认开启」「已加载」「已卸载」）。仅在**异常、冲突或需要用户手动介入**时才展示提示。
3. **隐藏底层实现术语**：UI 文案面向使用者结果，不要堆砌 `LaunchAgent`、`LaunchDaemon`、`RunAtLoad`、`KeepAlive`、`WatchPaths`、plist 完整路径、PID 等底层细节（仅诊断/日志页按需呈现）。
4. **扁平克制的卡片结构**：用「卡片外轻灰小标题 + 卡片内细分割线」分组，避免在卡片内部反复堆叠标题栏、副标题栏、状态底栏和常驻黄色警告框。
5. **反馈与日志克制**：Toast 只说结果或失败原因；常规成功动作不弹多余说明；不制造无意义的轮询刷新或重复告警。

## 交付习惯

- 完成影响应用界面的代码改动并验证通过后，**直接执行 `pnpm tauri build` 重新打包 `Isola.app`**，不要等用户再提醒打包。

## 常用命令

```bash
pnpm build                                              # 前端类型检查与打包
pnpm tauri dev                                          # 本地开发运行
pnpm tauri build                                        # 打包 macOS Isola.app
cargo check --manifest-path src-tauri/Cargo.toml --all-targets
cargo test --manifest-path src-tauri/Cargo.toml --lib   # 离线单元测试
```

## 目录速览

- `src/`: React + Tailwind 前端（`App.tsx`、`api.ts`、`types.ts`、`components/*View.tsx`）
- `src-tauri/src/`: Rust 后端（`lib.rs` 入口与常驻循环，`commands/` IPC 接口，`singbox.rs` 代理与沙箱，`installer.rs` 引导与 pf/Clash 护栏，`accounts.rs` / `ag_guard.rs` / `antigravity.rs` / `magpie_bridge.rs` / `hardware_slots.rs` 各隔离模块）

## 安全红线

- **Fail-Closed**：受保护账号绝不回退 `direct` 出站；改动路由或沙箱后必须保证 `singbox` 与 `accounts` 相关测试通过。
- **不泄露凭据**：新增敏感字段必须在 `AppState::redacted_for_ui()` 中脱敏，且不得写入日志或提交到仓库。
- **隔离提交**：工作区可能存在其他人的未提交改动，提交前先确认 `git status`，只暂存自己修改的文件。
