# Contributing to Isola

Thank you for your interest in contributing to **Isola**! This guide covers local setup, codebase layout, testing expectations, and PR conventions.

## Prerequisites

- **macOS 14.0+** (Apple Silicon or Intel)
- **Xcode Command Line Tools**: `xcode-select --install`
- **Rust (`stable`, 1.82+)**: installed via [rustup](https://rustup.rs/)
- **Node.js 22+** and **pnpm** (`corepack enable`)

## Local Development Setup

```bash
git clone https://github.com/erywim/isola.git
cd isola
pnpm install
pnpm tauri dev
```

Note: Isola intentionally does **not** bundle `sing-box` in the repository. On first launch, use the onboarding step (or **Preflight** tab) to download the official `sing-box` binary into `~/Library/Application Support/ClaudeProxyHub/bin/sing-box`. When setting `CLAUDE_HUB_HOME` to a scratch directory (e.g., `CLAUDE_HUB_HOME=/tmp/isola-dev pnpm tauri dev`), keep in mind that macOS LaunchAgents under `~/Library/LaunchAgents/` and `~/.local/bin/claude` are user-global and should not be enabled from a scratch directory if you also run a personal Isola install.

```bash
CLAUDE_HUB_HOME=/tmp/isola-dev pnpm tauri dev
```

## Codebase Layout

### Frontend (`src/`)
- `src/App.tsx`: Top-level layout, navigation, live health/traffic event subscriptions, notification click routing, and tray/window lifecycle hooks.
- `src/api.ts` & `src/types.ts`: Typed wrappers around Tauri `invoke` commands and shared TypeScript interfaces.
- `src/components/`: Feature views (`NodesView.tsx`, `AccountsView.tsx`, `AntigravityView.tsx`, `HardwareSlotsSection.tsx`, `PreflightView.tsx`, `DiagnosticsView.tsx`, `TrafficHistoryChart.tsx`, `NetCoffeeReportModal.tsx`).

### Rust Backend (`src-tauri/src/`)
- `lib.rs`: Application bootstrap, `ManagedState`, tray setup, 24/7 health monitor loop, and Tauri command registration.
- `commands/`: Tauri IPC command handlers split by domain:
  - `commands/nodes.rs` — IP node pool, local SOCKS5 gateways, probes, Clash detour switch, embedded checkers.
  - `commands/accounts.rs` — Claude accounts, Magpie bridge, preflight, diagnostics, security guards.
  - `commands/antigravity.rs` — Multi-provider service accounts and Antigravity Clash/sandbox routing.
  - `commands/hardware_slots.rs` — Optional Docker hardware isolation slots.
  - `commands/mod.rs` — Shared validation and reload helpers.
- `singbox.rs`: `sing-box` config generation, L4 `sandbox-exec` profile builder, fail-closed whitelist verifier, and process/LaunchAgent lifecycle.
- `accounts.rs`, `ag_guard.rs`, `antigravity.rs`, `hardware_slots.rs`, `magpie_bridge.rs`: Domain isolation engines.
- `installer.rs`: Preflight inspection, binary download/verification, L2 `pf` anchor guard, and L3 Clash guard.
- `notifications.rs` & `window_mgmt.rs`: Native macOS `UNUserNotificationCenter` FFI, notification planning/cooldown, window activation, and watchdog.
- `traffic.rs`: Per-node, per-exit-IP, and hardware-slot traffic aggregation with 90-day daily history persistence.
- `guard_spec.rs`, `models.rs`, `parser.rs`, `storage.rs`, `ip_checkers.rs`, `sys_fast.rs`: Shared invariants, models, proxy URI parser, atomic state persistence, and fast macOS helpers.

## Testing & Verification

Before opening a pull request, please verify:

```bash
# Type-check and build frontend
pnpm build

# Check Rust compilation (including tests)
cargo check --manifest-path src-tauri/Cargo.toml --tests

# Run offline / CI-safe unit tests
cargo test --manifest-path src-tauri/Cargo.toml --lib
```

Host-dependent smoke tests (such as `live_firewall_and_preflight_smoke` and `live_machine_antigravity_discovery_smoke`) are annotated with `#[ignore]` so CI stays deterministic. You can run them locally when touching firewall or Antigravity discovery logic:

```bash
cargo test --manifest-path src-tauri/Cargo.toml --lib -- --ignored
```

## Security & Code Guidelines

1. **Preserve fail-closed invariants**: Never introduce a `direct` outbound fallback for protected accounts, and keep `singbox::tests::test_verify_fail_closed_whitelist_rejects_tampering` and sandbox profile tests passing.
2. **Never leak secrets**: Ensure new credential fields are redacted in `AppState::redacted_for_ui()` and never printed in logs or error messages.
3. **Keep commits small and focused**: Follow Conventional Commits (e.g., `feat(nodes): ...`, `fix(sandbox): ...`, `refactor(backend): ...`, `docs: ...`).
4. **Do not commit binaries or personal state**: Never commit `sing-box` binaries, `state.json`, proxy URIs, or real email/IP credentials.
