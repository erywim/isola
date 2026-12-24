# Isola

English | [简体中文](./README.md)

> A macOS multi-platform AI account & dedicated-IP isolation hub built with Tauri v2, React, Rust, and `sing-box`.

Isola provides **one-account-per-dedicated-IP, fail-closed, zero-direct-leak** local proxy orchestration and process isolation for **Claude Code**, **Antigravity**, and optional **Docker hardware isolation slots** and **Magpie** setups. It unifies node pool management, per-account local SOCKS5/HTTP gateways, kernel-level network sandboxing, 24/7 health monitoring with automatic Clash detour failover, and per-node/per-IP traffic analytics with 90-day daily history curves.

---

## Key Features

### 1. Multi-Layer Fail-Closed Guards (L1 – L4)
- **L1 Process Kernel Sandbox (`sandbox-exec`)**: Wraps isolated `claude` CLI sessions and Antigravity split-routed processes with macOS Seatbelt profiles that restrict outbound network access strictly to their assigned `127.0.0.1:<port>`.
- **L2 Host Firewall Integration**: Generates signed-binary **LuLu** outbound rules and supports an optional root `pf` anchor daemon (`com.apple/claude-proxy-hub`) to block accidental direct connections if a proxy drops.
- **L3 Clash Verge Rule Guard**: Injects clearly delimited routing guards into Clash Verge `Script.js` so protected AI traffic is not accidentally misrouted.
- **L4 Sandboxed `sing-box` with Zero `direct` Outbound**: Runs `sing-box` itself under `sandbox-exec` whitelisted only to configured upstream servers and loopback ports, enforcing strict 1:1 `inbound → outbound` bindings, zero `direct` outbound fallback, and telemetry domain blocking.

### 2. Multi-Platform Accounts & Isolation
- **Parallel Claude Code Accounts**: Assigns each account an isolated `CLAUDE_CONFIG_DIR`, separate macOS Keychain credential slot, dedicated loopback proxy port, and isolated Chrome profile (or fingerprint-browser copy-link mode), with `claude-<alias>` launchers and one-click default `claude` shim switching.
- **Antigravity Split-Sandbox Guard**: Locks `agy` CLI and the desktop app's Language Server onto your selected dedicated node via `isola-ag-launch` and a managed `~/.zshrc` block, automatically surviving app self-updates and restoring original binaries cleanly when toggled off.
- **Docker Hardware Isolation Slots (Optional)**: Packages an isolated hardware fingerprint, an in-container fail-closed `sing-box`, and a node-proxied Linux `claude` installation inside dedicated Docker containers.
- **Unified IP Node Pool**: Imports and parses `VMess`, `VLESS`, `Trojan`, `Shadowsocks`, `Hysteria2`, `SOCKS5`, and `HTTP` residential proxies; supports optional Clash detour chaining, standalone local SOCKS5 gateways, IP purity/latency probing, and an embedded proxy-isolated checker view.

### 3. 24/7 Health Monitoring, Auto-Failover & Traffic Analytics
- **Live Health Sweep & Instant Clash Detour Failover**: Probes every active port and Clash detour every 30 seconds over real proxy paths. When a Clash detour node goes offline or fails live checks, Isola immediately probes healthy candidates in the detour group and fails over automatically with anti-flapping cooldown.
- **Native macOS Notifications with Deep-Link Routing**: Sends alerts through `UNUserNotificationCenter`; clicking a notification brings Isola to the foreground and navigates directly to the affected node detail view.
- **Per-Node, Per-Exit-IP & Hardware-Slot Traffic Tracking**: Aggregates live upload/download speeds, today/all-time totals, per-exit-IP breakdowns, and persistent **90-day daily traffic history curves** across both host `sing-box` and Docker hardware slots.

---

## Architecture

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

## Requirements & Optional Integrations

- **OS**: macOS 13.0 (Ventura) or later (Apple Silicon & Intel; embedded proxy-isolated WebView checkers require macOS 14.0+).
- **Build Toolchain** (when building from source):
  - Xcode Command Line Tools (`xcode-select --install`)
  - Rust (`stable`)
  - Node.js 22+ and `pnpm`
- **Runtime Proxy Core (`sing-box`)**: To keep this MIT repository clean and lightweight, **`sing-box` binaries are not bundled in the repository or app bundle**. On first launch, use the **Preflight** view to download and verify the official architecture-matched binary directly from [SagerNet GitHub Releases](https://github.com/SagerNet/sing-box/releases).

### Optional External Tools

| Tool | Purpose | Required? |
| --- | --- | --- |
| **Clash Verge Rev** | Upstream detour chaining for residential proxies, L3 rule guard, and automatic detour failover | Optional |
| **LuLu Firewall** | Outbound firewall rules preventing direct `claude` egress (L2 guard) | Recommended |
| **Google Chrome / AdsPower** | Isolated browser profiles for OAuth sign-in and IP verification | Optional |
| **Docker Desktop / OrbStack** | Runs optional Docker Hardware Isolation Slots | Optional |
| **Magpie** | Multi-account local gateway bridge and proxy synchronization | Optional |

---

## Build & Test from Source

```bash
# 1. Clone and install frontend dependencies
git clone https://github.com/erywim/isola.git
cd isola
pnpm install

# 2. Run in development mode
pnpm tauri dev

# 3. Verify frontend build & Rust compilation
pnpm build
cargo check --manifest-path src-tauri/Cargo.toml --tests

# 4. Run unit tests (CI-safe; host-dependent live smoke tests are marked #[ignore])
cargo test --manifest-path src-tauri/Cargo.toml --lib

# 5. (Optional) Run local host-dependent smoke tests
cargo test --manifest-path src-tauri/Cargo.toml --lib -- --ignored

# 6. Build macOS .app bundle (output: src-tauri/target/release/bundle/macos/Isola.app)
pnpm tauri build
```

### Opening Unsigned Community Builds (macOS Gatekeeper)

If you download an un-notarized community `.app` / `.dmg`, macOS Gatekeeper may warn that the app cannot be verified. After confirming the build came from official Releases or your own local build, remove the quarantine attribute:

```bash
xattr -cr /Applications/Isola.app
```

---

## System Paths & Permissions Transparency

Isola only touches system locations outside its data directory when you explicitly enable the corresponding guard. All injected blocks carry begin/end markers and are fully reversible from the UI or via the cleanup commands below:

| Feature | System Paths Touched | Notes |
| --- | --- | --- |
| App state & runtime binaries | `~/Library/Application Support/ClaudeProxyHub/` | Stores `state.json`, `traffic-stats.json`, downloaded `sing-box`, per-account `CLAUDE_CONFIG_DIR`, and logs |
| Background LaunchAgents | `~/Library/LaunchAgents/local.claude-proxy-hub.singbox.plist`<br>`~/Library/LaunchAgents/local.claude-proxy-hub.browser-broker.plist` | Optional user-level autostart for `sing-box` and browser proxy broker |
| L2 `pf` Guard (optional) | `/Library/LaunchDaemons/local.claude-proxy-hub.pfguard.plist`<br>`/Library/Application Support/ClaudeProxyHubGuard/` | Installed only on explicit admin prompt; manages the `com.apple/claude-proxy-hub` pf anchor |
| Claude CLI Shim (optional) | `~/.local/bin/claude`, `~/.local/bin/claude-<alias>` | Backs up any pre-existing `claude` binary and supports one-click restore |
| Antigravity Guard (optional) | `~/.zshrc` (`# >>> isola antigravity >>>` block)<br>`/Applications/Antigravity.app/Contents/Resources/bin/` | Active only while Antigravity node routing is enabled; toggling it off restores original binaries (requires macOS App Management permission) |
| Clash Verge Guard (optional) | Clash Verge global `Script.js` (`// >>> claude-proxy-hub guard` block) | Active only when L3 Clash Guard or Antigravity Clash routing is enabled |

### Complete Uninstall & Revert

1. Recommended first step inside Isola: disable Antigravity node routing, uninstall the `pf` guard, restore the previous `claude` shim, remove Clash guard rules, and stop the engine.
2. To purge all remaining background jobs and files from Terminal:

```bash
# 1. Unload and remove user LaunchAgents
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/local.claude-proxy-hub.singbox.plist 2>/dev/null || true
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/local.claude-proxy-hub.browser-broker.plist 2>/dev/null || true
rm -f ~/Library/LaunchAgents/local.claude-proxy-hub.singbox.plist \
      ~/Library/LaunchAgents/local.claude-proxy-hub.browser-broker.plist

# 2. If L2 pf guard was installed, unload LaunchDaemon and flush the anchor (requires sudo)
sudo launchctl bootout system /Library/LaunchDaemons/local.claude-proxy-hub.pfguard.plist 2>/dev/null || true
sudo pfctl -a "com.apple/claude-proxy-hub" -F all 2>/dev/null || true
sudo rm -rf /Library/LaunchDaemons/local.claude-proxy-hub.pfguard.plist \
            "/Library/Application Support/ClaudeProxyHubGuard"

# 3. Remove managed Antigravity block from ~/.zshrc (if present)
sed -i '' '/# >>> isola antigravity >>>/,/# <<< isola antigravity <<</d' ~/.zshrc 2>/dev/null || true

# 4. Remove app data and application bundle (warning: deletes saved nodes and traffic history)
rm -rf ~/Library/Application\ Support/ClaudeProxyHub
rm -rf /Applications/Isola.app
```

---

## Security & Contributing

- Please report security vulnerabilities or proxy-leak bypasses privately per [SECURITY.md](./SECURITY.md).
- Contributions are welcome! See [CONTRIBUTING.md](./CONTRIBUTING.md) for development setup, architecture layout, and PR guidelines.

---

## Disclaimer & License

- **Disclaimer**: Isola is a local proxy orchestration and environment isolation utility intended for legitimate software engineering, network isolation, and privacy workflows. Users are solely responsible for complying with applicable laws and the Terms of Service of any third-party AI platforms they access.
- **License**: Licensed under the [MIT License](./LICENSE). External third-party binaries downloaded at runtime (`sing-box`, `LuLu`, etc.) remain subject to their respective upstream licenses.
