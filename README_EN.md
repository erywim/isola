# Isola

English | [简体中文](./README.md)

> A macOS multi-platform AI account & dedicated-IP isolation hub built with Tauri v2, React, Rust, and `sing-box`.

Isola provides **one-account-per-dedicated-IP, fail-closed, zero-direct-leak** local proxy orchestration and process isolation for **Claude Code**, **Antigravity**, and optional **Docker hardware isolation slots** and **Magpie** setups. It unifies node pool management, per-account local SOCKS5/HTTP gateways, **one-click dedicated-IP isolated browser login**, kernel-level network sandboxing, 24/7 health monitoring with automatic Clash detour failover, and per-node/per-IP traffic analytics with 90-day daily history curves.

> [!IMPORTANT]
> **Compliance Notice**: Isola is strictly a free, open-source local network routing orchestration and process sandboxing utility for lawful engineering and research. It **does not provide, bundle, recommend, or sell any proxy nodes, VPN services, or circumvention tools**. Please read the full [Disclaimer & Compliance Notice](#disclaimer--compliance-notice) below before use and strictly comply with all applicable laws of the People's Republic of China and your local jurisdiction. If any use conflicts with applicable law, discontinue use and delete all copies immediately.

---

## Screenshots

> All screenshots below use synthetic demonstration data (RFC 5737 documentation IP ranges and placeholder accounts; no real user data is included).

### Multi-Account Claude Isolation & Docker Hardware Slots

![Isola Claude Accounts & Docker Hardware Isolation Slots](./docs/screenshots/claude-accounts.png)

### One-Click Dedicated-IP Isolated Browser Login (Antigravity)

![One-Click Dedicated-IP Isolated Chrome Login for Antigravity](./docs/screenshots/antigravity-browser-login.png)

### Unified IP Node Pool & 90-Day Traffic Analytics

![Isola Unified IP Node Pool & Traffic History Chart](./docs/screenshots/nodes-traffic.png)

| Multi-Source IP Purity & Risk Report | Antigravity Split-Sandbox Routing |
| :---: | :---: |
| ![Multi-Source IP Purity Report](./docs/screenshots/ip-risk-report.png) | ![Antigravity Split-Sandbox & Account Switching](./docs/screenshots/antigravity.png) |

| Preflight & L1–L4 Kernel Guards | Full-Chain Diagnostics & Live Proxy Logs |
| :---: | :---: |
| ![Preflight & L1-L4 Kernel Guards](./docs/screenshots/preflight-guards.png) | ![Full-Chain Diagnostics & Live sing-box Logs](./docs/screenshots/diagnostics-logs.png) |

---

## Key Features

### 1. Multi-Layer Fail-Closed Guards (L1 – L4)
- **L1 Process Kernel Sandbox (`sandbox-exec`)**: Wraps isolated `claude` CLI sessions and Antigravity split-routed processes with macOS Seatbelt profiles that restrict outbound network access strictly to their assigned `127.0.0.1:<port>`.
- **L2 Built-in System Firewall (`pf` Guard)**: Uses macOS native `pf` via a root LaunchDaemon anchor (`com.apple/claude-proxy-hub`) with **zero third-party firewall dependency (no LuLu required)**, blocking direct connections to Anthropic IP ranges even if a process bypasses the CLI shim.
- **L3 Clash Verge Rule Guard**: Injects clearly delimited routing guards into Clash Verge `Script.js` so protected AI traffic is not accidentally misrouted.
- **L4 Sandboxed `sing-box` with Zero `direct` Outbound**: Runs `sing-box` itself under `sandbox-exec` whitelisted only to configured upstream servers and loopback ports, enforcing strict 1:1 `inbound → outbound` bindings, zero `direct` outbound fallback, and telemetry domain blocking.

### 2. Multi-Platform Accounts & Isolation
- **One-Click Dedicated-IP Isolated Browser Login**: In the Antigravity view (as well as standalone Claude accounts and hardware isolation slots), pick any dedicated IP node and click the globe icon (`🌐`) to launch a hardened, proxy-locked Chrome window strictly through that IP for web login—without touching your daily browser. Before launch, Isola verifies loopback port ownership and blocks restricted regions, assigns a dedicated `--user-data-dir` cookie profile, aligns `TZ` timezone to the node's exit IP with `en-US` locale, and disables local DNS resolution, non-proxied WebRTC UDP, QUIC, DoH, and background sync. Running browser windows can be terminated from the UI, and Isola prompts you to close active isolated browsers before switching a node IP (concealed copy-link mode for fingerprint browsers is also supported).
- **Parallel Claude Code Accounts**: Assigns each account an isolated `CLAUDE_CONFIG_DIR`, separate macOS Keychain credential slot, dedicated loopback proxy port, and isolated Chrome profile (or fingerprint-browser copy-link mode), with `claude-<alias>` launchers and one-click default `claude` shim switching.
- **Antigravity Split-Sandbox Guard**: Locks `agy` CLI via `isola-ag-launch` and routes the desktop app's Language Server through a managed `~/.zshrc` (`ANTIGRAVITY_RESOLVING_ENVIRONMENT`) block and Clash Verge process rules onto your selected dedicated node—without ever modifying files inside `/Applications/Antigravity.app`, keeping its code signature, macOS Gatekeeper validation, and auto-updates intact.
- **Docker Hardware Isolation Slots (Optional)**: Packages an isolated hardware fingerprint, an in-container fail-closed `sing-box`, and a node-proxied Linux `claude` installation inside dedicated Docker containers.
- **Unified IP Node Pool**: Imports and parses `VLESS`, `VMess`, `SOCKS5`, and `HTTP` residential proxies; supports optional Clash detour chaining, standalone local SOCKS5 gateways, IP purity/latency probing, and an embedded proxy-isolated checker view.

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
    PF["L2 Built-in pf Anchor Guard"] -.-> Claude
    PF -.-> AG
```

---

## Requirements & Optional Integrations

- **OS**: macOS 14.0 (Sonoma) or later (Apple Silicon & Intel; embedded proxy-isolated WebView checkers require macOS 14+ `Network.framework`).
- **Build Toolchain** (when building from source):
  - Xcode Command Line Tools (`xcode-select --install`)
  - Rust (`stable`, 1.82+)
  - Node.js 22+ and `pnpm`
- **Runtime Proxy Core (`sing-box`)**: To keep this MIT repository clean and lightweight, **`sing-box` binaries are not bundled in the repository or app bundle**. On first launch, use the onboarding overlay or **Preflight** view to download and verify the official architecture-matched binary directly from [SagerNet GitHub Releases](https://github.com/SagerNet/sing-box/releases).

### Optional External Tools

| Tool | Purpose | Required? |
| --- | --- | --- |
| **Clash Verge Rev** | Upstream detour chaining for residential proxies, L3 rule guard, and automatic detour failover | Optional |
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

# 6. Build macOS .app bundle (output: src-tauri/target/release/bundle/macos/Isola.app; pass --bundles app,dmg to also build a DMG)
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
| Background LaunchAgents | `~/Library/LaunchAgents/local.claude-proxy-hub.singbox.plist`<br>`~/Library/LaunchAgents/local.claude-proxy-hub.split-relay.plist`<br>`~/Library/LaunchAgents/local.claude-proxy-hub.browser-broker.plist` | Optional user-level autostart for `sing-box`, persistent split-traffic relay, and browser proxy broker |
| L2 `pf` Guard (optional) | `/Library/LaunchDaemons/local.claude-proxy-hub.pfguard.plist`<br>`/Library/Application Support/ClaudeProxyHubGuard/` | Installed only on explicit admin prompt; manages the `com.apple/claude-proxy-hub` pf anchor |
| Claude CLI Shim (optional) | `~/.local/bin/claude`, `~/.local/bin/claude-<alias>` | Backs up any pre-existing `claude` binary and supports one-click restore |
| Antigravity Guard (optional) | `~/.local/bin/agy`, `~/.zshrc` (`# >>> isola antigravity >>>` block) | Active only while Antigravity node routing is enabled; never modifies `/Applications/Antigravity.app` bundle files, and cleanly restores `agy` / removes the shell block when toggled off |
| Clash Verge Guard (optional) | Clash Verge global `Script.js` (`// >>> claude-proxy-hub guard` block) | Active only when L3 Clash Guard or Antigravity Clash routing is enabled |

### Complete Uninstall & Revert

1. Recommended first step inside Isola: disable Antigravity node routing, uninstall the `pf` guard, restore the previous `claude` shim, remove Clash guard rules, and stop the engine.
2. To purge all remaining background jobs and files from Terminal:

```bash
# 1. Unload and remove user LaunchAgents
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/local.claude-proxy-hub.singbox.plist 2>/dev/null || true
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/local.claude-proxy-hub.split-relay.plist 2>/dev/null || true
launchctl bootout "gui/$(id -u)" ~/Library/LaunchAgents/local.claude-proxy-hub.browser-broker.plist 2>/dev/null || true
rm -f ~/Library/LaunchAgents/local.claude-proxy-hub.singbox.plist \
      ~/Library/LaunchAgents/local.claude-proxy-hub.split-relay.plist \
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

## Disclaimer & Compliance Notice

Please read all terms below carefully before downloading, cloning, building, modifying, or redistributing this project. **By using or redistributing Isola, you acknowledge that you have fully read, understood, and unconditionally accepted all terms and legal compliance obligations:**

1. **Legal Compliance & Strictly Prohibited Uses (Including PRC Laws)**
   - Isola is a free, non-commercial, open-source utility strictly for **local proxy configuration orchestration, process-level network sandboxing, and multi-environment development diagnostics**. It **does not provide, bundle, recommend, or sell any proxy servers, nodes, subscriptions, VPN services, third-party accounts, or any form of network circumvention or anti-detection service**.
   - This project is intended exclusively for **lawful software engineering, personal technical research, authorized enterprise/internal network environment isolation, and credential-leak prevention testing**.
   - **All users — including users located in the People's Republic of China — must strictly comply with the Cybersecurity Law of the PRC, the Data Security Law of the PRC, the Provisional Regulations of the PRC on the Management of International Networking of Computer Information Networks, the Public Security Administration Punishments Law of the PRC, the Criminal Law of the PRC, and all applicable laws and regulations of their jurisdiction.**
   - Using this project for any unlawful or unauthorized purpose is **strictly prohibited**, including without limitation:
     - Establishing or using unauthorized channels for international networking without lawful approval;
     - Operating unauthorized proxy/VPN services, cross-border acceleration, node reselling, or any paid/commercial unlawful networking service;
     - Circumventing national network supervision or organizational compliance audits, or intruding upon/disrupting computer information systems;
     - Disseminating unlawful content or engaging in any activity that harms national security, public interest, or the lawful rights of others.
2. **Non-Commercial Research Purpose & Prohibition on Unlawful Redistribution**
   - This project is published solely for technical study and exchange regarding local process sandboxing and routing isolation. The author conducts no commercial proxy, paid node, paid deployment, or profit-making operation based on this project, and neither knows nor controls how any user configures or routes their traffic.
   - **No individual or organization may modify, repackage, integrate, or redistribute this codebase as a commercial or unlawful proxy/circumvention tool.** All administrative, civil, or criminal liabilities arising from any modification, redistribution, deployment, or use belong solely to the acting party and bear no relation to the original author or contributors.
3. **Self-Assessment & Immediate Cessation Obligation**
   - Before downloading, building, deploying, or using this software, you must independently verify that your use case fully complies with **the laws of the PRC and your local jurisdiction**. If any feature or usage conflicts with applicable law, you must **immediately cease use and permanently delete the software, source code, and all local copies**.
4. **Third-Party Terms & Account Risk**
   - You are solely responsible for reviewing and complying with the Terms of Service (ToS) and Acceptable Use Policies (AUP) of Anthropic (Claude / Claude Code), Google (Antigravity), OpenAI, and your network service providers. Isola **makes no guarantee** that using it will prevent risk-control challenges, CAPTCHAs, rate limits, account suspensions, or subscription terminations; all consequences arising from account usage, proxy quality, misconfiguration, or provider policy changes remain solely your responsibility.
5. **"AS IS" Provision & System Modification / Low-Level API Risks**
   - Although Isola implements L1–L4 fail-closed guards to reduce accidental direct connections and cross-account credential mixing, the software is provided **"AS IS"**, without warranty of any kind, express or implied (including without limitation merchantability, fitness for a particular purpose, zero-leak guarantees, or uninterrupted operation).
   - When you explicitly enable guards or grant administrator / App Management permissions, Isola modifies the system and user paths documented above (such as `pf` anchors, LaunchAgents/LaunchDaemons, `~/.zshrc`, CLI shims, Clash Verge `Script.js`, and managed app launchers) and invokes low-level or private macOS interfaces (such as `sandbox-exec`, `libproc`, and `TCC` status checks). macOS upgrades, target app self-updates, or manual system changes may cause incompatibilities, blocked connectivity, or configuration conflicts. Back up critical configurations before use and review the **Complete Uninstall & Revert** instructions above.
6. **Local Privacy, External Services & Third-Party Components**
   - Isola itself contains **no analytics, telemetry, or cloud phone-home**. All configurations and traffic statistics stay local on your Mac. When you explicitly trigger component downloads or IP purity/latency probes, Isola sends requests to the respective upstream release hosts or third-party checker services, whose availability, accuracy, rate limits, and privacy policies are governed solely by their operators. External binaries downloaded on demand (such as `sing-box`, Chrome, or Docker) remain governed by their own upstream licenses or EULAs.
7. **No Affiliation, Trademarks & Limitation of Liability**
   - Isola is an independent open-source project and is **not affiliated with, endorsed by, sponsored by, or officially connected to** Anthropic, Claude, Google, Antigravity, OpenAI, SagerNet (`sing-box`), Clash Verge / Mihomo, Docker, Magpie, AdsPower, or any third-party IP checker website. All product names, logos, and trademarks mentioned belong to their respective owners and are used strictly for compatibility description.
   - To the maximum extent permitted by applicable law, in no event shall the authors or contributors be liable for any direct, indirect, incidental, special, exemplary, or consequential damages (including but not limited to data loss, account bans, network outages, proxy bandwidth costs, business interruption, or administrative/legal penalties) arising out of the use, misuse, or inability to use this software.

---

## License

Licensed under the [MIT License](./LICENSE). External third-party binaries downloaded at runtime (such as GPLv3-licensed `sing-box`) are not included in this repository or release bundles and remain subject to their respective upstream licenses.
