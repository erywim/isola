//! Shared constants for the fail-closed network guard layers.
//!
//! Layer model (goal: a single failure => no network, never a direct connection):
//! - L1 per-process-tree kernel sandbox (`sandbox-exec`, generated in the shim): Claude and every
//!   child process may only open outbound sockets to `localhost:<own account port>` (+ unix sockets).
//!   Only covers processes launched through the shim/app; it protects against mistakes and ordinary
//!   tools, not against deliberately hostile code (that is what L2/L3 are for).
//! - L2 system pf guard (root LaunchDaemon): the backstop against hostile code / unsandboxed apps.
//!   Drops every packet from ANY process on this Mac to Anthropic's published IP ranges ONLY (plus a
//!   TEST-NET canary rule used for unprivileged liveness checks). Third-party hosts Claude Code also
//!   talks to (Sentry / Datadog / Statsig telemetry) are NOT in these ranges.
//! - L3 Clash guard: Claude/Anthropic domains are REJECTed inside Clash (rule mode only; launch gate
//!   blocks startup if Clash Verge is switched to global/direct mode) so no app can reach Anthropic
//!   through a Clash node or Clash DIRECT.
//! - L4 sing-box + Seatbelt kernel sandbox (`sandbox-exec`): strict 1:1 inbound->outbound, no
//!   direct/urltest/selector, final reject, and kernel-enforced socket confinement to only configured
//!   local listen ports, direct node ports, and loopback jump ports.
//!
//! The shim (bash, generated in accounts.rs) hardcodes the same values; keep them in sync.

/// macOS Bundle Identifier (must match `tauri.conf.json` `identifier`).
pub const APP_BUNDLE_ID: &str = "io.github.erywim.isola";

/// Root-owned directory holding the pf guard script, anchor rules and status file.
pub const PF_GUARD_DIR: &str = "/Library/Application Support/ClaudeProxyHubGuard";
/// Root-owned, world-readable status file rewritten by the guard daemon every run.
/// Format (one `key=value` per line): `ok=1|0`, `ts=<unix secs>`, `pf_enabled=1|0`, `anchor=1|0`.
pub const PF_GUARD_STATUS_FILE: &str = "/Library/Application Support/ClaudeProxyHubGuard/status";
pub const PF_GUARD_SCRIPT_FILE: &str = "/Library/Application Support/ClaudeProxyHubGuard/guard.sh";
pub const PF_GUARD_ANCHOR_FILE: &str = "/Library/Application Support/ClaudeProxyHubGuard/anchor.conf";
/// Root-only (600) file holding the guard's own `pfctl -E` enable-reference token.
pub const PF_GUARD_TOKEN_FILE: &str = "/Library/Application Support/ClaudeProxyHubGuard/token";
pub const PF_GUARD_DAEMON_LABEL: &str = "local.claude-proxy-hub.pfguard";
pub const PF_GUARD_DAEMON_PLIST: &str = "/Library/LaunchDaemons/local.claude-proxy-hub.pfguard.plist";
/// Sub-anchor under Apple's stock `anchor "com.apple/*"` in /etc/pf.conf (no edit of pf.conf needed).
pub const PF_GUARD_ANCHOR: &str = "com.apple/claude-proxy-hub";
/// Daemon re-asserts the anchor (and its own pf enable reference) every N seconds.
pub const PF_GUARD_INTERVAL_SECS: u32 = 5;
/// Status older than this is treated as "guard down" (several missed daemon runs).
pub const PF_GUARD_STATUS_MAX_AGE_SECS: i64 = 30;

/// TEST-NET-2 canary: the anchor contains `block return out quick proto tcp to CANARY port CANARY_PORT`.
/// An unprivileged `nc -z` to it gets an immediate "Connection refused" only while the anchor is live;
/// without the guard the SYN goes to an unroutable documentation address (times out, leaks nothing).
pub const PF_CANARY_IP: &str = "198.51.100.77";
pub const PF_CANARY_PORT: u16 = 7;

/// Anthropic published inbound ranges (api.anthropic.com, claude.ai, console). No legitimate process
/// on this Mac ever needs to connect to these directly: all Claude traffic goes to proxy servers.
pub const ANTHROPIC_BLOCK_V4: &[&str] = &["160.79.104.0/23"];
pub const ANTHROPIC_BLOCK_V6: &[&str] = &["2607:6bc0::/48", "2607:6bc0:11::/48"];

/// Out-of-sandbox browser broker (LaunchAgent watching the queue dir). Chrome cannot start inside the
/// L1 sandbox (its own seatbelt init fails), so sandboxed Claude only enqueues login URLs.
pub const BROWSER_BROKER_LABEL: &str = "local.claude-proxy-hub.browser-broker";
/// Persistent loopback split-traffic relay LaunchAgent (`127.0.0.1:22089`). Runs independently of
/// the Isola GUI so `sing-box`'s `via-clash` outbound stays reachable across GUI quit, crash,
/// atomic update, and macOS reboot.
pub const SPLIT_RELAY_LABEL: &str = "local.claude-proxy-hub.split-relay";

/// Domains REJECTed in Clash by the L3 guard.
pub const CLAUDE_REJECT_DOMAINS: &[&str] = &[
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "claudemcpcontent.com",
    "claudemcpclient.com",
];

// ---- Split routing ---------------------------------------------------------------------------
// Sessions that run tools (Claude shell, agy, Antigravity language server) talk to a "split" inbound:
// only Claude / Antigravity destinations take the residential node, everything else goes to the
// user's Clash. The destinations we protect are listed here; everything else is never enumerated.

/// An account / gateway port `P` has its split inbound on `P + SPLIT_PORT_OFFSET`.
pub const SPLIT_PORT_OFFSET: u16 = 20000;
/// Split inbound for sessions bound to no account (Magpie frontends): Claude is refused there.
pub const SHELL_SPLIT_PORT: u16 = 22080;
/// Built-in loopback split relay for non-protected everyday web traffic behind `via-clash`.
/// Forwards via local Clash when listening and falls back to direct when Clash is closed/absent,
/// keeping `sing-box` strictly fail-closed with zero `direct` outbound.
pub const SPLIT_RELAY_PORT: u16 = 22089;

pub fn split_port(port: u16) -> Option<u16> {
    port.checked_add(SPLIT_PORT_OFFSET)
}

/// Claude Code's telemetry, crash-report, and Statsig feature-gate hosts, refused on split
/// inbounds BEFORE Claude routing (`anthropic.com`) and BEFORE fallback to Clash (`via-clash`).
/// Multi-tenant vendor hosts (Datadog / Statsig / Bun) are NOT added to the system-wide Clash
/// rules so normal apps on the Mac keep working undisturbed.
pub const CLAUDE_TELEMETRY_HOSTS: &[&str] = &[
    "statsig.anthropic.com",
    "a-api.anthropic.com",
    "a-cdn.anthropic.com",
    "http-intake.logs.us5.datadoghq.com",
    "browser-intake-us5-datadoghq.com",
    "o1158394.ingest.us.sentry.io",
    "bun.report",
    "statsigapi.net",
    "statsigcdn.com",
    "featuregates.org",
    "featureassets.org",
    "prodregistryv2.org",
    "beyondwickedmapping.org",
];

/// Anthropic-exclusive telemetry hosts outside `CLAUDE_REJECT_DOMAINS`: safe to REJECT
/// system-wide in Clash without interfering with any non-Claude software on the Mac.
pub const CLAUDE_EXCLUSIVE_TELEMETRY_HOSTS: &[&str] = &[
    "o1158394.ingest.us.sentry.io",
];

/// Google-side destinations of Antigravity (model, sign-in, telemetry, updates).
pub const ANTIGRAVITY_DOMAINS: &[&str] = &[
    "googleapis.com",
    "google.com",
    "google",
    "goog",
    "google.dev",
    "gstatic.com",
    "googleusercontent.com",
    "withgoogle.com",
    "antigravity-cli-auto-updater-974169037036.us-central1.run.app",
    "antigravity-hub-auto-updater-974169037036.us-central1.run.app",
    "antigravity-ide-auto-updater-974169037036.us-central1.run.app",
];

/// Local control ports that drive a real browser (Chrome / AdsPower remote debugging), Clash
/// itself, or Isola's own internal sing-box traffic stats API: a sandboxed session must never reach them.
pub const SINGBOX_STATS_PORT: u16 = 29090;
/// Offset added to a hardware slot's loopback `gateway_port` (13425..=13599 -> 14425..=14599)
/// for its container's loopback-only sing-box traffic stats API.
pub const SLOT_STATS_PORT_OFFSET: u16 = 1000;

pub fn slot_stats_port(gateway_port: u16) -> Option<u16> {
    gateway_port.checked_add(SLOT_STATS_PORT_OFFSET)
}

pub const BLOCKED_LOCAL_CONTROL_PORTS: &[u16] = &[9222, 9229, 9097, 29090, 50325];

/// Well-known local proxy ports of Clash / mihomo / Surge / v2rayN / legacy docker etc.
/// Never allocated to hub inbounds and never allowed in any sandbox profile.
pub const KNOWN_LOCAL_PROXY_PORTS: &[u16] = &[
    1080, 1087, 2080, 6152, 6153, 7890, 7891, 7892, 7893, 7897, 7898, 8889, 10808, 10809, 20170,
    20171, 20172,
];
