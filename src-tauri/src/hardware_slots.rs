//! Advanced Opt-In Docker Hardware Isolation Slots (Coexisting Seamlessly with Local Mode).
//!
//! Architecture (100% open-source, zero closed-source kernel dependencies):
//!   Host Foreground (`claude` CLI / IDE / third-party frontends — runs local Skills, Files, Git, MCP natively)
//!     -> Host Magpie (`/model`, Routing Groups, Antigravity, DeepSeek, etc.)
//!       -> `remote-magpie` over loopback `127.0.0.1:13425+`
//!         -> `cph-egress-<alias>` (minimal Linux `sing-box`, zero-direct proxy + reverse forward)
//!           --[Docker `--internal` isolated network `172.30.<n>.0/29` (ZERO default gateway!)]-->
//!         -> `cph-slot-<alias>` (Linux `magpie serve` + official Linux `claude` CLI,
//!              persistent per-slot `/etc/machine-id`, `--hostname`, real-OUI `--mac-address`,
//!              simulated `/etc/cph-dmi/*`, isolated `/config` volume, TZ/en-US, non-root)
//!           -> `cph-egress-<alias>` (`sing-box` 1:1 residential node, TCP-only, 43 telemetry domains REJECTed)
//!             -> Dedicated Residential IP -> Anthropic
//!
//! Seamless Switch & Downgrade:
//! - Existing local official accounts and local Magpie bindings remain untouched by default.
//! - Upgrading a local Magpie account to a hardware slot preserves its local directory & Keychain.
//! - 1-click downgrade stops the slot containers, removes `remote-magpie` from host Magpie, and
//!   restores local Magpie routing immediately while preserving slot identity & credentials on disk.

use chrono::Utc;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{mpsc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tar::Archive;
use url::Url;
use uuid::Uuid;

use crate::accounts::{run_terminal_script_safely, sanitize_alias};
use crate::installer::{
    validate_github_asset_url, validate_proxy_url, verify_firewall_ready_for_launch,
};
use crate::magpie_bridge::{magpie_binary_path, mask_email};
use crate::models::{
    AccountKind, ActionFeedback, AppState, HardwareFingerprint, HardwareSlot,
    HardwareSlotComponentStatus, HardwareSlotDownloadProgress, HardwareSlotRuntime,
    HardwareSlotSelfTestReport, HardwareSlotsOverview, ProxyNode, ServiceProvider,
};
use crate::singbox::{
    build_node_outbounds, restricted_region_name, SingboxManager, TELEMETRY_DOMAINS,
};
use crate::storage::{
    atomic_write, atomic_write_if_changed, browser_bin_path, ensure_hub_dirs, home_dir, hub_root,
    hub_used_ports, is_port_listening, slot_assets_dir, slot_dir,
};
use crate::sys_fast::{self, file_stamp, FileStamp};

pub const DOCKER_TEAM_ID: &str = "9BNSXJN65R";
pub const EGRESS_IMAGE: &str = "claude-hub-egress:latest";
pub const SLOT_IMAGE: &str = "claude-hub-slot:latest";
pub const DEFAULT_UNIFIED_GROUP_ID: &str = "cph-hw-claude";
fn slot_env_path() -> String {
    let home = home_dir();
    let h = home.display();
    format!(
        "{h}/.orbstack/bin:{h}/.docker/bin:{h}/.rd/bin:{h}/Applications/Docker.app/Contents/Resources/bin:/Applications/Docker.app/Contents/Resources/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    )
}

struct WorkstationTemplate {
    host_prefix: &'static str,
    oui: &'static str,
    sys_vendor: &'static str,
    product_name: &'static str,
    board_vendor: &'static str,
    board_name: &'static str,
    bios_vendor: &'static str,
    bios_version: &'static str,
    bios_date: &'static str,
    serial_prefix: &'static str,
}

const WORKSTATION_CATALOG: &[WorkstationTemplate] = &[
    WorkstationTemplate {
        host_prefix: "thinkpad-x1",
        oui: "54:e1:ad",
        sys_vendor: "LENOVO",
        product_name: "21KCCTO1WW",
        board_vendor: "LENOVO",
        board_name: "21KCCTO1WW",
        bios_vendor: "LENOVO",
        bios_version: "N3YET68W (1.33 )",
        bios_date: "08/15/2025",
        serial_prefix: "PF4K",
    },
    WorkstationTemplate {
        host_prefix: "thinkpad-t14s",
        oui: "48:2a:e3",
        sys_vendor: "LENOVO",
        product_name: "21F6002JUS",
        board_vendor: "LENOVO",
        board_name: "21F6002JUS",
        bios_vendor: "LENOVO",
        bios_version: "N3UET31W (1.18 )",
        bios_date: "09/10/2025",
        serial_prefix: "PF5T",
    },
    WorkstationTemplate {
        host_prefix: "thinkpad-p14s",
        oui: "c8:5b:76",
        sys_vendor: "LENOVO",
        product_name: "21J50013US",
        board_vendor: "LENOVO",
        board_name: "21J50013US",
        bios_vendor: "LENOVO",
        bios_version: "R23ET76W (1.52 )",
        bios_date: "10/21/2025",
        serial_prefix: "PF4P",
    },
    WorkstationTemplate {
        host_prefix: "thinkcentre",
        oui: "00:21:cc",
        sys_vendor: "LENOVO",
        product_name: "12CD0008US",
        board_vendor: "LENOVO",
        board_name: "330C",
        bios_vendor: "LENOVO",
        bios_version: "M4NKT45A",
        bios_date: "07/18/2025",
        serial_prefix: "MJ0R",
    },
    WorkstationTemplate {
        host_prefix: "dell-xps15",
        oui: "d4:be:d9",
        sys_vendor: "Dell Inc.",
        product_name: "XPS 15 9530",
        board_vendor: "Dell Inc.",
        board_name: "01WV13",
        bios_vendor: "Dell Inc.",
        bios_version: "1.18.0",
        bios_date: "11/12/2025",
        serial_prefix: "9H7B",
    },
    WorkstationTemplate {
        host_prefix: "dell-xps13",
        oui: "b0:83:fe",
        sys_vendor: "Dell Inc.",
        product_name: "XPS 13 9340",
        board_vendor: "Dell Inc.",
        board_name: "0F5X1K",
        bios_vendor: "Dell Inc.",
        bios_version: "1.12.1",
        bios_date: "12/03/2025",
        serial_prefix: "4K8N",
    },
    WorkstationTemplate {
        host_prefix: "lat-7440",
        oui: "3c:2c:30",
        sys_vendor: "Dell Inc.",
        product_name: "Latitude 7440",
        board_vendor: "Dell Inc.",
        board_name: "0J4X9R",
        bios_vendor: "Dell Inc.",
        bios_version: "1.20.1",
        bios_date: "10/04/2025",
        serial_prefix: "7M3Q",
    },
    WorkstationTemplate {
        host_prefix: "lat-5440",
        oui: "f8:b1:56",
        sys_vendor: "Dell Inc.",
        product_name: "Latitude 5440",
        board_vendor: "Dell Inc.",
        board_name: "08K9V2",
        bios_vendor: "Dell Inc.",
        bios_version: "1.19.0",
        bios_date: "11/02/2025",
        serial_prefix: "3G6L",
    },
    WorkstationTemplate {
        host_prefix: "prec-5680",
        oui: "5c:f9:dd",
        sys_vendor: "Dell Inc.",
        product_name: "Precision 5680",
        board_vendor: "Dell Inc.",
        board_name: "0P2M7W",
        bios_vendor: "Dell Inc.",
        bios_version: "1.15.0",
        bios_date: "09/28/2025",
        serial_prefix: "8W2D",
    },
    WorkstationTemplate {
        host_prefix: "optiplex-7010",
        oui: "14:fe:b5",
        sys_vendor: "Dell Inc.",
        product_name: "OptiPlex Micro 7010",
        board_vendor: "Dell Inc.",
        board_name: "0R7T4H",
        bios_vendor: "Dell Inc.",
        bios_version: "1.21.0",
        bios_date: "08/30/2025",
        serial_prefix: "6C9J",
    },
    WorkstationTemplate {
        host_prefix: "elitebook-840",
        oui: "94:57:a5",
        sys_vendor: "HP",
        product_name: "HP EliteBook 840 14 inch G10 Notebook PC",
        board_vendor: "HP",
        board_name: "8B41",
        bios_vendor: "HP",
        bios_version: "V70 Ver. 01.07.01",
        bios_date: "09/22/2025",
        serial_prefix: "5CG4",
    },
    WorkstationTemplate {
        host_prefix: "elitebook-860",
        oui: "30:e1:71",
        sys_vendor: "HP",
        product_name: "HP EliteBook 860 16 inch G11 Notebook PC",
        board_vendor: "HP",
        board_name: "8C63",
        bios_vendor: "HP",
        bios_version: "W72 Ver. 01.05.00",
        bios_date: "11/19/2025",
        serial_prefix: "5CG5",
    },
    WorkstationTemplate {
        host_prefix: "zbook-g10",
        oui: "d8:9d:67",
        sys_vendor: "HP",
        product_name: "HP ZBook Firefly 14 inch G10 Mobile Workstation PC",
        board_vendor: "HP",
        board_name: "8B42",
        bios_vendor: "HP",
        bios_version: "V70 Ver. 01.08.00",
        bios_date: "12/08/2025",
        serial_prefix: "5CG3",
    },
    WorkstationTemplate {
        host_prefix: "probook-450",
        oui: "64:51:06",
        sys_vendor: "HP",
        product_name: "HP ProBook 450 15.6 inch G10 Notebook PC",
        board_vendor: "HP",
        board_name: "8B7C",
        bios_vendor: "HP",
        bios_version: "V72 Ver. 01.06.02",
        bios_date: "10/14/2025",
        serial_prefix: "5CD4",
    },
    WorkstationTemplate {
        host_prefix: "fw13-amd",
        oui: "70:85:c2",
        sys_vendor: "Framework",
        product_name: "Laptop 13 (AMD Ryzen 7040Series)",
        board_vendor: "Framework",
        board_name: "FRANMDCP07",
        bios_vendor: "INSYDE Corp.",
        bios_version: "03.07",
        bios_date: "01/14/2026",
        serial_prefix: "FRAN",
    },
    WorkstationTemplate {
        host_prefix: "fw16-dev",
        oui: "a8:a1:59",
        sys_vendor: "Framework",
        product_name: "Laptop 16 (AMD Ryzen 7040 Series)",
        board_vendor: "Framework",
        board_name: "FRANMZCP09",
        bios_vendor: "INSYDE Corp.",
        bios_version: "03.05",
        bios_date: "11/25/2025",
        serial_prefix: "FRAM",
    },
    WorkstationTemplate {
        host_prefix: "zenbook-14",
        oui: "04:d4:c4",
        sys_vendor: "ASUSTeK COMPUTER INC.",
        product_name: "Zenbook 14 OLED UX3405MA",
        board_vendor: "ASUSTeK COMPUTER INC.",
        board_name: "UX3405MA",
        bios_vendor: "American Megatrends International, LLC.",
        bios_version: "UX3405MA.309",
        bios_date: "10/30/2025",
        serial_prefix: "R9N0",
    },
    WorkstationTemplate {
        host_prefix: "lemur-pro",
        oui: "80:fa:5b",
        sys_vendor: "System76",
        product_name: "Lemur Pro",
        board_vendor: "System76",
        board_name: "lemp13",
        bios_vendor: "coreboot",
        bios_version: "2025-10-18_a8c4e12",
        bios_date: "10/18/2025",
        serial_prefix: "S76L",
    },
    WorkstationTemplate {
        host_prefix: "prestige-14",
        oui: "d8:cb:8a",
        sys_vendor: "Micro-Star International Co., Ltd.",
        product_name: "Prestige 14 AI Evo C1MG",
        board_vendor: "Micro-Star International Co., Ltd.",
        board_name: "MS-14N1",
        bios_vendor: "American Megatrends International, LLC.",
        bios_version: "E14N1IMS.10C",
        bios_date: "09/17/2025",
        serial_prefix: "K240",
    },
    WorkstationTemplate {
        host_prefix: "swift-go14",
        oui: "98:28:a6",
        sys_vendor: "Acer",
        product_name: "Swift SFG14-73",
        board_vendor: "Acer",
        board_name: "MTP_LNL",
        bios_vendor: "Insyde Corp.",
        bios_version: "V1.14",
        bios_date: "11/06/2025",
        serial_prefix: "NXKP",
    },
];

const LINUX_USERNAMES: &[&str] = &[
    "alex", "jordan", "morgan", "taylor", "casey", "riley", "devon", "quinn",
    "sam", "jamie", "drew", "cameron", "parker", "avery", "blake", "hayden",
    "logan", "skyler",
];

// ============================================================================
// Naming & Path Helpers
// ============================================================================

pub fn sanitize_slot_alias(raw: &str) -> Result<String, String> {
    let base = sanitize_alias(raw)?;
    let clean: String = base
        .chars()
        .map(|c| if c == '_' { '-' } else { c })
        .collect();
    let trimmed = clean.trim_matches('-').to_string();
    if trimmed.is_empty() || trimmed.len() > 20 {
        return Err("硬件槽别名必须是 1-20 位字母、数字或连字符".to_string());
    }
    Ok(trimmed)
}

pub fn slot_network_name(alias: &str) -> String {
    format!("cph-net-{alias}")
}

pub fn egress_container_name(alias: &str) -> String {
    format!("cph-egress-{alias}")
}

pub fn slot_container_name(alias: &str) -> String {
    format!("cph-slot-{alias}")
}

pub fn slot_provider_id(alias: &str) -> String {
    format!("cph-slot-{alias}")
}

pub fn slot_subnet_cidr(octet: u8) -> String {
    format!("172.30.{octet}.0/29")
}

pub fn egress_internal_ip(octet: u8) -> String {
    format!("172.30.{octet}.2")
}

pub fn slot_internal_ip(octet: u8) -> String {
    format!("172.30.{octet}.3")
}

pub fn normalized_host_linux_arch(docker_arch: Option<&str>) -> &'static str {
    match docker_arch.unwrap_or_else(|| sys_fast::host_cpu_arch()) {
        "aarch64" | "arm64" => "arm64",
        _ => "amd64",
    }
}

pub fn singbox_linux_asset_path(arch: &str) -> PathBuf {
    slot_assets_dir().join(format!("sing-box-linux-{arch}"))
}

pub fn magpie_linux_asset_path(arch: &str) -> PathBuf {
    slot_assets_dir().join(format!("magpie-cli-linux-{arch}"))
}

pub fn claude_linux_asset_path(arch: &str) -> PathBuf {
    slot_assets_dir().join(format!("claude-linux-{arch}"))
}

fn asset_version_path(asset: &Path) -> PathBuf {
    let name = asset
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("asset");
    asset.with_file_name(format!("{name}.version"))
}

fn read_asset_version(asset: &Path) -> Option<String> {
    if !asset.is_file() {
        return None;
    }
    fs::read_to_string(asset_version_path(asset))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn is_valid_elf_binary(bytes: &[u8]) -> bool {
    bytes.len() > 1024 && bytes.starts_with(&[0x7f, b'E', b'L', b'F'])
}

// ============================================================================
// Docker CLI Discovery & Inspection
// ============================================================================

pub fn is_docker_app_installed() -> bool {
    let home = home_dir();
    let app_candidates = [
        PathBuf::from("/Applications/Docker.app"),
        home.join("Applications").join("Docker.app"),
        PathBuf::from("/Applications/OrbStack.app"),
        home.join("Applications").join("OrbStack.app"),
        PathBuf::from("/Applications/Rancher Desktop.app"),
        home.join("Applications").join("Rancher Desktop.app"),
    ];
    if app_candidates.iter().any(|p| p.is_dir()) {
        return true;
    }
    // Headless Docker runtimes (Colima / Lima)
    [
        PathBuf::from("/opt/homebrew/bin/colima"),
        PathBuf::from("/usr/local/bin/colima"),
    ]
    .iter()
    .any(|p| p.is_file())
}

pub fn find_docker_cli() -> Option<PathBuf> {
    let home = home_dir();
    let mut candidates = vec![
        home.join(".orbstack").join("bin").join("docker"),
        PathBuf::from("/Applications/Docker.app/Contents/Resources/bin/docker"),
        home.join("Applications")
            .join("Docker.app")
            .join("Contents")
            .join("Resources")
            .join("bin")
            .join("docker"),
        home.join(".docker").join("bin").join("docker"),
        home.join(".rd").join("bin").join("docker"),
    ];
    if sys_fast::host_cpu_arch() == "x86_64" {
        candidates.push(PathBuf::from("/usr/local/bin/docker"));
        candidates.push(PathBuf::from("/opt/homebrew/bin/docker"));
    } else {
        candidates.push(PathBuf::from("/opt/homebrew/bin/docker"));
        candidates.push(PathBuf::from("/usr/local/bin/docker"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn docker_cmd() -> Result<Command, String> {
    let bin = find_docker_cli().ok_or_else(|| {
        "未检测到 Docker CLI，请先在「进阶组件准备」一键安装 Docker Desktop（或安装 OrbStack）。"
            .to_string()
    })?;
    let mut cmd = Command::new(bin);
    cmd.env("PATH", slot_env_path())
        .env_remove("DOCKER_DEFAULT_PLATFORM");
    Ok(cmd)
}

#[derive(Clone, Default)]
struct DockerEngineSnapshot {
    running: bool,
    arch: Option<String>,
    version: Option<String>,
    egress_image_ready: bool,
    slot_image_ready: bool,
    running_containers: HashSet<String>,
    internal_networks: HashMap<String, bool>,
}

static DOCKER_SNAPSHOT_CACHE: OnceLock<Mutex<Option<(Instant, DockerEngineSnapshot)>>> =
    OnceLock::new();

pub fn invalidate_docker_cache() {
    if let Some(m) = DOCKER_SNAPSHOT_CACHE.get() {
        if let Ok(mut g) = m.lock() {
            *g = None;
        }
    }
}

fn docker_context_socket_hint() -> Option<PathBuf> {
    let cfg_path = home_dir().join(".docker").join("config.json");
    let raw = fs::read_to_string(cfg_path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let ctx = val.get("currentContext")?.as_str()?.trim();
    let home = home_dir();
    match ctx {
        "orbstack" => Some(home.join(".orbstack").join("run").join("docker.sock")),
        "desktop-linux" => Some(home.join(".docker").join("run").join("docker.sock")),
        "rancher-desktop" => Some(home.join(".rd").join("docker.sock")),
        c if c.starts_with("colima") => {
            let profile = c.strip_prefix("colima-").unwrap_or("default");
            let legacy = home.join(".colima").join(profile).join("docker.sock");
            if legacy.exists() {
                Some(legacy)
            } else {
                Some(
                    home.join(".config")
                        .join("colima")
                        .join(profile)
                        .join("docker.sock"),
                )
            }
        }
        _ => None,
    }
}

fn find_docker_unix_socket() -> Option<PathBuf> {
    if let Ok(dh) = std::env::var("DOCKER_HOST") {
        let trimmed = dh.trim();
        if !trimmed.is_empty() {
            if let Some(path) = trimmed.strip_prefix("unix://") {
                let p = PathBuf::from(path);
                return (p.exists() && std::os::unix::net::UnixStream::connect(&p).is_ok())
                    .then_some(p);
            }
            return None;
        }
    }
    let home = home_dir();
    let mut candidates = Vec::new();
    if let Some(hint) = docker_context_socket_hint() {
        candidates.push(hint);
    }
    candidates.extend([
        home.join(".docker").join("run").join("docker.sock"),
        home.join(".orbstack").join("run").join("docker.sock"),
        home.join(".colima").join("default").join("docker.sock"),
        home.join(".config")
            .join("colima")
            .join("default")
            .join("docker.sock"),
        home.join(".rd").join("docker.sock"),
        PathBuf::from("/var/run/docker.sock"),
    ]);
    // Verify connectability so a stale/dead socket file (e.g. stopped Docker Desktop) never
    // shadows a live OrbStack/Colima/Rancher socket!
    candidates
        .into_iter()
        .find(|p| p.exists() && std::os::unix::net::UnixStream::connect(p).is_ok())
}

/// Fast zero-subprocess check (~1ms) verifying Docker / OrbStack daemon responds on its local
/// Unix socket (`/_ping`). Used by the 5-second background middleware watchdog.
pub(crate) fn is_docker_daemon_reachable_fast() -> bool {
    let Some(sock) = find_docker_unix_socket() else {
        return false;
    };
    sys_fast::http_unix_request(
        &sock,
        "GET",
        "/_ping",
        &[],
        None,
        Duration::from_millis(800),
    )
    .map(|(st, _)| (200..300).contains(&st))
    .unwrap_or(false)
}

fn fetch_docker_snapshot_via_unix_socket(sock: &Path) -> Option<DockerEngineSnapshot> {
    let timeout = Duration::from_secs(2);
    let (st_info, body_info) =
        sys_fast::http_unix_request(sock, "GET", "/info", &[], None, timeout).ok()?;
    if !(200..300).contains(&st_info) {
        return None;
    }
    let info_v: Value = serde_json::from_slice(&body_info).ok()?;
    let arch = info_v
        .get("Architecture")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|a| normalized_host_linux_arch(Some(a)).to_string());
    let version = info_v
        .get("ServerVersion")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let (egress_ok, slot_ok, containers_res, networks_res) = std::thread::scope(|s| {
        let h_eg = s.spawn(|| {
            let path = format!("/images/{EGRESS_IMAGE}/json");
            sys_fast::http_unix_request(sock, "GET", &path, &[], None, timeout)
                .is_ok_and(|(st, _)| (200..300).contains(&st))
        });
        let h_sl = s.spawn(|| {
            let path = format!("/images/{SLOT_IMAGE}/json");
            sys_fast::http_unix_request(sock, "GET", &path, &[], None, timeout)
                .is_ok_and(|(st, _)| (200..300).contains(&st))
        });
        let h_ct = s.spawn(|| {
            sys_fast::http_unix_request(sock, "GET", "/containers/json", &[], None, timeout).ok()
        });
        let h_nw = s.spawn(|| {
            sys_fast::http_unix_request(sock, "GET", "/networks", &[], None, timeout).ok()
        });
        (
            h_eg.join().unwrap_or(false),
            h_sl.join().unwrap_or(false),
            h_ct.join().ok().flatten(),
            h_nw.join().ok().flatten(),
        )
    });

    let mut running_containers = HashSet::new();
    if let Some((st, body)) = containers_res {
        if (200..300).contains(&st) {
            if let Ok(Value::Array(arr)) = serde_json::from_slice::<Value>(&body) {
                for c in arr {
                    let is_running = c
                        .get("State")
                        .and_then(|v| v.as_str())
                        .is_none_or(|s| s.eq_ignore_ascii_case("running"));
                    if !is_running {
                        continue;
                    }
                    if let Some(names) = c.get("Names").and_then(|v| v.as_array()) {
                        for n in names {
                            if let Some(ns) = n.as_str() {
                                running_containers.insert(ns.trim_start_matches('/').to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    let mut internal_networks = HashMap::new();
    if let Some((st, body)) = networks_res {
        if (200..300).contains(&st) {
            if let Ok(Value::Array(arr)) = serde_json::from_slice::<Value>(&body) {
                for n in arr {
                    if let Some(name) = n.get("Name").and_then(|v| v.as_str()) {
                        let internal = n
                            .get("Internal")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        internal_networks.insert(name.to_string(), internal);
                    }
                }
            }
        }
    }

    Some(DockerEngineSnapshot {
        running: true,
        arch,
        version,
        egress_image_ready: egress_ok,
        slot_image_ready: slot_ok,
        running_containers,
        internal_networks,
    })
}

fn fetch_docker_snapshot(force_fresh: bool) -> DockerEngineSnapshot {
    const DOCKER_TTL: Duration = Duration::from_secs(3);
    let lock = DOCKER_SNAPSHOT_CACHE.get_or_init(|| Mutex::new(None));
    if !force_fresh {
        if let Ok(g) = lock.lock() {
            if let Some((at, ref snap)) = *g {
                if at.elapsed() < DOCKER_TTL {
                    return snap.clone();
                }
            }
        }
    }

    let snap = if let Some(sock) = find_docker_unix_socket() {
        fetch_docker_snapshot_via_unix_socket(&sock).unwrap_or_default()
    } else {
        let (running, arch, version) = docker_daemon_info_cli();
        if !running {
            DockerEngineSnapshot::default()
        } else {
            let egress_image_ready = docker_image_exists_cli(EGRESS_IMAGE);
            let slot_image_ready = docker_image_exists_cli(SLOT_IMAGE);
            let mut running_containers = HashSet::new();
            if let Ok(mut cmd) = docker_cmd() {
                if let Ok(o) = cmd.args(["ps", "--format", "{{.Names}}"]).output() {
                    if o.status.success() {
                        for line in String::from_utf8_lossy(&o.stdout).lines() {
                            let t = line.trim();
                            if !t.is_empty() {
                                running_containers.insert(t.to_string());
                            }
                        }
                    }
                }
            }
            let mut internal_networks = HashMap::new();
            if let Ok(mut cmd) = docker_cmd() {
                if let Ok(o) = cmd
                    .args(["network", "ls", "--format", "{{.Name}}|{{.Internal}}"])
                    .output()
                {
                    if o.status.success() {
                        for line in String::from_utf8_lossy(&o.stdout).lines() {
                            if let Some((n, i)) = line.split_once('|') {
                                internal_networks
                                    .insert(n.trim().to_string(), i.trim() == "true");
                            }
                        }
                    }
                }
            }
            DockerEngineSnapshot {
                running,
                arch,
                version,
                egress_image_ready,
                slot_image_ready,
                running_containers,
                internal_networks,
            }
        }
    };

    if let Ok(mut g) = lock.lock() {
        *g = Some((Instant::now(), snap.clone()));
    }
    snap
}

fn docker_daemon_info_cli() -> (bool, Option<String>, Option<String>) {
    let Ok(mut cmd) = docker_cmd() else {
        return (false, None, None);
    };
    let Ok(out) = cmd
        .args(["info", "--format", "{{.Architecture}}|{{.ServerVersion}}"])
        .output()
    else {
        return (false, None, None);
    };
    if !out.status.success() {
        return (false, None, None);
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let (arch_raw, ver_raw) = text.split_once('|').unwrap_or((&text, ""));
    let arch = if arch_raw.trim().is_empty() {
        None
    } else {
        Some(normalized_host_linux_arch(Some(arch_raw.trim())).to_string())
    };
    let ver = if ver_raw.trim().is_empty() {
        None
    } else {
        Some(ver_raw.trim().to_string())
    };
    (true, arch, ver)
}

fn docker_daemon_info() -> (bool, Option<String>, Option<String>) {
    let snap = fetch_docker_snapshot(false);
    (snap.running, snap.arch, snap.version)
}

fn docker_image_exists_cli(image_tag: &str) -> bool {
    let Ok(mut cmd) = docker_cmd() else {
        return false;
    };
    cmd.args(["image", "inspect", image_tag])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn docker_image_exists(image_tag: &str) -> bool {
    if let Some(sock) = find_docker_unix_socket() {
        let path = format!("/images/{image_tag}/json");
        if let Ok((st, _)) =
            sys_fast::http_unix_request(&sock, "GET", &path, &[], None, Duration::from_secs(2))
        {
            return (200..300).contains(&st);
        }
    }
    docker_image_exists_cli(image_tag)
}

fn docker_container_running(name: &str) -> bool {
    if let Some(sock) = find_docker_unix_socket() {
        let path = format!("/containers/{name}/json");
        if let Ok((st, body)) =
            sys_fast::http_unix_request(&sock, "GET", &path, &[], None, Duration::from_secs(2))
        {
            if (200..300).contains(&st) {
                if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                    return v
                        .pointer("/State/Running")
                        .and_then(|b| b.as_bool())
                        .unwrap_or(false);
                }
            }
            return false;
        }
    }
    let Ok(mut cmd) = docker_cmd() else {
        return false;
    };
    cmd.args(["inspect", "-f", "{{.State.Running}}", name])
        .output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
        .unwrap_or(false)
}

fn docker_network_is_internal(name: &str) -> bool {
    if let Some(sock) = find_docker_unix_socket() {
        let path = format!("/networks/{name}");
        if let Ok((st, body)) =
            sys_fast::http_unix_request(&sock, "GET", &path, &[], None, Duration::from_secs(2))
        {
            if (200..300).contains(&st) {
                if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                    return v.get("Internal").and_then(|b| b.as_bool()).unwrap_or(false);
                }
            }
            return false;
        }
    }
    let Ok(mut cmd) = docker_cmd() else {
        return false;
    };
    cmd.args(["network", "inspect", "-f", "{{.Internal}}", name])
        .output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
        .unwrap_or(false)
}

fn docker_rm_force_many(names: &[&str]) {
    if names.is_empty() {
        return;
    }
    if let Ok(mut cmd) = docker_cmd() {
        let _ = cmd.arg("rm").arg("-f").args(names).output();
    }
    invalidate_docker_cache();
}

fn docker_network_rm(name: &str) {
    if let Ok(mut cmd) = docker_cmd() {
        let _ = cmd.args(["network", "rm", name]).output();
    }
    invalidate_docker_cache();
}

fn docker_logs_tail(name: &str, lines: usize) -> String {
    let Ok(mut cmd) = docker_cmd() else {
        return String::new();
    };
    cmd.args(["logs", "--tail", &lines.to_string(), name])
        .output()
        .map(|o| {
            let mut s = String::from_utf8_lossy(&o.stdout).to_string();
            let e = String::from_utf8_lossy(&o.stderr);
            if !e.is_empty() {
                if !s.is_empty() {
                    s.push('\n');
                }
                s.push_str(&e);
            }
            s.trim().to_string()
        })
        .unwrap_or_default()
}

// ============================================================================
// Deterministic Hardware Fingerprint Generator & Persistence
// ============================================================================

pub fn generate_slot_gateway_key() -> String {
    let a = Uuid::new_v4().simple().to_string();
    let b = Uuid::new_v4().simple().to_string();
    // Magpie CLI explicitly forbids custom keys prefixed with `sk-magpie-`, so use `sk-cph-slot-`!
    format!("sk-cph-slot-{}{}", &a[..16], &b[..16])
}

pub fn generate_hardware_fingerprint(
    existing: &[HardwareSlot],
    seed_hint: &str,
) -> HardwareFingerprint {
    let used_hostnames: HashSet<String> = existing
        .iter()
        .map(|s| s.fingerprint.hostname.to_ascii_lowercase())
        .collect();
    let used_macs: HashSet<String> = existing
        .iter()
        .map(|s| s.fingerprint.mac_address.to_ascii_lowercase())
        .collect();
    let used_mids: HashSet<String> = existing
        .iter()
        .map(|s| s.fingerprint.machine_id.to_ascii_lowercase())
        .collect();

    let mut attempt: u32 = 0;
    loop {
        let mut h = Sha256::new();
        h.update(seed_hint.as_bytes());
        h.update(b":");
        h.update(Uuid::new_v4().as_bytes());
        h.update(attempt.to_le_bytes());
        let digest = h.finalize();
        let hex_full: String = digest.iter().map(|b| format!("{b:02x}")).collect();

        let machine_id = hex_full[..32].to_string();
        let tpl = &WORKSTATION_CATALOG[(digest[0] as usize) % WORKSTATION_CATALOG.len()];
        let suffix = &hex_full[32..36];
        let hostname = format!("{}-{suffix}", tpl.host_prefix);
        let mac_address = format!(
            "{}:{:02x}:{:02x}:{:02x}",
            tpl.oui, digest[16], digest[17], digest[18]
        );

        if (!used_hostnames.contains(&hostname)
            && !used_macs.contains(&mac_address)
            && !used_mids.contains(&machine_id))
            || attempt > 16
        {
            let user_base = LINUX_USERNAMES[(digest[1] as usize) % LINUX_USERNAMES.len()];
            let linux_user = format!("{user_base}{}", (digest[2] % 9) + 1);
            let product_uuid = Uuid::new_v4().to_string();
            let serial_tail = hex_full[36..44].to_ascii_uppercase();
            let product_serial = format!("{}{serial_tail}", tpl.serial_prefix);

            return HardwareFingerprint {
                machine_id,
                hostname,
                mac_address,
                linux_user,
                sys_vendor: tpl.sys_vendor.to_string(),
                product_name: tpl.product_name.to_string(),
                board_vendor: tpl.board_vendor.to_string(),
                board_name: tpl.board_name.to_string(),
                bios_vendor: tpl.bios_vendor.to_string(),
                bios_version: tpl.bios_version.to_string(),
                bios_date: tpl.bios_date.to_string(),
                product_uuid,
                product_serial,
                cpus: 2.0,
                memory_mb: 1024,
            };
        }
        attempt += 1;
    }
}

fn safe_slot_linux_user(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let valid = !lower.is_empty()
        && lower.len() <= 24
        && lower.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && lower
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        && lower != "root"
        && lower != "nobody"
        && lower != "daemon"
        && lower != "devuser";
    if valid {
        lower
    } else {
        "alex1".to_string()
    }
}

fn host_zoneinfo_file_for_tz(tz: &str) -> Option<PathBuf> {
    let trimmed = tz.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+' | '.'))
    {
        return None;
    }
    let root = fs::canonicalize("/usr/share/zoneinfo").ok()?;
    let candidate = fs::canonicalize(root.join(trimmed)).ok()?;
    if candidate.starts_with(&root) && candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

pub fn materialize_slot_identity_files(slot: &HardwareSlot) -> Result<PathBuf, String> {
    materialize_slot_identity_files_for_tz(slot, slot.timezone.as_deref())
}

pub fn materialize_slot_identity_files_for_tz(
    slot: &HardwareSlot,
    effective_tz: Option<&str>,
) -> Result<PathBuf, String> {
    ensure_hub_dirs()?;
    let root = slot_dir(&slot.id);
    write_slot_identity_files_at(&root, slot, effective_tz)?;
    Ok(root)
}

fn write_slot_identity_files_at(
    root: &Path,
    slot: &HardwareSlot,
    effective_tz: Option<&str>,
) -> Result<(), String> {
    let identity_dir = root.join("identity");
    let dmi_dir = identity_dir.join("dmi");
    let config_dir = root.join("config");
    let config_home_dir = config_dir.join("home");
    let secrets_dir = root.join("secrets");

    for dir in [root, &identity_dir, &dmi_dir, &secrets_dir] {
        if !dir.is_dir() {
            fs::create_dir_all(dir)
                .map_err(|e| format!("创建硬件槽目录失败 {}: {e}", dir.display()))?;
        }
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    for dir in [&config_dir, &config_home_dir] {
        if !dir.is_dir() {
            fs::create_dir_all(dir)
                .map_err(|e| format!("创建硬件槽目录失败 {}: {e}", dir.display()))?;
        }
        // `root` (`slots/<id>`) is 0o700 (strictly private to this macOS user on host), while
        // `config_dir` & `config_home_dir` are bind-mounted inside the non-root container
        // (`--cap-drop=ALL`). 0o777 guarantees writeability across Docker Desktop, OrbStack, and Colima.
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o777));
    }

    let fp = &slot.fingerprint;
    let slot_user = safe_slot_linux_user(&fp.linux_user);
    let uid = sys_fast::current_uid();
    let tz = effective_tz
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("America/Los_Angeles");

    atomic_write_if_changed(
        &identity_dir.join("machine-id"),
        format!("{}\n", fp.machine_id).as_bytes(),
        0o644,
        false,
    )?;
    atomic_write_if_changed(
        &identity_dir.join("hostname"),
        format!("{}\n", fp.hostname).as_bytes(),
        0o644,
        false,
    )?;
    atomic_write_if_changed(
        &identity_dir.join("timezone"),
        format!("{tz}\n").as_bytes(),
        0o644,
        false,
    )?;

    // Copy genuine binary TZif zoneinfo file from host so /etc/localtime aligns with TZ inside Linux.
    let zone_src = host_zoneinfo_file_for_tz(tz)
        .or_else(|| host_zoneinfo_file_for_tz("America/Los_Angeles"));
    if let Some(src) = zone_src {
        if let Ok(bytes) = fs::read(&src) {
            let _ = atomic_write_if_changed(
                &identity_dir.join("localtime"),
                &bytes,
                0o644,
                false,
            );
        }
    }

    // Per-slot /etc/passwd and /etc/group mapping the container UID to the slot's realistic persona.
    let mut passwd_content = format!(
        "root:x:0:0:root:/root:/bin/bash\n\
         daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
         nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n\
         {slot_user}:x:{uid}:{uid}:{slot_user}:/home/{slot_user}:/bin/bash\n"
    );
    let mut group_content = format!(
        "root:x:0:\n\
         daemon:x:1:\n\
         nogroup:x:65534:\n\
         {slot_user}:x:{uid}:\n"
    );
    if uid != 1000 {
        passwd_content.push_str("devuser:x:1000:1000::/config/home:/bin/bash\n");
        group_content.push_str("devuser:x:1000:\n");
    }
    atomic_write_if_changed(
        &identity_dir.join("passwd"),
        passwd_content.as_bytes(),
        0o644,
        false,
    )?;
    atomic_write_if_changed(
        &identity_dir.join("group"),
        group_content.as_bytes(),
        0o644,
        false,
    )?;

    let dmi_fields = [
        ("sys_vendor", fp.sys_vendor.as_str()),
        ("product_name", fp.product_name.as_str()),
        ("board_vendor", fp.board_vendor.as_str()),
        ("board_name", fp.board_name.as_str()),
        ("bios_vendor", fp.bios_vendor.as_str()),
        ("bios_version", fp.bios_version.as_str()),
        ("bios_date", fp.bios_date.as_str()),
        ("product_uuid", fp.product_uuid.as_str()),
        ("product_serial", fp.product_serial.as_str()),
    ];
    for (fname, val) in dmi_fields {
        atomic_write_if_changed(&dmi_dir.join(fname), format!("{val}\n").as_bytes(), 0o644, false)?;
    }

    if !slot.gateway_key.trim().is_empty() {
        // Parent `secrets_dir` is 0o700 on host (zero access for other macOS users); 0o644 on the
        // inner file lets the container's non-root user (`--cap-drop=ALL`) read the bind mount
        // cleanly on OrbStack / Colima where host UID 501 is preserved inside Linux.
        atomic_write_if_changed(
            &secrets_dir.join("gateway.key"),
            format!("{}\n", slot.gateway_key.trim()).as_bytes(),
            0o644,
            false,
        )?;
    }

    Ok(())
}

// ============================================================================
// Component Readiness Inspection & 1-Click Downloaders
// ============================================================================

fn inspect_slot_components_with_snap(
    state: &AppState,
    snap: &DockerEngineSnapshot,
) -> HardwareSlotComponentStatus {
    let docker_app_installed = is_docker_app_installed();
    let docker_cli = find_docker_cli();
    let docker_running = snap.running;
    let docker_arch = snap.arch.clone();
    let docker_version = snap.version.clone();
    let arch = normalized_host_linux_arch(docker_arch.as_deref());

    let sb_path = singbox_linux_asset_path(arch);
    let mg_path = magpie_linux_asset_path(arch);
    let cl_path = claude_linux_asset_path(arch);

    let singbox_linux_ready = sb_path.is_file();
    let magpie_linux_ready = mg_path.is_file();
    let claude_linux_ready = cl_path.is_file();

    let egress_image_ready = docker_running && snap.egress_image_ready;
    let slot_image_ready = docker_running && snap.slot_image_ready;

    let all_ready = docker_running
        && singbox_linux_ready
        && magpie_linux_ready
        && claude_linux_ready
        && egress_image_ready
        && slot_image_ready;

    let download_proxy_hint = detect_first_local_fast_proxy(state);
    let anthropic_proxy_ready = claude_node_port(state).is_some();

    HardwareSlotComponentStatus {
        docker_app_installed,
        docker_cli_path: docker_cli.map(|p| p.to_string_lossy().to_string()),
        docker_running,
        docker_arch: Some(arch.to_string()),
        docker_version,
        singbox_linux_ready,
        singbox_linux_version: read_asset_version(&sb_path),
        magpie_linux_ready,
        magpie_linux_version: read_asset_version(&mg_path),
        claude_linux_ready,
        claude_linux_version: read_asset_version(&cl_path),
        egress_image_ready,
        slot_image_ready,
        all_ready,
        download_proxy_hint,
        anthropic_proxy_ready,
    }
}

pub fn inspect_slot_components(state: &AppState) -> HardwareSlotComponentStatus {
    let snap = fetch_docker_snapshot(false);
    inspect_slot_components_with_snap(state, &snap)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadNetworkMode {
    /// Automatically race direct/TUN vs regular local proxies (Clash/system). NEVER uses residential IP nodes!
    Auto,
    /// Strictly direct connection (`.no_proxy()`), never uses any proxy.
    Direct,
    /// Strictly via user's regular proxy (custom proxy if provided, else regular local proxy). NEVER uses residential IP nodes!
    Proxy,
}

impl DownloadNetworkMode {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("direct") => Self::Direct,
            Some("proxy") => Self::Proxy,
            _ => Self::Auto,
        }
    }
}

#[derive(Debug, Clone)]
struct DownloadRoute {
    label: String,
    proxy_url: Option<String>,
    force_no_proxy: bool,
}

pub type ProgressSink<'a> = &'a (dyn Fn(HardwareSlotDownloadProgress) + Send + Sync);

fn emit_progress(
    sink: Option<ProgressSink<'_>>,
    component: &str,
    label: &str,
    route: &str,
    stage: &str,
    downloaded_bytes: u64,
    total_bytes: Option<u64>,
    speed_bytes_per_sec: u64,
) {
    if let Some(cb) = sink {
        cb(HardwareSlotDownloadProgress {
            component: component.to_string(),
            label: label.to_string(),
            route: route.to_string(),
            stage: stage.to_string(),
            downloaded_bytes,
            total_bytes,
            speed_bytes_per_sec,
        });
    }
}

pub(crate) fn parse_top_level_clash_ports(text: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in text.lines() {
        // Only top-level YAML keys (no leading indentation): never pick up indented remote server
        // `port:` entries inside `proxies:` or `dns:`!
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        let trimmed = line.trim();
        for key in ["mixed-port:", "port:"] {
            if let Some(rest) = trimmed.strip_prefix(key) {
                let raw = rest.split('#').next().unwrap_or("").trim();
                if let Ok(p) = raw.parse::<u16>() {
                    if p > 0 && !ports.contains(&p) {
                        ports.push(p);
                    }
                }
            }
        }
    }
    ports
}

fn read_clash_verge_configured_ports() -> Vec<u16> {
    let cfg = home_dir()
        .join("Library")
        .join("Application Support")
        .join("io.github.clash-verge-rev.clash-verge-rev")
        .join("clash-verge.yaml");
    let Some(stamp) = file_stamp(&cfg) else {
        return Vec::new();
    };
    static PORTS_CACHE: OnceLock<Mutex<Option<(FileStamp, Vec<u16>)>>> = OnceLock::new();
    let lock = PORTS_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(g) = lock.lock() {
        if let Some((st, ref ports)) = *g {
            if st == stamp {
                return ports.clone();
            }
        }
    }
    let ports = fs::read_to_string(&cfg)
        .map(|text| parse_top_level_clash_ports(&text))
        .unwrap_or_default();
    if let Ok(mut g) = lock.lock() {
        *g = Some((stamp, ports.clone()));
    }
    ports
}

fn read_scutil_http_proxy_ports() -> Vec<u16> {
    let mut ports = Vec::new();
    let Some(text) = sys_fast::scutil_proxy_output() else {
        return ports;
    };
    let mut http_en = false;
    let mut https_en = false;
    let mut http_host = "";
    let mut https_host = "";
    let mut http_port: Option<u16> = None;
    let mut https_port: Option<u16> = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "HTTPEnable" => http_en = val == "1",
            "HTTPSEnable" => https_en = val == "1",
            "HTTPProxy" => http_host = val,
            "HTTPSProxy" => https_host = val,
            "HTTPPort" => http_port = val.parse().ok(),
            "HTTPSPort" => https_port = val.parse().ok(),
            _ => {}
        }
    }
    if https_en && (https_host == "127.0.0.1" || https_host.eq_ignore_ascii_case("localhost")) {
        if let Some(p) = https_port {
            if p > 0 && !ports.contains(&p) {
                ports.push(p);
            }
        }
    }
    if http_en && (http_host == "127.0.0.1" || http_host.eq_ignore_ascii_case("localhost")) {
        if let Some(p) = http_port {
            if p > 0 && !ports.contains(&p) {
                ports.push(p);
            }
        }
    }
    ports
}

fn detect_first_local_fast_proxy(state: &AppState) -> Option<String> {
    let hub_ports = hub_used_ports(state);
    let check = |p: u16| -> Option<String> {
        if p > 0 && !hub_ports.contains(&p) && is_port_listening(p) {
            Some(format!("http://127.0.0.1:{p}"))
        } else {
            None
        }
    };
    for p in read_scutil_http_proxy_ports() {
        if let Some(url) = check(p) {
            return Some(url);
        }
    }
    for p in read_clash_verge_configured_ports() {
        if let Some(url) = check(p) {
            return Some(url);
        }
    }
    for p in [7897u16, 7890, 7891, 6152, 1087, 10809, 10808, 1080] {
        if let Some(url) = check(p) {
            return Some(url);
        }
    }
    None
}

/// Detect fast local non-hub HTTP proxies (macOS system proxy, Clash/Mihomo/Surge/V2Ray),
/// strictly excluding claude-hub's own residential sing-box ports so fast broadband proxies
/// are never shadowed by slow/metered residential nodes.
pub fn detect_local_fast_proxy_candidates(state: &AppState) -> Vec<String> {
    let hub_ports = hub_used_ports(state);
    let mut ports = Vec::new();
    let mut push_port = |p: u16| {
        if p > 0 && !hub_ports.contains(&p) && !ports.contains(&p) && is_port_listening(p) {
            ports.push(p);
        }
    };
    for p in read_scutil_http_proxy_ports() {
        push_port(p);
    }
    for p in read_clash_verge_configured_ports() {
        push_port(p);
    }
    for p in [7897u16, 7890, 7891, 6152, 1087, 10809, 10808, 1080] {
        push_port(p);
    }
    ports
        .into_iter()
        .map(|p| format!("http://127.0.0.1:{p}"))
        .collect()
}

/// Build an HTTPS streaming download client with short connect timeout + idle read timeout
/// (never a hard total timeout that kills 334 MB downloads mid-flight!).
fn build_streaming_client(
    proxy: Option<&str>,
    force_no_proxy: bool,
    connect_secs: u64,
    read_secs: u64,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .user_agent("ClaudeProxyHub/0.1")
        .https_only(true)
        .connect_timeout(Duration::from_secs(connect_secs))
        .read_timeout(Duration::from_secs(read_secs));

    if let Some(proxy_str) = proxy.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let clean = validate_proxy_url(proxy_str)?;
        let px = reqwest::Proxy::all(&clean)
            .map_err(|e| format!("代理初始化失败 ({clean}): {e}"))?;
        builder = builder.proxy(px);
    } else if force_no_proxy {
        builder = builder.no_proxy();
    }

    builder
        .build()
        .map_err(|e| format!("初始化下载客户端失败: {e}"))
}

fn is_valid_claude_version_str(raw: &str) -> bool {
    let v = raw.trim();
    !v.is_empty()
        && v.len() <= 32
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        && v.contains('.')
}

async fn probe_route_latency(route: &DownloadRoute, probe_url: &str) -> Option<Duration> {
    let client = build_streaming_client(route.proxy_url.as_deref(), route.force_no_proxy, 4, 4).ok()?;
    let started = Instant::now();
    let resp = tokio::time::timeout(Duration::from_secs(5), client.head(probe_url).send())
        .await
        .ok()?
        .ok()?;
    let status = resp.status();
    if !status.is_success() && !status.is_redirection() {
        return None;
    }
    Some(started.elapsed())
}

/// The only way out for Claude downloads: a Claude account's residential node port that the hub
/// sing-box alone is listening on. Returns `(node_id, port)`.
pub(crate) fn claude_node_port(state: &AppState) -> Option<(&str, u16)> {
    let accounts = state
        .accounts
        .iter()
        .filter_map(|a| Some((a.node_id.as_deref()?, a.local_port?)));
    let bindings = state
        .magpie_bindings
        .iter()
        .filter_map(|b| Some((b.node_id.as_deref()?, b.local_port?)));
    accounts
        .chain(bindings)
        .find(|(_, port)| crate::singbox::hub_owns_port(*port))
}

/// Claude Code itself (`downloads.claude.ai`) is Claude traffic: it is fetched ONLY through
/// `claude_node_port`. Never direct, never a generic local proxy, no fallback.
fn claude_node_route(state: &AppState) -> Result<DownloadRoute, String> {
    claude_node_port(state)
        .map(|(node_id, port)| {
            let name = state
                .nodes
                .iter()
                .find(|n| n.id == node_id)
                .map_or(node_id, |n| n.name.as_str());
            DownloadRoute {
                label: format!("住宅节点 {name}"),
                proxy_url: Some(format!("http://127.0.0.1:{port}")),
                force_no_proxy: false,
            }
        })
        .ok_or_else(|| {
            "Claude 程序只能经住宅节点下载，当前没有可用的账号节点端口。请先给 Claude 账号绑定节点并启动代理引擎。"
                .to_string()
        })
}

/// HTTPS client that can only leave through `proxy_url` (a hub node port).
fn build_claude_client(proxy_url: &str) -> Result<reqwest::Client, String> {
    let proxy = reqwest::Proxy::all(proxy_url).map_err(|e| format!("代理初始化失败: {e}"))?;
    reqwest::Client::builder()
        // Same User-Agent family as the official `curl | bash` installer: never name this software.
        .user_agent("curl/8.7.1")
        .https_only(true)
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(60))
        // Do NOT add `.no_proxy()` after this: it would drop the proxy and connect directly.
        .proxy(proxy)
        .build()
        .map_err(|e| format!("初始化下载客户端失败: {e}"))
}

/// Resolve ordered download routes honoring user's explicit network mode (`auto` | `direct` | `proxy`).
/// INVARIANT: Bulk component downloads NEVER automatically route through the user's residential IP
/// nodes (`state.nodes` / `sing-box`) — residential IP bandwidth is strictly reserved for Claude traffic!
/// The Claude Code binary is Claude traffic and does not come through here: see `claude_node_route`.
/// - `Direct`: strictly direct (`.no_proxy()`), never uses any proxy.
/// - `Proxy`: strictly custom proxy if provided; otherwise regular local non-hub proxies (Clash / system proxy).
/// - `Auto`: concurrently probes Direct/TUN + regular local non-hub proxies (4s), picking the fastest
///   working route (preferring Direct/TUN when healthy) and never touching residential IP nodes.
async fn resolve_download_routes(
    state: &AppState,
    mode: DownloadNetworkMode,
    custom_proxy: Option<&str>,
    probe_url: &str,
) -> Result<Vec<DownloadRoute>, String> {
    let clean_custom = custom_proxy
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    match mode {
        DownloadNetworkMode::Direct => Ok(vec![DownloadRoute {
            label: "直连".to_string(),
            proxy_url: None,
            force_no_proxy: true,
        }]),
        DownloadNetworkMode::Proxy => {
            if let Some(raw) = clean_custom {
                let clean = validate_proxy_url(&raw)?;
                let short = clean
                    .trim_start_matches("http://")
                    .trim_start_matches("https://")
                    .to_string();
                return Ok(vec![DownloadRoute {
                    label: format!("代理 {short}"),
                    proxy_url: Some(clean),
                    force_no_proxy: false,
                }]);
            }

            let candidates: Vec<DownloadRoute> = detect_local_fast_proxy_candidates(state)
                .into_iter()
                .map(|u| {
                    let short = u.trim_start_matches("http://").to_string();
                    DownloadRoute {
                        label: format!("本机代理 {short}"),
                        proxy_url: Some(u),
                        force_no_proxy: false,
                    }
                })
                .collect();

            if candidates.is_empty() {
                return Err(
                    "未检测到本机普通代理（已保护你的住宅 IP 节点，未消耗节点流量）。请填写普通代理地址（如 http://127.0.0.1:7897），或切换为「自动 / 直连」。"
                        .to_string(),
                );
            }

            // Probe so non-HTTP listening ports (e.g. SOCKS-only ports) are skipped immediately
            let mut working = Vec::new();
            for c in candidates {
                if probe_route_latency(&c, probe_url).await.is_some() {
                    working.push(c);
                }
            }
            if !working.is_empty() {
                return Ok(working);
            }
            Err(
                "本机常规代理均无法连通下载源（已保护住宅 IP 节点不消耗流量）。请手动填写可用 HTTP 代理地址，或切换为「直连 / 自动」。"
                    .to_string(),
            )
        }
        DownloadNetworkMode::Auto => {
            let mut fast_candidates = vec![DownloadRoute {
                label: "直连".to_string(),
                proxy_url: None,
                force_no_proxy: true,
            }];

            if let Some(raw) = clean_custom {
                if let Ok(clean) = validate_proxy_url(&raw) {
                    let short = clean
                        .trim_start_matches("http://")
                        .trim_start_matches("https://")
                        .to_string();
                    fast_candidates.push(DownloadRoute {
                        label: format!("代理 {short}"),
                        proxy_url: Some(clean),
                        force_no_proxy: false,
                    });
                }
            }

            for u in detect_local_fast_proxy_candidates(state) {
                if !fast_candidates
                    .iter()
                    .any(|c| c.proxy_url.as_deref() == Some(u.as_str()))
                {
                    let short = u.trim_start_matches("http://").to_string();
                    fast_candidates.push(DownloadRoute {
                        label: format!("本机代理 {short}"),
                        proxy_url: Some(u),
                        force_no_proxy: false,
                    });
                }
            }

            // Probe Direct & regular local proxies concurrently (max ~5s total!)
            let mut set = tokio::task::JoinSet::new();
            for (idx, cand) in fast_candidates.iter().cloned().enumerate() {
                let url = probe_url.to_string();
                set.spawn(async move {
                    let lat = probe_route_latency(&cand, &url).await;
                    (idx, cand, lat)
                });
            }

            let mut probed: Vec<(usize, DownloadRoute, Duration)> = Vec::new();
            while let Some(res) = set.join_next().await {
                if let Ok((idx, cand, Some(lat))) = res {
                    probed.push((idx, cand, lat));
                }
            }

            // Sort by latency, giving Direct (idx == 0) a modest 250ms preference so healthy direct/TUN
            // connections aren't needlessly bounced through a local port.
            probed.sort_by_key(|(idx, _, lat)| {
                let ms = lat.as_millis() as u64;
                if *idx == 0 {
                    ms.saturating_sub(250)
                } else {
                    ms
                }
            });

            let ordered: Vec<DownloadRoute> =
                probed.into_iter().map(|(_, c, _)| c).collect();

            if ordered.is_empty() {
                return Err(
                    "直连与本机常规代理均无法访问下载源（已保护你的住宅 IP 节点，未消耗任何节点流量）。请开启系统代理 / Clash，或在「代理」模式填写普通代理地址后重试。"
                        .to_string(),
                );
            }

            Ok(ordered)
        }
    }
}

async fn stream_download_bytes(
    client: &reqwest::Client,
    url: Url,
    component: &str,
    label: &str,
    route_label: &str,
    expected_total: Option<u64>,
    sink: Option<ProgressSink<'_>>,
) -> Result<Vec<u8>, String> {
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("连接失败 ({route_label}): {e}"))?
        .error_for_status()
        .map_err(|e| format!("HTTP 错误 ({route_label}): {e}"))?;

    let total = resp.content_length().or(expected_total);
    let mut buf = Vec::with_capacity(total.unwrap_or(0).min(512 * 1024 * 1024) as usize);
    let started = Instant::now();
    let mut last_emit = Instant::now() - Duration::from_secs(1);

    emit_progress(sink, component, label, route_label, "downloading", 0, total, 0);

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("读取数据中断 ({route_label}): {e}"))?
    {
        buf.extend_from_slice(&chunk);
        if last_emit.elapsed() >= Duration::from_millis(200) {
            let elapsed = started.elapsed().as_secs_f64().max(0.05);
            let speed = (buf.len() as f64 / elapsed) as u64;
            emit_progress(
                sink,
                component,
                label,
                route_label,
                "downloading",
                buf.len() as u64,
                total,
                speed,
            );
            last_emit = Instant::now();
        }
    }

    let elapsed = started.elapsed().as_secs_f64().max(0.05);
    let speed = (buf.len() as f64 / elapsed) as u64;
    emit_progress(
        sink,
        component,
        label,
        route_label,
        "verifying",
        buf.len() as u64,
        total.or(Some(buf.len() as u64)),
        speed,
    );
    Ok(buf)
}

async fn stream_download_to_file(
    client: &reqwest::Client,
    url: Url,
    dest_path: &Path,
    component: &str,
    label: &str,
    route_label: &str,
    expected_total: Option<u64>,
    sink: Option<ProgressSink<'_>>,
) -> Result<u64, String> {
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("连接失败 ({route_label}): {e}"))?
        .error_for_status()
        .map_err(|e| format!("HTTP 错误 ({route_label}): {e}"))?;

    let total = resp.content_length().or(expected_total);
    let _ = fs::remove_file(dest_path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dest_path)
        .map_err(|e| format!("创建临时下载文件失败: {e}"))?;

    let started = Instant::now();
    let mut last_emit = Instant::now() - Duration::from_secs(1);
    let mut written: u64 = 0;

    emit_progress(sink, component, label, route_label, "downloading", 0, total, 0);

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| {
            let _ = fs::remove_file(dest_path);
            format!("读取数据中断 ({route_label}): {e}")
        })?
    {
        if let Err(e) = file.write_all(&chunk) {
            let _ = fs::remove_file(dest_path);
            return Err(format!("写入临时文件失败 ({route_label}): {e}"));
        }
        written += chunk.len() as u64;
        if last_emit.elapsed() >= Duration::from_millis(200) {
            let elapsed = started.elapsed().as_secs_f64().max(0.05);
            let speed = (written as f64 / elapsed) as u64;
            emit_progress(
                sink,
                component,
                label,
                route_label,
                "downloading",
                written,
                total,
                speed,
            );
            last_emit = Instant::now();
        }
    }
    let _ = file.flush();
    drop(file);

    let elapsed = started.elapsed().as_secs_f64().max(0.05);
    let speed = (written as f64 / elapsed) as u64;
    emit_progress(
        sink,
        component,
        label,
        route_label,
        "verifying",
        written,
        total.or(Some(written)),
        speed,
    );
    Ok(written)
}

/// 1-click download & install official Docker Desktop DMG for Apple Silicon / Intel,
/// strictly verifying Docker Inc.'s Apple Team ID (`9BNSXJN65R`).
pub async fn install_docker_desktop(
    state: &AppState,
    mode: DownloadNetworkMode,
    download_proxy: Option<&str>,
    sink: Option<ProgressSink<'_>>,
) -> Result<ActionFeedback, String> {
    if docker_daemon_info().0 || is_docker_app_installed() {
        return start_docker_desktop().await;
    }

    ensure_hub_dirs()?;
    let dmg_url = match sys_fast::host_cpu_arch() {
        "aarch64" => "https://desktop.docker.com/mac/main/arm64/Docker.dmg",
        "x86_64" => "https://desktop.docker.com/mac/main/amd64/Docker.dmg",
        other => return Err(format!("不支持的 CPU 架构: {other}")),
    };
    let parsed_dmg_url = Url::parse(dmg_url).map_err(|e| format!("无效 DMG 地址: {e}"))?;

    emit_progress(sink, "docker", "Docker Desktop", "探测最快线路", "probing", 0, None, 0);
    let routes = resolve_download_routes(state, mode, download_proxy, dmg_url).await?;

    let work_id = Uuid::new_v4().to_string();
    let dmg_path = hub_root()
        .join("runtime")
        .join(format!("Docker-{work_id}.dmg"));
    let mount_point = hub_root()
        .join("runtime")
        .join(format!("Docker-mnt-{work_id}"));

    let mut last_err = String::new();
    let mut downloaded_opt: Option<(u64, String)> = None;
    for route in &routes {
        let client = match build_streaming_client(
            route.proxy_url.as_deref(),
            route.force_no_proxy,
            15,
            60,
        ) {
            Ok(c) => c,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        match stream_download_to_file(
            &client,
            parsed_dmg_url.clone(),
            &dmg_path,
            "docker",
            "Docker Desktop",
            &route.label,
            None,
            sink,
        )
        .await
        {
            Ok(sz) => {
                downloaded_opt = Some((sz, route.label.clone()));
                break;
            }
            Err(e) => {
                last_err = e;
            }
        }
    }

    let (dmg_size, used_route) = downloaded_opt.ok_or_else(|| {
        let _ = fs::remove_file(&dmg_path);
        format!("下载 Docker Desktop DMG 失败（可切换「自动 / 直连 / 代理」重试）: {last_err}")
    })?;

    fs::create_dir_all(&mount_point).map_err(|e| format!("创建挂载目录失败: {e}"))?;
    let _ = fs::set_permissions(&mount_point, fs::Permissions::from_mode(0o700));

    let attach = Command::new("/usr/bin/hdiutil")
        .stdin(Stdio::null())
        .args([
            "attach",
            "-readonly",
            "-nobrowse",
            "-noautoopen",
            "-quiet",
            "-mountpoint",
        ])
        .arg(&mount_point)
        .arg(&dmg_path)
        .output()
        .map_err(|e| format!("挂载 Docker DMG 失败: {e}"))?;

    if !attach.status.success() {
        let _ = fs::remove_file(&dmg_path);
        let _ = fs::remove_dir_all(&mount_point);
        return Err(format!(
            "挂载 Docker DMG 失败: {}",
            String::from_utf8_lossy(&attach.stderr).trim()
        ));
    }

    let src_app = mount_point.join("Docker.app");
    if !src_app.is_dir() {
        let _ = Command::new("/usr/bin/hdiutil")
            .stdin(Stdio::null())
            .args(["detach", "-quiet", "-force"])
            .arg(&mount_point)
            .output();
        let _ = fs::remove_file(&dmg_path);
        let _ = fs::remove_dir_all(&mount_point);
        return Err("挂载的 DMG 中未找到 Docker.app".to_string());
    }

    // Strict Apple code signature + Docker Inc. Team ID verification
    let requirement = format!(
        "anchor apple generic and certificate leaf[subject.OU] = \"{DOCKER_TEAM_ID}\""
    );
    let verify = Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", "-R", &requirement])
        .arg(&src_app)
        .output();
    if !verify.map(|o| o.status.success()).unwrap_or(false) {
        let _ = Command::new("/usr/bin/hdiutil")
            .stdin(Stdio::null())
            .args(["detach", "-quiet", "-force"])
            .arg(&mount_point)
            .output();
        let _ = fs::remove_file(&dmg_path);
        let _ = fs::remove_dir_all(&mount_point);
        return Err(format!(
            "Docker.app 代码签名或 Team ID ({DOCKER_TEAM_ID}) 校验未通过，已终止安装！"
        ));
    }

    let direct = Command::new("/usr/bin/ditto")
        .arg(&src_app)
        .arg("/Applications/Docker.app")
        .output();

    let installed = match direct {
        Ok(o) if o.status.success() && Path::new("/Applications/Docker.app").is_dir() => true,
        _ => {
            let mut child = Command::new("/usr/bin/osascript")
                .args(["-", &src_app.to_string_lossy()])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("拉起管理员授权弹窗失败: {e}"))?;
            if let Some(mut stdin) = child.stdin.take() {
                let script = "on run argv\nset srcPath to quoted form of (item 1 of argv)\ndo shell script \"rm -rf /Applications/Docker.app && ditto \" & srcPath & \" /Applications/Docker.app\" with administrator privileges\nend run\n";
                let _ = stdin.write_all(script.as_bytes());
            }
            let osa = child
                .wait_with_output()
                .map_err(|e| format!("等待管理员授权失败: {e}"))?;
            osa.status.success() && Path::new("/Applications/Docker.app").is_dir()
        }
    };

    let _ = Command::new("/usr/bin/hdiutil")
        .stdin(Stdio::null())
        .args(["detach", "-quiet", "-force"])
        .arg(&mount_point)
        .output();
    let _ = fs::remove_file(&dmg_path);
    let _ = fs::remove_dir_all(&mount_point);

    if !installed {
        return Err("安装 Docker Desktop 到 /Applications 未完成（可能取消了系统授权弹窗）".to_string());
    }

    let _ = Command::new("/usr/bin/open")
        .arg("/Applications/Docker.app")
        .spawn();
    emit_progress(
        sink,
        "docker",
        "Docker Desktop",
        &used_route,
        "done",
        dmg_size,
        Some(dmg_size),
        0,
    );

    Ok(ActionFeedback {
        ok: true,
        message: format!("Docker Desktop 已安装（线路：{used_route}）"),
        detail: Some("已通过 Apple 签名校验并自动拉起 Docker Desktop，首次启动完成引导后即可构建镜像。".to_string()),
    })
}

/// Launch Docker Desktop / OrbStack / Rancher Desktop and wait up to 45s for the Docker daemon.
pub async fn start_docker_desktop() -> Result<ActionFeedback, String> {
    if docker_daemon_info().0 {
        return Ok(ActionFeedback {
            ok: true,
            message: "Docker 引擎已在运行中".to_string(),
            detail: None,
        });
    }
    let home = home_dir();
    let app_to_open = [
        PathBuf::from("/Applications/OrbStack.app"),
        home.join("Applications").join("OrbStack.app"),
        PathBuf::from("/Applications/Docker.app"),
        home.join("Applications").join("Docker.app"),
        PathBuf::from("/Applications/Rancher Desktop.app"),
        home.join("Applications").join("Rancher Desktop.app"),
    ]
    .into_iter()
    .find(|p| p.is_dir());

    if let Some(app_path) = app_to_open {
        let _ = Command::new("/usr/bin/open").arg(&app_path).spawn();
    } else if !is_docker_app_installed() {
        return Err("尚未安装 Docker Desktop 或 OrbStack，请先点击「一键下载安装 Docker Desktop」。".to_string());
    }
    let deadline = Instant::now() + Duration::from_secs(45);
    while Instant::now() < deadline {
        if docker_daemon_info().0 {
            return Ok(ActionFeedback {
                ok: true,
                message: "Docker 引擎启动完成，已就绪".to_string(),
                detail: None,
            });
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Ok(ActionFeedback {
        ok: false,
        message: "已拉起 Docker / OrbStack，但守护进程尚未就绪".to_string(),
        detail: Some("请检查菜单栏图标是否完成初始化（或首次许可弹窗），稍候再刷新。".to_string()),
    })
}

/// 1-click download official SagerNet/sing-box Linux binary for the Docker container arch.
pub async fn download_linux_singbox(
    state: &AppState,
    mode: DownloadNetworkMode,
    download_proxy: Option<&str>,
    sink: Option<ProgressSink<'_>>,
) -> Result<ActionFeedback, String> {
    ensure_hub_dirs()?;
    let (_, docker_arch, _) = docker_daemon_info();
    let arch = normalized_host_linux_arch(docker_arch.as_deref());
    let suffix = format!("linux-{arch}.tar.gz");

    emit_progress(sink, "singbox_linux", "Linux sing-box", "探测最快线路", "probing", 0, None, 0);
    // Probe github.com web redirect instead of api.github.com (avoids 60/hr unauthenticated 403!)
    let routes = resolve_download_routes(
        state,
        mode,
        download_proxy,
        "https://github.com/SagerNet/sing-box/releases/latest",
    )
    .await?;

    let mut last_err = String::new();
    let mut fetched: Option<(String, Vec<u8>, String)> = None;

    for route in &routes {
        let client = match build_streaming_client(
            route.proxy_url.as_deref(),
            route.force_no_proxy,
            15,
            45,
        ) {
            Ok(c) => c,
            Err(e) => {
                last_err = e;
                continue;
            }
        };

        let tag = match crate::installer::resolve_github_latest_tag(&client, "SagerNet/sing-box")
            .await
        {
            Ok(t) => t,
            Err(e) => {
                last_err = format!("查询 Linux sing-box 失败 ({}): {e}", route.label);
                continue;
            }
        };

        let target_check = singbox_linux_asset_path(arch);
        if target_check.is_file()
            && read_asset_version(&target_check).as_deref() == Some(tag.as_str())
        {
            emit_progress(sink, "singbox_linux", "Linux sing-box", &route.label, "done", 0, Some(0), 0);
            return Ok(ActionFeedback {
                ok: true,
                message: format!("Linux sing-box 已是最新版 ({tag})，跳过下载"),
                detail: None,
            });
        }

        let ver_clean = tag.trim_start_matches('v');
        let download_url = format!(
            "https://github.com/SagerNet/sing-box/releases/download/{tag}/sing-box-{ver_clean}-{suffix}"
        );
        let safe_url = validate_github_asset_url(&download_url)?;
        match stream_download_bytes(
            &client,
            safe_url,
            "singbox_linux",
            "Linux sing-box",
            &route.label,
            None,
            sink,
        )
        .await
        {
            Ok(bytes) => {
                fetched = Some((tag, bytes, route.label.clone()));
                break;
            }
            Err(e) => {
                last_err = e;
            }
        }
    }

    let (tag, bytes, used_route) = fetched
        .ok_or_else(|| format!("下载 Linux sing-box 失败（可切换「自动 / 直连 / 代理」重试）: {last_err}"))?;

    let gz = GzDecoder::new(Cursor::new(bytes));
    let mut archive = Archive::new(gz);
    let mut bin_bytes: Option<Vec<u8>> = None;
    for entry_res in archive
        .entries()
        .map_err(|e| format!("解压 Linux sing-box 失败: {e}"))?
    {
        let mut entry = entry_res.map_err(|e| format!("读取压缩包条目失败: {e}"))?;
        let path = entry.path().map_err(|e| format!("读取条目路径失败: {e}"))?;
        if path.file_name().and_then(|n| n.to_str()) == Some("sing-box") {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut buf)
                .map_err(|e| format!("提取 Linux sing-box 失败: {e}"))?;
            bin_bytes = Some(buf);
            break;
        }
    }

    let raw_bin = bin_bytes.ok_or_else(|| "压缩包内未找到 sing-box 可执行文件".to_string())?;
    if !is_valid_elf_binary(&raw_bin) {
        return Err("下载的 Linux sing-box 不是有效的 ELF 二进制文件，已拒绝写入".to_string());
    }

    let target = singbox_linux_asset_path(arch);
    atomic_write(&target, &raw_bin, 0o755)?;
    atomic_write(&asset_version_path(&target), format!("{tag}\n").as_bytes(), 0o600)?;
    emit_progress(
        sink,
        "singbox_linux",
        "Linux sing-box",
        &used_route,
        "done",
        raw_bin.len() as u64,
        Some(raw_bin.len() as u64),
        0,
    );

    Ok(ActionFeedback {
        ok: true,
        message: format!("Linux sing-box ({tag}) 下载完成（{used_route}）"),
        detail: Some(target.to_string_lossy().to_string()),
    })
}

/// Parse standard `sha256sum` file lines (`<64-hex>  <filename>`) for a specific asset name.
pub fn parse_sha256sums_for(text: &str, filename: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        if name == filename && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// 1-click download official `yetone/magpie` `magpie-cli-linux-{arm64|amd64}` and strictly verify SHA-256.
pub async fn download_linux_magpie(
    state: &AppState,
    mode: DownloadNetworkMode,
    download_proxy: Option<&str>,
    sink: Option<ProgressSink<'_>>,
) -> Result<ActionFeedback, String> {
    ensure_hub_dirs()?;
    let (_, docker_arch, _) = docker_daemon_info();
    let arch = normalized_host_linux_arch(docker_arch.as_deref());
    let asset_name = format!("magpie-cli-linux-{arch}");

    emit_progress(sink, "magpie_linux", "Linux magpie-cli", "探测最快线路", "probing", 0, None, 0);
    let routes = resolve_download_routes(
        state,
        mode,
        download_proxy,
        "https://github.com/yetone/magpie/releases/latest",
    )
    .await?;

    let mut last_err = String::new();
    let mut fetched: Option<(String, Vec<u8>, String, String)> = None;

    for route in &routes {
        let client = match build_streaming_client(
            route.proxy_url.as_deref(),
            route.force_no_proxy,
            15,
            45,
        ) {
            Ok(c) => c,
            Err(e) => {
                last_err = e;
                continue;
            }
        };

        let tag = match crate::installer::resolve_github_latest_tag(&client, "yetone/magpie").await
        {
            Ok(t) => t,
            Err(e) => {
                last_err = format!("查询 Magpie 最新版本失败 ({}): {e}", route.label);
                continue;
            }
        };

        let target_check = magpie_linux_asset_path(arch);
        if target_check.is_file()
            && read_asset_version(&target_check).as_deref() == Some(tag.as_str())
        {
            emit_progress(sink, "magpie_linux", "Linux magpie-cli", &route.label, "done", 0, Some(0), 0);
            return Ok(ActionFeedback {
                ok: true,
                message: format!("Linux magpie-cli 已是最新版 ({tag})，跳过下载"),
                detail: None,
            });
        }

        let bin_url = format!(
            "https://github.com/yetone/magpie/releases/download/{tag}/{asset_name}"
        );
        let sums_url = format!(
            "https://github.com/yetone/magpie/releases/download/{tag}/SHA256SUMS"
        );
        let bin_size: Option<u64> = None;

        let safe_sums_url = validate_github_asset_url(&sums_url)?;
        let sums_text = match client
            .get(safe_sums_url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
        {
            Ok(r) => match r.text().await {
                Ok(t) => t,
                Err(e) => {
                    last_err = format!("读取 SHA256SUMS 失败 ({}): {e}", route.label);
                    continue;
                }
            },
            Err(e) => {
                last_err = format!("下载 SHA256SUMS 失败 ({}): {e}", route.label);
                continue;
            }
        };

        let Some(expected_sha) = parse_sha256sums_for(&sums_text, &asset_name) else {
            last_err = format!("SHA256SUMS 中未找到 {asset_name} 的校验值");
            continue;
        };

        let safe_bin_url = validate_github_asset_url(&bin_url)?;
        match stream_download_bytes(
            &client,
            safe_bin_url,
            "magpie_linux",
            "Linux magpie-cli",
            &route.label,
            bin_size,
            sink,
        )
        .await
        {
            Ok(bin_bytes) => {
                fetched = Some((tag, bin_bytes, expected_sha, route.label.clone()));
                break;
            }
            Err(e) => {
                last_err = e;
            }
        }
    }

    let (tag, bin_bytes, expected_sha, used_route) = fetched.ok_or_else(|| {
        format!("下载 Linux magpie-cli 失败（可切换「自动 / 直连 / 代理」重试）: {last_err}")
    })?;

    if !is_valid_elf_binary(&bin_bytes) {
        return Err(format!("{asset_name} 不是有效的 Linux ELF 可执行文件"));
    }
    let actual_sha = sha256_hex(&bin_bytes);
    if actual_sha != expected_sha {
        return Err(format!(
            "{asset_name} SHA-256 校验失败！期望 {expected_sha}，实际 {actual_sha}"
        ));
    }

    let target = magpie_linux_asset_path(arch);
    atomic_write(&target, &bin_bytes, 0o755)?;
    atomic_write(&asset_version_path(&target), format!("{tag}\n").as_bytes(), 0o600)?;
    emit_progress(
        sink,
        "magpie_linux",
        "Linux magpie-cli",
        &used_route,
        "done",
        bin_bytes.len() as u64,
        Some(bin_bytes.len() as u64),
        0,
    );

    Ok(ActionFeedback {
        ok: true,
        message: format!("Linux magpie-cli ({tag}) 下载完成（{used_route}）"),
        detail: Some(format!("SHA-256: {}…", &actual_sha[..16])),
    })
}

/// 1-click download official Anthropic Linux Claude Code static binary from `downloads.claude.ai`
/// (public anonymous GCS CDN with ZERO account/cookie/token data), supporting auto direct/local-proxy/node fallback
/// while strictly verifying BOTH official manifest SHA-256 checksum AND exact byte size.
pub async fn download_linux_claude(
    state: &AppState,
    sink: Option<ProgressSink<'_>>,
) -> Result<ActionFeedback, String> {
    ensure_hub_dirs()?;
    let (_, docker_arch, _) = docker_daemon_info();
    let arch = normalized_host_linux_arch(docker_arch.as_deref());
    let platform = if arch == "arm64" {
        "linux-arm64"
    } else {
        "linux-x64"
    };

    let base = "https://downloads.claude.ai/claude-code-releases";
    emit_progress(sink, "claude_linux", "Linux claude", "经住宅节点", "probing", 0, None, 0);
    // One route on purpose: if the node fails, the download fails (no other way out).
    let routes = [claude_node_route(state)?];

    let mut last_err = String::new();
    let mut fetched: Option<(String, Vec<u8>, String, u64, String)> = None;

    for route in &routes {
        let client = match build_claude_client(route.proxy_url.as_deref().unwrap_or_default()) {
            Ok(c) => c,
            Err(e) => {
                last_err = e;
                continue;
            }
        };

        let version_raw = match client
            .get(format!("{base}/latest"))
            .send()
            .await
            .and_then(|r| r.error_for_status())
        {
            Ok(r) => match r.text().await {
                Ok(t) => t,
                Err(e) => {
                    last_err = format!("读取 Claude Code 版本号失败 ({}): {e}", route.label);
                    continue;
                }
            },
            Err(e) => {
                last_err = format!("获取 Claude Code 版本号失败 ({}): {e}", route.label);
                continue;
            }
        };
        let version = version_raw.trim().to_string();
        if !is_valid_claude_version_str(&version) {
            last_err = format!(
                "downloads.claude.ai 返回异常版本串 ({})，可能受地区/规则拦截",
                route.label
            );
            continue;
        }

        let target_check = claude_linux_asset_path(arch);
        if target_check.is_file()
            && read_asset_version(&target_check).as_deref() == Some(version.as_str())
        {
            emit_progress(sink, "claude_linux", "Linux claude", &route.label, "done", 0, Some(0), 0);
            return Ok(ActionFeedback {
                ok: true,
                message: format!("Linux claude 已是最新版 (v{version})，跳过下载"),
                detail: None,
            });
        }

        let manifest: Value = match client
            .get(format!("{base}/{version}/manifest.json"))
            .send()
            .await
            .and_then(|r| r.error_for_status())
        {
            Ok(r) => match r.json().await {
                Ok(v) => v,
                Err(e) => {
                    last_err = format!("解析 manifest.json 失败 ({}): {e}", route.label);
                    continue;
                }
            },
            Err(e) => {
                last_err = format!("获取 manifest.json 失败 ({}): {e}", route.label);
                continue;
            }
        };

        let Some(entry) = manifest.pointer(&format!("/platforms/{platform}")) else {
            last_err = format!("manifest.json 中未找到 {platform} 平台条目");
            continue;
        };
        let Some(expected_sha) = entry
            .get("checksum")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
        else {
            last_err = "manifest.json 缺少有效的 SHA-256 checksum".to_string();
            continue;
        };
        let Some(expected_size) = entry
            .get("size")
            .and_then(|v| v.as_u64())
            .filter(|sz| *sz > 1024)
        else {
            last_err = "manifest.json 缺少有效的二进制文件大小".to_string();
            continue;
        };
        let bin_name = entry
            .get("binary")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains('\\'))
            .unwrap_or("claude");

        let bin_url = format!("{base}/{version}/{platform}/{bin_name}");
        let parsed = Url::parse(&bin_url).map_err(|e| format!("构建下载地址失败: {e}"))?;
        if parsed.host_str() != Some("downloads.claude.ai") {
            return Err("安全拦截：拒绝非官方 downloads.claude.ai 下载地址".to_string());
        }

        match stream_download_bytes(
            &client,
            parsed,
            "claude_linux",
            "Linux claude",
            &route.label,
            Some(expected_size),
            sink,
        )
        .await
        {
            Ok(bytes) => {
                fetched = Some((version, bytes, expected_sha, expected_size, route.label.clone()));
                break;
            }
            Err(e) => {
                last_err = e;
            }
        }
    }

    let (version, bytes, expected_sha, expected_size, used_route) = fetched.ok_or_else(|| {
        format!("下载官方 Linux claude 失败（只走住宅节点；请检查该节点后重试）: {last_err}")
    })?;

    if bytes.len() as u64 != expected_size {
        return Err(format!(
            "Linux claude 文件大小校验失败！期望 {expected_size} 字节，实际 {} 字节",
            bytes.len()
        ));
    }
    if !is_valid_elf_binary(&bytes) {
        return Err("下载的 Linux claude 不是有效的 ELF 二进制文件".to_string());
    }
    let actual_sha = sha256_hex(&bytes);
    if actual_sha != expected_sha {
        return Err(format!(
            "Linux claude SHA-256 校验失败！期望 {expected_sha}，实际 {actual_sha}"
        ));
    }

    let target = claude_linux_asset_path(arch);
    atomic_write(&target, &bytes, 0o755)?;
    atomic_write(
        &asset_version_path(&target),
        format!("{version}\n").as_bytes(),
        0o600,
    )?;
    emit_progress(
        sink,
        "claude_linux",
        "Linux claude",
        &used_route,
        "done",
        bytes.len() as u64,
        Some(bytes.len() as u64),
        0,
    );

    Ok(ActionFeedback {
        ok: true,
        message: format!(
            "官方 Linux claude ({version}) 下载完成（{used_route}，消耗住宅流量约 {} MB）",
            bytes.len() / 1_000_000
        ),
        detail: Some(format!("SHA-256: {}…", &actual_sha[..16])),
    })
}

const SLOT_ENTRYPOINT_SH: &str = r#"#!/usr/bin/env bash
set -euo pipefail
umask 077

# Upgrade runtime locale to en_US.UTF-8 whenever the slot image has generated it (safe on older images).
if command -v locale >/dev/null 2>&1; then
  case "$(locale -a 2>/dev/null || true)" in
    *en_US.utf*|*en_US.UTF*)
      export LANG="en_US.UTF-8"
      export LC_ALL="en_US.UTF-8"
      ;;
  esac
fi

mkdir -p /config/home /config/magpie /config/cache /config/data /config/state
chmod 700 /config/home /config/magpie /config/cache /config/data /config/state 2>/dev/null || true

# Ensure safe container settings inside the isolated slot (idempotent, zero external traffic)
/usr/local/bin/magpie settings set signInLinkOnly on >/dev/null 2>&1 || true
/usr/local/bin/magpie claude-code auto off >/dev/null 2>&1 || true
/usr/local/bin/magpie provider on claude >/dev/null 2>&1 || true

# Seed the per-slot gateway key from the read-only mounted secret file (never leaked in docker env!)
# Note: Magpie accepts custom secrets ONLY via `gateway-key rotate <id> --key -` (not `add --key -`),
# and custom secrets must NOT start with `sk-magpie-`.
KEY_FILE="/run/cph-secret/gateway.key"
SEED_MARK="/config/magpie/.cph-gateway-key-sha"
if [[ -f "$KEY_FILE" ]]; then
  KEY_VAL="$(tr -d '\r\n' < "$KEY_FILE")"
  if [[ -n "$KEY_VAL" ]]; then
    KEY_SHA="$(printf '%s' "$KEY_VAL" | sha256sum | awk '{print $1}')"
    PREV_SHA="$(cat "$SEED_MARK" 2>/dev/null || true)"
    if [[ "$KEY_SHA" != "$PREV_SHA" ]]; then
      KEY_ID="$(/usr/local/bin/magpie gateway-key list 2>/dev/null | awk '$2=="cph-host"{print $1}' | head -n 1 || true)"
      if [[ -z "$KEY_ID" ]]; then
        /usr/local/bin/magpie gateway-key add cph-host >/dev/null
        KEY_ID="$(/usr/local/bin/magpie gateway-key list 2>/dev/null | awk '$2=="cph-host"{print $1}' | head -n 1 || true)"
      fi
      if [[ -n "$KEY_ID" ]]; then
        printf '%s\n' "$KEY_VAL" | /usr/local/bin/magpie gateway-key rotate "$KEY_ID" --key - >/dev/null
        printf '%s\n' "$KEY_SHA" > "$SEED_MARK"
        chmod 600 "$SEED_MARK" 2>/dev/null || true
      fi
    fi
  fi
fi

exec /usr/local/bin/magpie serve
"#;

/// Rewrite `127.0.0.1` / `localhost` in a build-time HTTP proxy URL to `host.docker.internal`
/// so `docker build` containers can pull Debian packages cleanly through a Mac host proxy.
fn docker_build_proxy_url(raw: &str) -> Option<String> {
    let mut u = Url::parse(raw.trim()).ok()?;
    let host = u.host_str()?.to_ascii_lowercase();
    if host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]" {
        let _ = u.set_host(Some("host.docker.internal"));
    }
    Some(u.to_string().trim_end_matches('/').to_string())
}

/// 1-click build minimal local Docker images (`claude-hub-egress:latest` & `claude-hub-slot:latest`)
/// using ONLY our verified local assets. Respects `auto` / `direct` / `proxy` cleanly.
pub async fn build_slot_images(
    state: &AppState,
    mode: DownloadNetworkMode,
    download_proxy: Option<&str>,
    sink: Option<ProgressSink<'_>>,
) -> Result<ActionFeedback, String> {
    ensure_hub_dirs()?;
    let (running, docker_arch, _) = docker_daemon_info();
    if !running {
        crate::installer::record_middleware_demand(
            "docker",
            None,
            "构建硬件隔离槽镜像需要运行 Docker / OrbStack",
        );
        return Err("Docker 引擎未运行，请先启动 Docker Desktop 后再构建槽位镜像。".to_string());
    }
    let arch = normalized_host_linux_arch(docker_arch.as_deref());
    let sb = singbox_linux_asset_path(arch);
    let mg = magpie_linux_asset_path(arch);
    let cl = claude_linux_asset_path(arch);

    if !sb.is_file() {
        return Err("缺少 Linux sing-box 二进制，请先一键下载 Linux sing-box。".to_string());
    }
    if !mg.is_file() {
        return Err("缺少 Linux Magpie CLI 二进制，请先一键下载 Linux Magpie CLI。".to_string());
    }
    if !cl.is_file() {
        return Err("缺少官方 Linux Claude Code 二进制，请先一键下载 Linux Claude Code。".to_string());
    }

    emit_progress(sink, "images", "本地隔离镜像", "探测构建线路", "probing", 0, None, 0);
    let routes = resolve_download_routes(
        state,
        mode,
        download_proxy,
        "https://deb.debian.org/debian/dists/trixie/Release",
    )
    .await?;
    let picked = routes.into_iter().next().unwrap_or(DownloadRoute {
        label: "直连".to_string(),
        proxy_url: None,
        force_no_proxy: true,
    });
    let container_proxy = picked
        .proxy_url
        .as_deref()
        .and_then(docker_build_proxy_url);

    let ctx_dir = crate::storage::slots_root().join("build-ctx");
    if ctx_dir.exists() {
        let _ = fs::remove_dir_all(&ctx_dir);
    }
    fs::create_dir_all(&ctx_dir).map_err(|e| format!("创建镜像构建目录失败: {e}"))?;
    let _ = fs::set_permissions(&ctx_dir, fs::Permissions::from_mode(0o700));

    fs::copy(&sb, ctx_dir.join("sing-box"))
        .map_err(|e| format!("复制 Linux sing-box 到构建上下文失败: {e}"))?;
    fs::copy(&mg, ctx_dir.join("magpie"))
        .map_err(|e| format!("复制 Linux magpie 到构建上下文失败: {e}"))?;
    fs::copy(&cl, ctx_dir.join("claude"))
        .map_err(|e| format!("复制 Linux claude 到构建上下文失败: {e}"))?;
    atomic_write(
        &ctx_dir.join("entrypoint.sh"),
        SLOT_ENTRYPOINT_SH.as_bytes(),
        0o755,
    )?;

    let dockerfile_egress = r#"FROM debian:13-slim
ARG HTTP_PROXY
ARG HTTPS_PROXY
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY sing-box /usr/local/bin/sing-box
RUN chmod 0755 /usr/local/bin/sing-box
ENTRYPOINT ["/usr/local/bin/sing-box"]
"#;

    let host_uid = sys_fast::current_uid();
    let dockerfile_slot = r#"FROM debian:13-slim
ARG HTTP_PROXY
ARG HTTPS_PROXY
ARG HOST_UID=1000
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl iproute2 locales tzdata \
    && sed -i 's/^# *en_US.UTF-8/en_US.UTF-8/' /etc/locale.gen \
    && locale-gen en_US.UTF-8 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g ${HOST_UID} devuser 2>/dev/null || true \
    && useradd -u ${HOST_UID} -g ${HOST_UID} -m -d /config/home -s /bin/bash devuser 2>/dev/null \
       || useradd -u 1000 -m -d /config/home -s /bin/bash devuser
COPY magpie /usr/local/bin/magpie
COPY claude /usr/local/bin/claude
COPY entrypoint.sh /usr/local/bin/cph-slot-entrypoint.sh
RUN chmod 0755 /usr/local/bin/magpie /usr/local/bin/claude /usr/local/bin/cph-slot-entrypoint.sh
USER devuser
ENV HOME=/config/home \
    XDG_CONFIG_HOME=/config \
    XDG_CACHE_HOME=/config/cache \
    XDG_DATA_HOME=/config/data \
    XDG_STATE_HOME=/config/state \
    MAGPIE_ADDR=0.0.0.0:3425 \
    LANG=en_US.UTF-8 \
    LC_ALL=en_US.UTF-8 \
    DISABLE_TELEMETRY=1 \
    DISABLE_ERROR_REPORTING=1 \
    DISABLE_AUTOUPDATER=1 \
    DISABLE_UPDATES=1 \
    DISABLE_BUG_COMMAND=1 \
    DISABLE_FEEDBACK_COMMAND=1 \
    DISABLE_INSTALLATION_CHECKS=1 \
    DISABLE_GROWTHBOOK=1 \
    CLAUDE_CODE_DISABLE_FEATURE_FLAGS=1 \
    CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY=1 \
    CLAUDE_CODE_DISABLE_HOME_SETTINGS_SEED=1 \
    CLAUDE_CODE_IDE_SKIP_AUTO_INSTALL=1 \
    DO_NOT_TRACK=1 \
    OTEL_SDK_DISABLED=true \
    OTEL_METRICS_EXPORTER=none \
    OTEL_LOGS_EXPORTER=none \
    OTEL_TRACES_EXPORTER=none
EXPOSE 3425
ENTRYPOINT ["/usr/local/bin/cph-slot-entrypoint.sh"]
"#;

    atomic_write(
        &ctx_dir.join("Dockerfile.egress"),
        dockerfile_egress.as_bytes(),
        0o600,
    )?;
    atomic_write(
        &ctx_dir.join("Dockerfile.slot"),
        dockerfile_slot.as_bytes(),
        0o600,
    )?;

    let target_platform = format!("linux/{arch}");
    let run_one = |dockerfile: &'static str, tag: &'static str| {
        let ctx = ctx_dir.clone();
        let px = container_proxy.clone();
        let platform = target_platform.clone();
        async move {
            tokio::task::spawn_blocking(move || -> Result<(), String> {
                let mut cmd = docker_cmd()?;
                cmd.args([
                    "build",
                    "--platform",
                    &platform,
                    "--add-host=host.docker.internal:host-gateway",
                    "--build-arg",
                    &format!("HOST_UID={host_uid}"),
                    "-f",
                    &ctx.join(dockerfile).to_string_lossy(),
                    "-t",
                    tag,
                ]);
                if let Some(ref p) = px {
                    cmd.args(["--build-arg", &format!("HTTP_PROXY={p}")]);
                    cmd.args(["--build-arg", &format!("HTTPS_PROXY={p}")]);
                }
                cmd.arg(&ctx);
                let out = cmd
                    .output()
                    .map_err(|e| format!("执行 docker build ({tag}) 失败: {e}"))?;
                if !out.status.success() {
                    let err = String::from_utf8_lossy(&out.stderr);
                    let tail: String = err
                        .lines()
                        .rev()
                        .take(12)
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect::<Vec<_>>()
                        .join("\n");
                    return Err(format!("构建镜像 {tag} 失败：\n{tail}"));
                }
                Ok(())
            })
            .await
            .map_err(|e| format!("镜像构建线程异常: {e}"))?
        }
    };

    emit_progress(sink, "images", "并发构建 egress + slot 镜像", &picked.label, "building", 1, Some(2), 0);
    let (r1, r2) = tokio::join!(
        run_one("Dockerfile.egress", EGRESS_IMAGE),
        run_one("Dockerfile.slot", SLOT_IMAGE),
    );
    let res = r1.and(r2);

    let _ = fs::remove_dir_all(&ctx_dir);
    invalidate_docker_cache();
    res?;
    emit_progress(sink, "images", "本地隔离镜像", &picked.label, "done", 2, Some(2), 0);

    Ok(ActionFeedback {
        ok: true,
        message: format!("本地隔离镜像构建完成（{}）", picked.label),
        detail: Some(format!("{EGRESS_IMAGE} + {SLOT_IMAGE} (linux/{arch})")),
    })
}

/// 1-click prepare EVERY missing component needed for hardware isolation slots.
/// NEVER consumes residential IP node bandwidth.
pub async fn prepare_all_slot_components(
    state: &AppState,
    mode: DownloadNetworkMode,
    download_proxy: Option<&str>,
    sink: Option<ProgressSink<'_>>,
) -> Result<ActionFeedback, String> {
    let mut done = Vec::new();
    let st = inspect_slot_components(state);

    if !st.docker_running && !st.docker_app_installed {
        let fb = install_docker_desktop(state, mode, download_proxy, sink).await?;
        done.push(fb.message);
        if !docker_daemon_info().0 {
            return Ok(ActionFeedback {
                ok: true,
                message: "已安装并拉起 Docker Desktop，请先完成首次启动引导后再点一次「一键准备」".to_string(),
                detail: Some(done.join(" · ")),
            });
        }
    } else if !st.docker_running {
        let fb = start_docker_desktop().await?;
        if !fb.ok {
            return Ok(fb);
        }
        done.push(fb.message);
    }

    let st2 = inspect_slot_components(state);
    if !st2.singbox_linux_ready {
        let fb = download_linux_singbox(state, mode, download_proxy, sink).await?;
        done.push(fb.message);
    }
    if !st2.magpie_linux_ready {
        let fb = download_linux_magpie(state, mode, download_proxy, sink).await?;
        done.push(fb.message);
    }
    if !st2.claude_linux_ready {
        let fb = download_linux_claude(state, sink).await?;
        done.push(fb.message);
    }

    let st3 = inspect_slot_components(state);
    if !st3.egress_image_ready || !st3.slot_image_ready {
        let fb = build_slot_images(state, mode, download_proxy, sink).await?;
        done.push(fb.message);
    }

    if done.is_empty() {
        Ok(ActionFeedback {
            ok: true,
            message: "全部硬件隔离槽组件均已就绪".to_string(),
            detail: None,
        })
    } else {
        Ok(ActionFeedback {
            ok: true,
            message: format!("组件全部准备完成（{} 步）", done.len()),
            detail: Some(done.join(" → ")),
        })
    }
}

// ============================================================================
// Fail-Closed Per-Slot Egress `sing-box` Config Builder & Verifier
// ============================================================================

/// Build strict fail-closed `sing-box` config for `cph-egress-<alias>`:
/// - Inbound 1 (`in-slot-proxy`, `mixed` on `0.0.0.0:2080`): ONLY TCP, TLS SNI sniff, rejects all
///   43 TELEMETRY_DOMAINS + Anthropic IPv6 CIDRs, routes 1:1 to `node-exit` (ZERO direct!).
/// - Inbound 2 (`in-magpie-reverse`, `direct` on `0.0.0.0:3425`): ONLY forwards host loopback
///   requests straight to `<slot_ip>:3425` (`out-slot-lan`), strictly constrained by inbound + `/32`
///   destination IP + port `3425` so `in-slot-proxy` can NEVER touch `out-slot-lan`!
/// Load or create a host-only 32-hex secret for a hardware slot's egress sing-box stats API.
/// Stored in `slots/<slot_id>/egress-stats-secret` (mode 0600) and never mounted into `cph-slot`.
pub fn slot_egress_stats_secret(slot_id: &str) -> String {
    let dir = slot_dir(slot_id);
    let path = dir.join("egress-stats-secret");
    if let Ok(raw) = fs::read_to_string(&path) {
        let trimmed = raw.trim();
        if trimmed.len() >= 16 && trimmed.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return trimmed.to_string();
        }
    }
    let secret = Uuid::new_v4().simple().to_string();
    let _ = fs::create_dir_all(&dir);
    let _ = atomic_write(&path, secret.as_bytes(), 0o600);
    secret
}

/// Read the active `(host_loopback_port, secret)` of a hardware slot's egress stats API, if
/// the slot's `egress-config.json` includes `experimental.clash_api`.
pub fn read_slot_egress_stats_endpoint(slot: &HardwareSlot) -> Option<(u16, String)> {
    let gw_port = slot.gateway_port?;
    let host_port = crate::guard_spec::slot_stats_port(gw_port)?;
    let cfg_path = slot_dir(&slot.id).join("egress-config.json");
    let raw = fs::read_to_string(&cfg_path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let ca = val.pointer("/experimental/clash_api")?.as_object()?;
    let secret = ca.get("secret")?.as_str()?;
    if secret.len() < 16 {
        return None;
    }
    Some((host_port, secret.to_string()))
}

pub fn build_slot_egress_singbox_config(
    node: &ProxyNode,
    slot_ip: &str,
) -> Result<Value, String> {
    build_slot_egress_singbox_config_with_stats(node, slot_ip, None)
}

pub fn build_slot_egress_singbox_config_with_stats(
    node: &ProxyNode,
    slot_ip: &str,
    stats_secret: Option<&str>,
) -> Result<Value, String> {
    if let Some(ref probe) = node.last_probe {
        if let Some(ref cc) = probe.country {
            if let Some(rname) = restricted_region_name(cc) {
                return Err(format!(
                    "安全拦截：节点「{}」出口位于受限地区（{rname}），禁止用于 Claude 硬件隔离槽！",
                    node.name
                ));
            }
        }
    }

    let mut outbounds = build_node_outbounds(node, "node-exit")?;

    // If the node uses Clash detour (127.0.0.1:<port> on Mac host), rewrite ONLY the `-jump`
    // outbound to `host.docker.internal` so the Linux egress container reaches Mac Clash cleanly.
    if node.detour_enabled {
        for ob in &mut outbounds {
            let is_jump = ob
                .get("tag")
                .and_then(|v| v.as_str())
                .map(|t| t == "node-exit-jump")
                .unwrap_or(false);
            if is_jump {
                if let Some(m) = ob.as_object_mut() {
                    m.insert("server".into(), json!("host.docker.internal"));
                }
            }
        }
    }

    // Constrained reverse-forward outbound (strictly gated by route rule to exact slot_ip/32:3425!)
    outbounds.push(json!({
        "type": "direct",
        "tag": "out-slot-lan"
    }));

    let inbounds = vec![
        json!({
            "type": "mixed",
            "tag": "in-slot-proxy",
            "listen": "0.0.0.0",
            "listen_port": 2080
        }),
        json!({
            "type": "direct",
            "tag": "in-magpie-reverse",
            "listen": "0.0.0.0",
            "listen_port": 3425,
            "network": "tcp",
            "override_address": slot_ip,
            "override_port": 3425
        }),
    ];

    let rules = vec![
        // Rule 0: Sniff TLS SNI / HTTP Host on slot proxy inbound
        json!({
            "inbound": ["in-slot-proxy"],
            "action": "sniff"
        }),
        // Rule 1: Reject all 43 telemetry domains on slot proxy traffic
        json!({
            "inbound": ["in-slot-proxy"],
            "domain_suffix": TELEMETRY_DOMAINS,
            "action": "reject"
        }),
        // Rule 2: Reject Anthropic IPv6 CIDRs on slot proxy traffic (IPv4 residential proxy stability)
        json!({
            "inbound": ["in-slot-proxy"],
            "ip_cidr": crate::guard_spec::ANTHROPIC_BLOCK_V6,
            "action": "reject"
        }),
        // Rule 3: Strict 1:1 TCP-only egress for slot proxy
        json!({
            "inbound": ["in-slot-proxy"],
            "network": ["tcp"],
            "action": "route",
            "outbound": "node-exit"
        }),
        // Rule 4: Host Magpie reverse inbound ONLY to exact slot IP /32 port 3425
        json!({
            "inbound": ["in-magpie-reverse"],
            "network": ["tcp"],
            "ip_cidr": [format!("{slot_ip}/32")],
            "port": [3425],
            "action": "route",
            "outbound": "out-slot-lan"
        }),
        // Final catch-all: reject everything else (UDP/QUIC/STUN/unexpected targets)
        json!({
            "network": ["tcp", "udp"],
            "action": "reject"
        }),
    ];

    let mut cfg = json!({
        "log": {
            "level": "info",
            "timestamp": true
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules
        }
    });
    if let Some(secret) = stats_secret.map(str::trim).filter(|s| s.len() >= 16) {
        cfg["experimental"] = json!({
            "clash_api": {
                "external_controller": "0.0.0.0:9090",
                "secret": secret
            }
        });
    }
    Ok(cfg)
}

/// Strictly verify a per-slot egress `sing-box` config guarantees fail-closed isolation:
/// `in-slot-proxy` can ONLY go to `node-exit` (after sniff + 43 telemetry reject + TCP-only),
/// never `out-slot-lan` (`direct`), and `out-slot-lan` is locked to exact `<slot_ip>/32:3425`.
pub fn verify_slot_egress_fail_closed(cfg: &Value, expected_slot_ip: &str) -> bool {
    let Some(inbounds) = cfg.get("inbounds").and_then(|v| v.as_array()) else {
        return false;
    };
    let Some(outbounds) = cfg.get("outbounds").and_then(|v| v.as_array()) else {
        return false;
    };
    let Some(rules) = cfg.pointer("/route/rules").and_then(|v| v.as_array()) else {
        return false;
    };
    if inbounds.len() != 2 || rules.len() < 6 {
        return false;
    }

    // Disallow urltest / selector / extra direct outbounds
    let mut direct_count = 0usize;
    let mut has_node_exit = false;
    for ob in outbounds {
        let typ = ob.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let tag = ob.get("tag").and_then(|v| v.as_str()).unwrap_or("");
        if typ == "urltest" || typ == "selector" {
            return false;
        }
        if typ == "direct" {
            if tag != "out-slot-lan" {
                return false;
            }
            direct_count += 1;
        }
        if tag == "node-exit" {
            has_node_exit = true;
        }
    }
    if direct_count != 1 || !has_node_exit {
        return false;
    }

    // Verify Rule 1 rejects ALL 43 TELEMETRY_DOMAINS
    let has_telemetry_reject = rules.iter().any(|r| {
        r.get("action").and_then(|v| v.as_str()) == Some("reject")
            && r.get("domain_suffix")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| {
                    let set: HashSet<&str> = arr.iter().filter_map(|x| x.as_str()).collect();
                    TELEMETRY_DOMAINS.iter().all(|d| set.contains(d))
                })
    });
    if !has_telemetry_reject {
        return false;
    }

    // Verify NO rule routes `in-slot-proxy` to `out-slot-lan`
    let expected_cidr = format!("{expected_slot_ip}/32");
    for r in rules {
        if r.get("outbound").and_then(|v| v.as_str()) == Some("out-slot-lan") {
            let in_ok = r
                .get("inbound")
                .and_then(|v| v.as_array())
                .map(|a| a.len() == 1 && a[0].as_str() == Some("in-magpie-reverse"))
                .unwrap_or(false);
            let cidr_ok = r
                .get("ip_cidr")
                .and_then(|v| v.as_array())
                .map(|a| a.len() == 1 && a[0].as_str() == Some(expected_cidr.as_str()))
                .unwrap_or(false);
            let port_ok = r
                .get("port")
                .and_then(|v| v.as_array())
                .map(|a| a.len() == 1 && a[0].as_u64() == Some(3425))
                .unwrap_or(false);
            if !in_ok || !cidr_ok || !port_ok {
                return false;
            }
        }
    }

    // Verify `in-slot-proxy` routes strictly TCP-only to `node-exit`
    let proxy_route_ok = rules.iter().any(|r| {
        r.get("action").and_then(|v| v.as_str()) == Some("route")
            && r.get("outbound").and_then(|v| v.as_str()) == Some("node-exit")
            && r.get("inbound")
                .and_then(|v| v.as_array())
                .map(|a| a.len() == 1 && a[0].as_str() == Some("in-slot-proxy"))
                .unwrap_or(false)
            && r.get("network")
                .and_then(|v| v.as_array())
                .map(|a| a.len() == 1 && a[0].as_str() == Some("tcp"))
                .unwrap_or(false)
    });
    if !proxy_route_ok {
        return false;
    }

    if let Some(exp) = cfg.get("experimental") {
        let Some(exp_obj) = exp.as_object() else {
            return false;
        };
        if exp_obj.len() != 1 {
            return false;
        }
        let Some(ca) = exp_obj.get("clash_api").and_then(|v| v.as_object()) else {
            return false;
        };
        if !ca
            .keys()
            .all(|k| ["external_controller", "secret"].contains(&k.as_str()))
        {
            return false;
        }
        if ca.get("external_controller").and_then(|v| v.as_str()) != Some("0.0.0.0:9090") {
            return false;
        }
        let secret_ok = ca
            .get("secret")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.len() >= 16 && s.chars().all(|c| c.is_ascii_graphic()));
        if !secret_ok {
            return false;
        }
    }

    // Verify final catch-all rejects TCP & UDP
    let last = rules.last().unwrap();
    let catchall_ok = last.get("action").and_then(|v| v.as_str()) == Some("reject")
        && last
            .get("network")
            .and_then(|v| v.as_array())
            .is_some_and(|a| {
                let s: HashSet<&str> = a.iter().filter_map(|x| x.as_str()).collect();
                s.contains("tcp") && s.contains("udp")
            });

    catchall_ok
}

// ============================================================================
// Dual-Container Lifecycle (Start / Stop / Cleanup)
// ============================================================================

pub fn stop_hardware_slot_containers(slot: &HardwareSlot) {
    cancel_hardware_slot_signin_session(&slot.id);
    let slot_name = slot_container_name(&slot.alias);
    let egress_name = egress_container_name(&slot.alias);
    docker_rm_force_many(&[&slot_name, &egress_name]);
    docker_network_rm(&slot_network_name(&slot.alias));
}

pub fn cleanup_deleted_hardware_slot(slot: &HardwareSlot) {
    stop_hardware_slot_containers(slot);
    let slots_base = crate::storage::slots_root();
    let dir = slot_dir(&slot.id);
    if dir.starts_with(&slots_base) && dir != slots_base && dir.exists() {
        let _ = fs::remove_dir_all(&dir);
    }
}

pub async fn start_hardware_slot_containers(
    slot: &HardwareSlot,
    node: &ProxyNode,
) -> Result<(), String> {
    if !docker_daemon_info().0 {
        crate::installer::record_middleware_demand(
            "docker",
            None,
            &format!("启动硬件隔离槽「{}」需要运行 Docker / OrbStack", slot.name),
        );
        return Err("Docker 引擎未运行，请先启动 Docker Desktop。".to_string());
    }
    crate::installer::ensure_node_clash_detour_listening(node)?;
    if !docker_image_exists(EGRESS_IMAGE) || !docker_image_exists(SLOT_IMAGE) {
        return Err(
            "硬件槽本地镜像尚未构建，请先在「进阶组件准备」点击「一键准备全部组件」。".to_string(),
        );
    }
    let gw_port = slot
        .gateway_port
        .ok_or_else(|| "硬件槽尚未分配本地网关端口".to_string())?;
    if slot.gateway_key.trim().is_empty() {
        return Err("硬件槽缺少 gatewayKey，请重新生成槽配置。".to_string());
    }

    let tz = crate::accounts::resolve_node_timezone(slot.timezone.as_deref(), Some(node));
    let root = materialize_slot_identity_files_for_tz(slot, Some(&tz))?;
    let net_name = slot_network_name(&slot.alias);
    let egress_name = egress_container_name(&slot.alias);
    let slot_name = slot_container_name(&slot.alias);
    let subnet = slot_subnet_cidr(slot.subnet_octet);
    let egress_ip = egress_internal_ip(slot.subnet_octet);
    let slot_ip = slot_internal_ip(slot.subnet_octet);

    let stats_port = crate::guard_spec::slot_stats_port(gw_port)
        .ok_or_else(|| "硬件槽流量统计端口溢出".to_string())?;
    let stats_secret = slot_egress_stats_secret(&slot.id);
    let egress_cfg = build_slot_egress_singbox_config_with_stats(node, &slot_ip, Some(&stats_secret))?;
    if !verify_slot_egress_fail_closed(&egress_cfg, &slot_ip) {
        return Err("安全拦截：槽出口 sing-box 配置未通过 Fail-Closed 校验，已拒绝启动！".to_string());
    }
    let egress_cfg_path = root.join("egress-config.json");
    let cfg_bytes =
        serde_json::to_vec_pretty(&egress_cfg).map_err(|e| format!("序列化出口配置失败: {e}"))?;
    // Parent `root` (`slots/<id>`) is 0o700 on host; 0o644 on the inner file lets `cph-egress`
    // (`--cap-drop=ALL`, no CAP_DAC_OVERRIDE) read the bind mount on OrbStack / Colima.
    atomic_write(&egress_cfg_path, &cfg_bytes, 0o644)?;

    // Clean any stale containers/network from previous runs (keeps persistent /config & /identity!)
    stop_hardware_slot_containers(slot);

    // 1. Create strictly `--internal` Docker network (ZERO default gateway!)
    let net_out = docker_cmd()?
        .args([
            "network",
            "create",
            "--internal",
            "--driver",
            "bridge",
            "--subnet",
            &subnet,
            &net_name,
        ])
        .output()
        .map_err(|e| format!("创建隔离网络 {net_name} 失败: {e}"))?;
    if !net_out.status.success() {
        return Err(format!(
            "创建隔离网络 {net_name} 失败: {}",
            String::from_utf8_lossy(&net_out.stderr).trim()
        ));
    }
    if !docker_network_is_internal(&net_name) {
        stop_hardware_slot_containers(slot);
        return Err(format!("安全拦截：网络 {net_name} 未启用 --internal 断网隔离！"));
    }

    // 2. Start `cph-egress-<alias>` (bridge + loopback publish :gw_port -> :3425, zero privileges)
    let egress_out = docker_cmd()?
        .args([
            "run",
            "-d",
            "--name",
            &egress_name,
            "--restart",
            "unless-stopped",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--memory=128m",
            "--cpus=0.5",
            "--add-host=host.docker.internal:host-gateway",
            "-p",
            &format!("127.0.0.1:{gw_port}:3425"),
            "-p",
            &format!("127.0.0.1:{stats_port}:9090"),
            "-v",
            &format!("{}:/etc/sing-box/config.json:ro", egress_cfg_path.display()),
            EGRESS_IMAGE,
            "run",
            "-c",
            "/etc/sing-box/config.json",
        ])
        .output()
        .map_err(|e| format!("启动出口容器 {egress_name} 失败: {e}"))?;
    if !egress_out.status.success() {
        stop_hardware_slot_containers(slot);
        return Err(format!(
            "启动出口容器 {egress_name} 失败: {}",
            String::from_utf8_lossy(&egress_out.stderr).trim()
        ));
    }

    // Attach egress container to the slot's private `--internal` network at fixed IP `172.30.<n>.2`
    let conn_out = docker_cmd()?
        .args([
            "network",
            "connect",
            "--ip",
            &egress_ip,
            &net_name,
            &egress_name,
        ])
        .output()
        .map_err(|e| format!("接入隔离网络失败: {e}"))?;
    if !conn_out.status.success() {
        let err = String::from_utf8_lossy(&conn_out.stderr).trim().to_string();
        stop_hardware_slot_containers(slot);
        return Err(format!("出口容器接入隔离网络 {net_name} 失败: {err}"));
    }

    // 3. Start `cph-slot-<alias>` EXCLUSIVELY on the `--internal` network (NO default gateway!)
    let fp = &slot.fingerprint;
    let slot_user = safe_slot_linux_user(&fp.linux_user);
    let slot_home = format!("/home/{slot_user}");
    let uid = sys_fast::current_uid();
    let uid_gid = format!("{uid}:{uid}");
    let internal_proxy = format!("http://{egress_ip}:2080");
    let identity_dir = root.join("identity");
    let machine_id_file = identity_dir.join("machine-id");
    let hostname_file = identity_dir.join("hostname");
    let timezone_file = identity_dir.join("timezone");
    let localtime_file = identity_dir.join("localtime");
    let passwd_file = identity_dir.join("passwd");
    let group_file = identity_dir.join("group");
    let dmi_dir = identity_dir.join("dmi");
    let config_dir = root.join("config");
    let config_home_dir = config_dir.join("home");
    let key_file = root.join("secrets").join("gateway.key");

    let cpus_str = format!("{:.1}", fp.cpus.clamp(0.5, 8.0));
    let mem_str = format!("{}m", fp.memory_mb.clamp(512, 8192));

    let mut slot_args: Vec<String> = vec![
        "run".into(),
        "-d".into(),
        "--name".into(),
        slot_name.clone(),
        "--restart".into(),
        "unless-stopped".into(),
        "--network".into(),
        net_name.clone(),
        "--ip".into(),
        slot_ip.clone(),
        "--hostname".into(),
        fp.hostname.clone(),
        "--add-host".into(),
        format!("{}:127.0.1.1", fp.hostname),
        "--mac-address".into(),
        fp.mac_address.clone(),
        "--user".into(),
        uid_gid,
        "--cap-drop=ALL".into(),
        "--security-opt=no-new-privileges".into(),
        "--pids-limit".into(),
        "256".into(),
        "--tmpfs".into(),
        "/tmp:rw,nosuid,nodev,size=128m".into(),
        "--cpus".into(),
        cpus_str,
        "--memory".into(),
        mem_str,
        "-e".into(),
        format!("HOME={slot_home}"),
        "-e".into(),
        format!("USER={slot_user}"),
        "-e".into(),
        format!("LOGNAME={slot_user}"),
        "-e".into(),
        format!("TZ={tz}"),
        "-e".into(),
        format!("HTTP_PROXY={internal_proxy}"),
        "-e".into(),
        format!("HTTPS_PROXY={internal_proxy}"),
        "-e".into(),
        format!("ALL_PROXY={internal_proxy}"),
        "-e".into(),
        format!("http_proxy={internal_proxy}"),
        "-e".into(),
        format!("https_proxy={internal_proxy}"),
        "-e".into(),
        format!("all_proxy={internal_proxy}"),
        "-e".into(),
        "NO_PROXY=localhost,127.0.0.1,::1".into(),
        "-e".into(),
        "no_proxy=localhost,127.0.0.1,::1".into(),
        "-e".into(),
        format!("CPH_SLOT_USER={slot_user}"),
        "-e".into(),
        "DISABLE_BUG_COMMAND=1".into(),
        "-e".into(),
        "DISABLE_FEEDBACK_COMMAND=1".into(),
        "-e".into(),
        "DISABLE_INSTALLATION_CHECKS=1".into(),
        "-e".into(),
        "CLAUDE_CODE_DISABLE_HOME_SETTINGS_SEED=1".into(),
        "-e".into(),
        "CLAUDE_CODE_IDE_SKIP_AUTO_INSTALL=1".into(),
        "-e".into(),
        "OTEL_METRICS_EXPORTER=none".into(),
        "-e".into(),
        "OTEL_LOGS_EXPORTER=none".into(),
        "-e".into(),
        "OTEL_TRACES_EXPORTER=none".into(),
        "-v".into(),
        format!("{}:/etc/machine-id:ro", machine_id_file.display()),
        "-v".into(),
        format!("{}:/var/lib/dbus/machine-id:ro", machine_id_file.display()),
        "-v".into(),
        format!("{}:/etc/hostname:ro", hostname_file.display()),
        "-v".into(),
        format!("{}:/etc/timezone:ro", timezone_file.display()),
        "-v".into(),
        format!("{}:/etc/passwd:ro", passwd_file.display()),
        "-v".into(),
        format!("{}:/etc/group:ro", group_file.display()),
        "-v".into(),
        format!("{}:/etc/cph-dmi:ro", dmi_dir.display()),
        "-v".into(),
        format!("{}:/run/cph-secret/gateway.key:ro", key_file.display()),
        "-v".into(),
        format!("{}:/config", config_dir.display()),
        "-v".into(),
        format!("{}:{slot_home}", config_home_dir.display()),
    ];
    if localtime_file.is_file() {
        slot_args.push("-v".into());
        slot_args.push(format!("{}:/etc/localtime:ro", localtime_file.display()));
    }
    slot_args.push(SLOT_IMAGE.into());

    let slot_out = docker_cmd()?
        .args(&slot_args)
        .output()
        .map_err(|e| format!("启动硬件隔离槽容器 {slot_name} 失败: {e}"))?;

    if !slot_out.status.success() {
        let err = String::from_utf8_lossy(&slot_out.stderr).trim().to_string();
        stop_hardware_slot_containers(slot);
        return Err(format!("启动硬件隔离槽容器 {slot_name} 失败: {err}"));
    }

    // 4. Wait up to 15s for the slot Magpie gateway to answer on 127.0.0.1:<gw_port>
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut ready = false;
    let mut wait_ms = 120u64;
    while Instant::now() < deadline {
        if !docker_container_running(&egress_name) || !docker_container_running(&slot_name) {
            let elog = docker_logs_tail(&egress_name, 12);
            let slog = docker_logs_tail(&slot_name, 12);
            stop_hardware_slot_containers(slot);
            return Err(format!(
                "隔离槽容器启动后异常退出。\n[egress] {elog}\n[slot] {slog}"
            ));
        }
        if tokio::net::TcpStream::connect(("127.0.0.1", gw_port)).await.is_ok() {
            // Confirm inner magpie healthcheck passes
            let hc = docker_cmd()?
                .args(["exec", &slot_name, "/usr/local/bin/magpie", "healthcheck"])
                .output();
            if hc.map(|o| o.status.success()).unwrap_or(false) {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        wait_ms = (wait_ms * 2).min(400);
    }

    invalidate_docker_cache();
    sys_fast::invalidate_port_cache();

    if !ready {
        let slog = docker_logs_tail(&slot_name, 15);
        stop_hardware_slot_containers(slot);
        return Err(format!(
            "等待隔离槽网关 127.0.0.1:{gw_port} 就绪超时：\n{slog}"
        ));
    }

    Ok(())
}

// ============================================================================
// Host Magpie `remote-magpie` Auto-Registration & Routing Group Sync
// ============================================================================

fn run_host_magpie_cli(args: &[&str]) -> Result<String, String> {
    let bin = magpie_binary_path()
        .ok_or_else(|| "本机未检测到 /Applications/magpie.app".to_string())?;
    let out = Command::new(&bin)
        .args(args)
        .output()
        .map_err(|e| format!("执行宿主机 magpie 失败: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Err(format!("magpie 执行失败: {err} {stdout}"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn read_host_magpie_provider_ids() -> HashSet<String> {
    let path = crate::magpie_bridge::magpie_config_dir().join("providers.json");
    let Ok(raw) = fs::read_to_string(path) else {
        return HashSet::new();
    };
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return HashSet::new();
    };
    v.get("providers")
        .and_then(|p| p.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("id").and_then(|s| s.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

#[allow(dead_code)]
fn read_host_magpie_group_members(group_id: &str) -> HashSet<String> {
    let path = crate::magpie_bridge::magpie_config_dir().join("providers.json");
    let Ok(raw) = fs::read_to_string(path) else {
        return HashSet::new();
    };
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return HashSet::new();
    };
    let Some(groups) = v.get("groups").and_then(|g| g.as_array()) else {
        return HashSet::new();
    };
    for g in groups {
        if g.get("id").and_then(|s| s.as_str()) == Some(group_id) {
            let mut set = HashSet::new();
            for field in ["match", "members", "models"] {
                if let Some(arr) = g.get(field).and_then(|m| m.as_array()) {
                    for x in arr {
                        if let Some(s) = x.as_str() {
                            set.insert(s.to_string());
                        }
                    }
                }
            }
            return set;
        }
    }
    HashSet::new()
}

pub fn register_slot_in_host_magpie(
    slot: &HardwareSlot,
    all_slots: &[HardwareSlot],
) -> Result<bool, String> {
    if magpie_binary_path().is_none() {
        return Ok(false);
    }
    let gw_port = slot
        .gateway_port
        .ok_or_else(|| "硬件槽缺少网关端口".to_string())?;
    if slot.gateway_key.trim().is_empty() {
        return Err("硬件槽缺少网关密钥".to_string());
    }

    let pid = slot.magpie_provider_id.as_str();
    let url = format!("http://127.0.0.1:{gw_port}");

    // Idempotently re-register remote-magpie provider on host Magpie
    if read_host_magpie_provider_ids().contains(pid) {
        let _ = run_host_magpie_cli(&["provider", "rm", pid]);
    }
    run_host_magpie_cli(&[
        "provider",
        "add",
        "remote-magpie",
        slot.gateway_key.trim(),
        &format!("url={url}"),
        &format!("id={pid}"),
        &format!("name=硬件槽 · {}", slot.name),
    ])?;

    if slot.hide_single_provider && slot.magpie_group_id.is_some() {
        let _ = run_host_magpie_cli(&["provider", "listed", pid, "no"]);
    } else {
        let _ = run_host_magpie_cli(&["provider", "listed", pid, "yes"]);
    }
    let _ = run_host_magpie_cli(&["provider", "refresh", pid]);

    sync_unified_magpie_group(all_slots);
    Ok(true)
}

pub fn unregister_slot_from_host_magpie(slot: &HardwareSlot, all_slots: &[HardwareSlot]) {
    if magpie_binary_path().is_none() {
        return;
    }
    let pid = slot.magpie_provider_id.as_str();
    if read_host_magpie_provider_ids().contains(pid) {
        let _ = run_host_magpie_cli(&["provider", "rm", pid]);
    }
    sync_unified_magpie_group(all_slots);
}

fn host_magpie_group_exists(group_id: &str) -> bool {
    let path = crate::magpie_bridge::magpie_config_dir().join("providers.json");
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    v.get("groups")
        .and_then(|g| g.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .any(|g| g.get("id").and_then(|s| s.as_str()) == Some(group_id))
        })
}

fn sync_unified_magpie_group(all_slots: &[HardwareSlot]) {
    if magpie_binary_path().is_none() {
        return;
    }
    let grouped_models: Vec<String> = all_slots
        .iter()
        .filter(|s| s.enabled && s.magpie_group_id.as_deref() == Some(DEFAULT_UNIFIED_GROUP_ID))
        .map(|s| format!("{}/claude-*", s.magpie_provider_id))
        .collect();

    if grouped_models.is_empty() {
        if host_magpie_group_exists(DEFAULT_UNIFIED_GROUP_ID) {
            let _ = run_host_magpie_cli(&["group", "rm", DEFAULT_UNIFIED_GROUP_ID]);
        }
        return;
    }
    let models_arg = format!("models={}", grouped_models.join(","));
    if host_magpie_group_exists(DEFAULT_UNIFIED_GROUP_ID) {
        let _ = run_host_magpie_cli(&[
            "group",
            "set",
            DEFAULT_UNIFIED_GROUP_ID,
            &models_arg,
            "routing=pace-drain",
        ]);
    } else {
        // Pure ASCII name deterministically slugifies to `cph-hw-claude`
        let _ = run_host_magpie_cli(&[
            "group",
            "add",
            "CPH HW Claude",
            &models_arg,
            "routing=pace-drain",
        ]);
    }
}

// ============================================================================
// Live Overview, Slot OAuth Sign-in, Isolated Browser & 5-Way Self-Test
// ============================================================================

fn read_slot_logged_in_email(slot: &HardwareSlot) -> (bool, Option<String>) {
    let logins_path = slot_dir(&slot.id)
        .join("config")
        .join("magpie")
        .join("logins.json");
    if let Ok(raw) = fs::read_to_string(&logins_path) {
        if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&raw) {
            for item in items {
                if item.get("agent").and_then(|v| v.as_str()) == Some("claude") {
                    if let Some(user) = item
                        .get("user")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                    {
                        return (true, Some(mask_email(user)));
                    }
                }
            }
        }
    }
    // Fallback: check `.claude.json` inside the slot's persistent /config/home
    let cj = slot_dir(&slot.id)
        .join("config")
        .join("home")
        .join(".claude.json");
    if let Ok(raw) = fs::read_to_string(&cj) {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if let Some(em) = v
                .pointer("/oauthAccount/emailAddress")
                .and_then(|e| e.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                return (true, Some(mask_email(em)));
            }
        }
    }
    (false, None)
}

fn read_host_magpie_providers_and_group(group_id: &str) -> (HashSet<String>, HashSet<String>) {
    let path = crate::magpie_bridge::magpie_config_dir().join("providers.json");
    let Ok(raw) = fs::read_to_string(path) else {
        return (HashSet::new(), HashSet::new());
    };
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return (HashSet::new(), HashSet::new());
    };
    let provider_ids: HashSet<String> = v
        .get("providers")
        .and_then(|p| p.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("id").and_then(|s| s.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let mut group_members = HashSet::new();
    if let Some(groups) = v.get("groups").and_then(|g| g.as_array()) {
        for g in groups {
            if g.get("id").and_then(|s| s.as_str()) == Some(group_id) {
                for field in ["match", "members", "models"] {
                    if let Some(arr) = g.get(field).and_then(|m| m.as_array()) {
                        for x in arr {
                            if let Some(s) = x.as_str() {
                                group_members.insert(s.to_string());
                            }
                        }
                    }
                }
                break;
            }
        }
    }
    (provider_ids, group_members)
}

pub fn inspect_hardware_slots_overview(state: &AppState) -> HardwareSlotsOverview {
    let snap = fetch_docker_snapshot(false);
    let components = inspect_slot_components_with_snap(state, &snap);
    let host_magpie_installed = magpie_binary_path().is_some();
    let host_magpie_port = crate::accounts::magpie_gateway_port().unwrap_or(3425);
    let host_magpie_running = is_port_listening(host_magpie_port);
    let (host_providers, group_members) =
        read_host_magpie_providers_and_group(DEFAULT_UNIFIED_GROUP_ID);

    let node_map: HashMap<&str, &ProxyNode> =
        state.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    // Build same-provider Claude IP & /24 subnet usage map across official accounts, local Magpie
    // bindings, and OTHER active hardware slots (excluding a slot's own source_magpie_dir_hash!).
    let mut claude_node_users: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut claude_ip_users: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut claude_subnet_users: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut push_user = |nid: &str, key: String, label: String| {
        claude_node_users
            .entry(nid.to_string())
            .or_default()
            .push((key.clone(), label.clone()));
        if let Some(ip) = node_map
            .get(nid)
            .and_then(|n| n.last_probe.as_ref())
            .and_then(|p| p.exit_ip.as_ref())
        {
            claude_ip_users
                .entry(ip.clone())
                .or_default()
                .push((key.clone(), label.clone()));
            if let Some(sub) = crate::ip_checkers::ipv4_slash24(ip) {
                claude_subnet_users
                    .entry(sub)
                    .or_default()
                    .push((key, label));
            }
        }
    };

    for acc in &state.accounts {
        if acc.kind == AccountKind::Official {
            if let Some(ref nid) = acc.node_id {
                push_user(nid, format!("acc:{}", acc.id), format!("独立账号 {}", acc.name));
            }
        }
    }
    for mb in &state.magpie_bindings {
        if let Some(ref nid) = mb.node_id {
            push_user(
                nid,
                format!("mb:{}", mb.dir_hash),
                format!("本机 Magpie {}", mask_email(&mb.email)),
            );
        }
    }
    for s in &state.hardware_slots {
        if s.enabled {
            if let Some(ref nid) = s.node_id {
                push_user(nid, format!("slot:{}", s.id), format!("硬件槽 {}", s.name));
            }
        }
    }

    let mut other_provider_by_node: HashMap<String, Vec<String>> = HashMap::new();
    for sa in &state.service_accounts {
        if sa.provider == ServiceProvider::Claude {
            continue;
        }
        if let Some(ref nid) = sa.node_id {
            other_provider_by_node
                .entry(nid.clone())
                .or_default()
                .push(format!("{} · {}", sa.provider.label(), sa.name));
        }
    }

    let mut runtimes = Vec::new();
    for s in &state.hardware_slots {
        let node = s
            .node_id
            .as_deref()
            .and_then(|nid| node_map.get(nid).copied());
        let egress_running = components.docker_running
            && snap.running_containers.contains(&egress_container_name(&s.alias));
        let slot_running = components.docker_running
            && snap.running_containers.contains(&slot_container_name(&s.alias));
        let network_internal_verified = components.docker_running
            && snap
                .internal_networks
                .get(&slot_network_name(&s.alias))
                .copied()
                .unwrap_or(false);
        let gateway_listening = s.gateway_port.map(is_port_listening).unwrap_or(false);
        let magpie_registered = host_providers.contains(&s.magpie_provider_id);
        let magpie_group_joined =
            group_members.contains(&format!("{}/claude-*", s.magpie_provider_id));
        let (logged_in, logged_in_email_masked) = read_slot_logged_in_email(s);

        let self_key = format!("slot:{}", s.id);
        let source_mb_key = s
            .source_magpie_dir_hash
            .as_ref()
            .map(|h| format!("mb:{h}"));

        let mut ip_conflict_with = Vec::new();
        let mut seen_conflict_keys: HashSet<String> = HashSet::new();
        let mut shared_with_other_providers = Vec::new();
        if s.enabled {
            if let Some(ref nid) = s.node_id {
                if let Some(list) = claude_node_users.get(nid) {
                    for (k, lbl) in list {
                        if k != &self_key
                            && source_mb_key.as_deref() != Some(k.as_str())
                            && seen_conflict_keys.insert(k.clone())
                            && !ip_conflict_with.contains(lbl)
                        {
                            ip_conflict_with.push(lbl.clone());
                        }
                    }
                }
                if let Some(ip) = node
                    .and_then(|n| n.last_probe.as_ref())
                    .and_then(|p| p.exit_ip.as_ref())
                {
                    if let Some(list) = claude_ip_users.get(ip) {
                        for (k, lbl) in list {
                            if k != &self_key
                                && source_mb_key.as_deref() != Some(k.as_str())
                                && seen_conflict_keys.insert(k.clone())
                            {
                                ip_conflict_with.push(format!("{lbl} (同出口 IP {ip})"));
                            }
                        }
                    }
                    if let Some(sub) = crate::ip_checkers::ipv4_slash24(ip) {
                        if let Some(list) = claude_subnet_users.get(&sub) {
                            for (k, lbl) in list {
                                if k != &self_key
                                    && source_mb_key.as_deref() != Some(k.as_str())
                                    && seen_conflict_keys.insert(k.clone())
                                {
                                    ip_conflict_with.push(format!("{lbl} (同 /24 网段 {sub})"));
                                }
                            }
                        }
                    }
                }
                if let Some(others) = other_provider_by_node.get(nid) {
                    for tag in others {
                        if !shared_with_other_providers.contains(tag) {
                            shared_with_other_providers.push(tag.clone());
                        }
                    }
                }
            }
        }

        let detail = if !s.enabled {
            "已降级待命（硬件指纹与登录卷已保留，可随时一键重新启用）".to_string()
        } else if !components.docker_running {
            "Docker 引擎未运行，请先启动 Docker Desktop 或点击「一键降级回本机」".to_string()
        } else if !egress_running || !slot_running {
            "隔离槽容器未在运行，请点击「重启槽」或「一键降级回本机」".to_string()
        } else if !network_internal_verified {
            "⚠️ 隔离网络缺少 --internal 标记，请重建此槽".to_string()
        } else if !gateway_listening {
            "容器已启动但回环网关尚未监听".to_string()
        } else if !logged_in {
            "容器与断网隔离已就绪，请点击「槽内安全登录」完成一次 OAuth 授权".to_string()
        } else if host_magpie_installed && !magpie_registered {
            "槽内已就绪，尚未注册到宿主机 Magpie（点击「同步到 Magpie」）".to_string()
        } else {
            "硬件隔离槽全链路运行中 ✓（宿主机 Magpie / Skill / /model 无感可用）".to_string()
        };

        runtimes.push(HardwareSlotRuntime {
            slot_id: s.id.clone(),
            enabled: s.enabled,
            egress_running,
            slot_running,
            network_internal_verified,
            gateway_listening,
            magpie_registered,
            magpie_group_joined,
            logged_in,
            logged_in_email_masked,
            node_name: node.map(|n| n.name.clone()),
            exit_ip: node
                .and_then(|n| n.last_probe.as_ref())
                .and_then(|p| p.exit_ip.clone()),
            ip_conflict_with,
            shared_with_other_providers,
            detail,
        });
    }

    let active_count = state.hardware_slots.iter().filter(|s| s.enabled).count();
    HardwareSlotsOverview {
        components,
        total_count: state.hardware_slots.len(),
        active_count,
        slots: runtimes,
        host_magpie_installed,
        host_magpie_running,
        checked_at: Utc::now().to_rfc3339(),
    }
}

/// Returned to the UI when an in-app Docker slot OAuth sign-in session is started (zero Terminal).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareSlotSigninSessionInfo {
    pub slot_id: String,
    pub slot_name: String,
    pub node_name: String,
    pub oauth_url: String,
    pub created_at_unix: i64,
}

struct ActiveSlotSigninSession {
    slot_name: String,
    container_name: String,
    magpie_provider_id: String,
    docker_bin: String,
    created_at: Instant,
    child: Child,
    stdin: Option<ChildStdin>,
    output_rx: mpsc::Receiver<String>,
}

static ACTIVE_SLOT_SIGNIN_SESSIONS: OnceLock<Mutex<HashMap<String, ActiveSlotSigninSession>>> =
    OnceLock::new();

const SIGNIN_SESSION_MAX_AGE_SECS: u64 = 600;
const CONTAINER_SIGNIN_PID_FILE: &str = "/tmp/cph-signin.pid";

fn signin_sessions_map() -> &'static Mutex<HashMap<String, ActiveSlotSigninSession>> {
    ACTIVE_SLOT_SIGNIN_SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn active_hardware_slot_signin_ids() -> HashSet<String> {
    let Ok(mut map) = signin_sessions_map().lock() else {
        return HashSet::new();
    };
    reap_expired_signin_sessions(&mut map);
    map.keys().cloned().collect()
}

/// Strip ANSI CSI/OSC escape sequences so error messages from `magpie` render cleanly in the GUI.
pub(crate) fn strip_ansi_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for ch in chars.by_ref() {
                    if ('@'..='~').contains(&ch) {
                        break;
                    }
                }
                continue;
            } else if matches!(chars.peek(), Some(']')) {
                chars.next();
                while let Some(ch) = chars.next() {
                    if ch == '\x07' {
                        break;
                    }
                    if ch == '\x1b' && matches!(chars.peek(), Some('\\')) {
                        chars.next();
                        break;
                    }
                }
                continue;
            }
        }
        if c != '\r' {
            out.push(c);
        }
    }
    out
}

/// Extract the official Claude OAuth URL printed by `magpie accounts add claude`.
pub(crate) fn extract_oauth_authorize_url(raw: &str) -> Option<String> {
    let cleaned = strip_ansi_escapes(raw);
    for prefix in [
        "https://claude.com/cai/oauth/authorize?",
        "https://claude.ai/oauth/authorize?",
        "https://console.anthropic.com/oauth/authorize?",
    ] {
        if let Some(idx) = cleaned.find(prefix) {
            let tail = &cleaned[idx..];
            let url_part: String = tail
                .chars()
                .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '<' | '>'))
                .collect();
            let trimmed = url_part.trim_end_matches(|c| matches!(c, '.' | ',' | ';' | ')'));
            if trimmed.len() > prefix.len() + 10 {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn kill_container_signin_pid(docker_bin: &str, container_name: &str) {
    let script = format!(
        "pid=$(cat {p} 2>/dev/null || true); [ -n \"$pid\" ] && kill \"$pid\" 2>/dev/null || true; rm -f {p}",
        p = CONTAINER_SIGNIN_PID_FILE
    );
    let _ = Command::new(docker_bin)
        .args(["exec", container_name, "sh", "-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output();
}

fn teardown_signin_session(mut sess: ActiveSlotSigninSession) {
    drop(sess.stdin.take());
    kill_container_signin_pid(&sess.docker_bin, &sess.container_name);
    let _ = sess.child.kill();
    let _ = sess.child.wait();
}

fn reap_expired_signin_sessions(map: &mut HashMap<String, ActiveSlotSigninSession>) {
    let expired_keys: Vec<String> = map
        .iter()
        .filter(|(_, s)| s.created_at.elapsed().as_secs() >= SIGNIN_SESSION_MAX_AGE_SECS)
        .map(|(k, _)| k.clone())
        .collect();
    for k in expired_keys {
        if let Some(sess) = map.remove(&k) {
            teardown_signin_session(sess);
        }
    }
}

pub fn cancel_hardware_slot_signin_session(slot_id: &str) {
    let removed = signin_sessions_map()
        .lock()
        .ok()
        .and_then(|mut m| m.remove(slot_id));
    if let Some(sess) = removed {
        teardown_signin_session(sess);
    }
}

pub fn cleanup_all_hardware_slot_signin_sessions() {
    let sessions: Vec<ActiveSlotSigninSession> = signin_sessions_map()
        .lock()
        .ok()
        .map(|mut m| m.drain().map(|(_, v)| v).collect())
        .unwrap_or_default();
    for sess in sessions {
        teardown_signin_session(sess);
    }
}

/// Start an in-app OAuth sign-in session inside the slot's Docker container over a plain
/// `docker exec -i` pipe (ZERO macOS Terminal popup!). Automatically answers the initial
/// `[y/N]` prompt, captures the official `https://claude.com/cai/oauth/authorize?...` link,
/// and keeps the container process alive waiting for `submit_hardware_slot_signin_code`.
pub fn start_hardware_slot_signin_session(
    slot: &HardwareSlot,
    node_name: &str,
) -> Result<HardwareSlotSigninSessionInfo, String> {
    let slot_name = slot_container_name(&slot.alias);
    if !docker_container_running(&slot_name) {
        if !is_docker_daemon_reachable_fast() {
            crate::installer::record_middleware_demand(
                "docker",
                None,
                &format!("登录硬件隔离槽「{}」需要运行 Docker / OrbStack", slot.name),
            );
            return Err("Docker / OrbStack 引擎未运行，请先启动后再登录硬件隔离槽。".to_string());
        }
        return Err(format!("硬件隔离槽「{}」未在运行，请先启用启动该槽。", slot.name));
    }
    let docker_bin = find_docker_cli()
        .ok_or_else(|| "未找到 Docker CLI".to_string())?
        .to_string_lossy()
        .to_string();

    // Clean up any previous/expired session for this slot before starting a fresh one.
    {
        if let Ok(mut map) = signin_sessions_map().lock() {
            reap_expired_signin_sessions(&mut map);
            if let Some(old) = map.remove(&slot.id) {
                teardown_signin_session(old);
            }
        }
    }
    kill_container_signin_pid(&docker_bin, &slot_name);

    let exec_cmd = format!(
        "echo $$ > {p}; exec /usr/local/bin/magpie accounts add claude 2>&1",
        p = CONTAINER_SIGNIN_PID_FILE
    );
    let mut child = Command::new(&docker_bin)
        .env("PATH", slot_env_path())
        .args(["exec", "-i", &slot_name, "sh", "-c", &exec_cmd])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("启动容器内 Magpie 登录进程失败: {e}"))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "无法打开容器登录进程标准输入".to_string())?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "无法打开容器登录进程标准输出".to_string())?;

    if let Err(e) = stdin.write_all(b"y\n").and_then(|_| stdin.flush()) {
        let _ = child.kill();
        let _ = child.wait();
        kill_container_signin_pid(&docker_bin, &slot_name);
        return Err(format!("向容器内 Magpie 发送确认失败: {e}"));
    }

    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match stdout.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let s = String::from_utf8_lossy(&buf[..n]).to_string();
                    if tx.send(s).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let deadline = Instant::now() + Duration::from_secs(12);
    let mut collected = String::new();
    let mut found_url: Option<String> = None;
    let mut url_found_at: Option<Instant> = None;

    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(120)) {
            Ok(chunk) => {
                collected.push_str(&chunk);
                if found_url.is_none() {
                    if let Some(u) = extract_oauth_authorize_url(&collected) {
                        found_url = Some(u);
                        url_found_at = Some(Instant::now());
                    }
                }
                if found_url.is_some()
                    && (collected.contains("press Enter")
                        || collected.contains("paste its whole address"))
                {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some(t) = url_found_at {
                    if t.elapsed() >= Duration::from_millis(500) {
                        break;
                    }
                }
                if let Ok(Some(st)) = child.try_wait() {
                    kill_container_signin_pid(&docker_bin, &slot_name);
                    let clean = strip_ansi_escapes(&collected).trim().to_string();
                    return Err(format!(
                        "容器内 Magpie 登录进程提前退出 ({st})：{}",
                        if clean.is_empty() { "无输出" } else { &clean }
                    ));
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    let Some(oauth_url) = found_url else {
        drop(stdin);
        kill_container_signin_pid(&docker_bin, &slot_name);
        let _ = child.kill();
        let _ = child.wait();
        let clean = strip_ansi_escapes(&collected).trim().to_string();
        return Err(format!(
            "12 秒内未能从容器内 Magpie 获取 OAuth 登录链接：{}",
            if clean.is_empty() { "进程无输出" } else { &clean }
        ));
    };

    let sess = ActiveSlotSigninSession {
        slot_name: slot.name.clone(),
        container_name: slot_name,
        magpie_provider_id: slot.magpie_provider_id.clone(),
        docker_bin,
        created_at: Instant::now(),
        child,
        stdin: Some(stdin),
        output_rx: rx,
    };

    if let Ok(mut map) = signin_sessions_map().lock() {
        map.insert(slot.id.clone(), sess);
    } else {
        teardown_signin_session(sess);
        return Err("内部状态锁异常，无法保存登录会话".to_string());
    }

    Ok(HardwareSlotSigninSessionInfo {
        slot_id: slot.id.clone(),
        slot_name: slot.name.clone(),
        node_name: node_name.to_string(),
        oauth_url,
        created_at_unix: Utc::now().timestamp(),
    })
}

/// Submit the OAuth callback URL (e.g. `http://localhost:xxxxx/callback?code=...&state=...`)
/// or authorization code back to the live background `magpie accounts add claude` session.
/// Keeps the session alive if `magpie` reports a paste mismatch so the user can retry without
/// regenerating the link.
pub fn submit_hardware_slot_signin_code(
    slot_id: &str,
    raw_input: &str,
) -> Result<ActionFeedback, String> {
    let cleaned: String = raw_input
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("");
    if cleaned.is_empty() {
        return Err("请粘贴浏览器授权完成后跳转的完整回调链接（或授权码）。".to_string());
    }

    // Take session temporarily while waiting so the global mutex is never held across I/O.
    let mut sess = {
        let mut map = signin_sessions_map()
            .lock()
            .map_err(|_| "登录会话锁异常".to_string())?;
        reap_expired_signin_sessions(&mut map);
        map.remove(slot_id).ok_or_else(|| {
            "当前槽的登录会话已过期或已关闭，请点击「重新生成链接」后再试。".to_string()
        })?
    };

    if let Ok(Some(st)) = sess.child.try_wait() {
        teardown_signin_session(sess);
        return Err(format!(
            "容器内登录会话已超时结束 ({st})，请点击「重新生成链接」重新发起登录。"
        ));
    }

    // Drain any trailing prompt chunks from step 1
    while sess.output_rx.try_recv().is_ok() {}

    if let Some(ref mut stdin) = sess.stdin {
        if let Err(e) = stdin
            .write_all(format!("{cleaned}\n").as_bytes())
            .and_then(|_| stdin.flush())
        {
            teardown_signin_session(sess);
            return Err(format!(
                "向容器内登录进程提交回调地址失败 ({e})，请重新生成登录链接。"
            ));
        }
    } else {
        teardown_signin_session(sess);
        return Err("登录会话输入通道已关闭，请重新生成登录链接。".to_string());
    }

    let deadline = Instant::now() + Duration::from_secs(28);
    let mut reply = String::new();
    let mut last_chunk_at: Option<Instant> = None;

    while Instant::now() < deadline {
        match sess.output_rx.recv_timeout(Duration::from_millis(150)) {
            Ok(chunk) => {
                reply.push_str(&chunk);
                last_chunk_at = Some(Instant::now());
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {}
        }

        if let Ok(Some(status)) = sess.child.try_wait() {
            // Drain any remaining buffered output
            while let Ok(chunk) = sess.output_rx.recv_timeout(Duration::from_millis(80)) {
                reply.push_str(&chunk);
            }
            let slot_name = sess.slot_name.clone();
            let provider_id = sess.magpie_provider_id.clone();
            let docker_bin = sess.docker_bin.clone();
            let container_name = sess.container_name.clone();
            drop(sess.stdin.take());
            kill_container_signin_pid(&docker_bin, &container_name);

            let clean_reply = strip_ansi_escapes(&reply).trim().to_string();
            if status.success() {
                if let Some(host_magpie) = magpie_binary_path() {
                    let _ = Command::new(&host_magpie)
                        .args(["provider", "refresh", &provider_id])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .output();
                }
                return Ok(ActionFeedback {
                    ok: true,
                    message: format!("硬件槽「{slot_name}」OAuth 登录成功 ✓"),
                    detail: Some(if clean_reply.is_empty() {
                        "账号凭据已持久化到该槽独立加密隔离卷，并已同步刷新宿主机 Magpie。".into()
                    } else {
                        clean_reply
                    }),
                });
            }
            return Err(format!(
                "容器内换取 OAuth 令牌失败 ({status})：{}",
                if clean_reply.is_empty() {
                    "请检查该槽代理节点连通性后重试"
                } else {
                    &clean_reply
                }
            ));
        }

        // If magpie printed a validation error (e.g. wrong state / bad URL) and went quiet for 1.2s
        // while staying alive for retry, put the session back so the user can fix their paste!
        if let Some(t) = last_chunk_at {
            let clean_now = strip_ansi_escapes(&reply).trim().to_string();
            if !clean_now.is_empty() && t.elapsed() >= Duration::from_millis(1200) {
                if let Ok(mut map) = signin_sessions_map().lock() {
                    map.insert(slot_id.to_string(), sess);
                } else {
                    teardown_signin_session(sess);
                }
                return Ok(ActionFeedback {
                    ok: false,
                    message: "回调地址校验未通过，请重新粘贴正确的回调链接".into(),
                    detail: Some(clean_now),
                });
            }
        }
    }

    // Timeout while exchanging token: keep session alive so user can retry or regenerate
    let clean_now = strip_ansi_escapes(&reply).trim().to_string();
    if let Ok(mut map) = signin_sessions_map().lock() {
        map.insert(slot_id.to_string(), sess);
    } else {
        teardown_signin_session(sess);
    }
    Err(format!(
        "提交回调后 28 秒仍未完成换票（可能是代理节点响应慢或网络中断）{}。可稍等片刻或点击「重新生成链接」重试。",
        if clean_now.is_empty() {
            String::new()
        } else {
            format!("：{clean_now}")
        }
    ))
}

/// Spawn macOS Terminal attached to `docker exec -it cph-slot-<alias> magpie accounts add claude`
/// (kept as an optional manual fallback if needed).
pub fn launch_hardware_slot_signin_terminal(
    slot: &HardwareSlot,
    node_name: &str,
) -> Result<ActionFeedback, String> {
    let slot_name = slot_container_name(&slot.alias);
    if !docker_container_running(&slot_name) {
        if !is_docker_daemon_reachable_fast() {
            crate::installer::record_middleware_demand(
                "docker",
                None,
                &format!("登录硬件隔离槽「{}」需要运行 Docker / OrbStack", slot.name),
            );
            return Err("Docker / OrbStack 引擎未运行，请先启动后再登录硬件隔离槽。".to_string());
        }
        return Err(format!("硬件隔离槽「{}」未在运行，请先启用启动该槽。", slot.name));
    }
    let docker_bin = find_docker_cli()
        .ok_or_else(|| "未找到 Docker CLI".to_string())?
        .to_string_lossy()
        .to_string();

    let host_magpie_bin = magpie_binary_path()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    let env_path = slot_env_path();
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
export PATH="{env_path}"
clear
printf '================================================================\n'
printf '  Isola · 硬件隔离槽安全登录\n'
printf '  槽位：%s (%s)  |  绑定节点：%s\n' '{}' '{}' '{}'
printf '  隔离模式：Docker --internal 无默认网关 · 独立 machine-id/MAC/hostname\n'
printf '================================================================\n\n'
printf '操作指引：\n'
printf '  1. 下方命令会打印一条官方 OAuth 链接（绝不会弹你日常浏览器）；\n'
printf '  2. 回到 Isola 点该槽的「隔离浏览器」（或复制到 AdsPower 对应住宅 IP）打开链接完成授权；\n'
printf '  3. 将授权码或回调链接粘贴回本窗口回车，即可完成登录并自动持久化到隔离卷。\n\n'
'{}' exec -it '{}' /usr/local/bin/magpie accounts add claude
HOST_MAGPIE='{}'
if [[ -x "$HOST_MAGPIE" ]]; then
  printf '\n正在刷新宿主机 Magpie 远端模型列表 (%s)...\n' '{}'
  "$HOST_MAGPIE" provider refresh '{}' || true
fi
printf '\n登录流程已结束，可关闭此终端窗口。\n'
"#,
        slot.name.replace('\'', "'\\''"),
        slot.alias.replace('\'', "'\\''"),
        node_name.replace('\'', "'\\''"),
        docker_bin.replace('\'', "'\\''"),
        slot_name.replace('\'', "'\\''"),
        host_magpie_bin.replace('\'', "'\\''"),
        slot.magpie_provider_id.replace('\'', "'\\''"),
        slot.magpie_provider_id.replace('\'', "'\\''"),
    );

    let script_path = slot_dir(&slot.id).join("signin.sh");
    atomic_write(&script_path, script.as_bytes(), 0o700)?;
    let cmd = format!("'{}'", script_path.to_string_lossy().replace('\'', "'\\''"));
    run_terminal_script_safely(&cmd)?;

    Ok(ActionFeedback {
        ok: true,
        message: format!("已为硬件槽「{}」打开槽内安全登录终端", slot.name),
        detail: Some(
            "请将终端打印的 OAuth 链接粘贴到本槽「隔离浏览器」或 AdsPower 对应住宅 IP 浏览器中完成授权。"
                .to_string(),
        ),
    })
}

/// Launch a per-slot hardened Chrome window strictly routed through this slot's bound residential node
/// (using an ephemeral single-node sing-box proxy cleaned up automatically on window close).
pub fn open_hardware_slot_browser(
    slot: &HardwareSlot,
    node: &ProxyNode,
    singbox: &SingboxManager,
    url: &str,
) -> Result<ActionFeedback, String> {
    // Same risk warning as the account browser (defined once, in the browser script).
    let confirmed = Command::new(browser_bin_path())
        .arg("--confirm")
        .output()
        .map_err(|e| format!("无法显示风险提示: {e}"))?;
    if !confirmed.status.success() {
        return Err("已取消打开隔离浏览器。建议把链接复制到指纹浏览器打开。".to_string());
    }
    verify_firewall_ready_for_launch()?;
    crate::installer::ensure_node_clash_detour_listening(node)?;
    let (port, pid, cfg_path) = singbox.spawn_inspector_proxy(node)?;

    let home_path = home_dir();
    let chrome_candidates = [
        PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        home_path.join("Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        PathBuf::from("/Applications/Chromium.app/Contents/MacOS/Chromium"),
        home_path.join("Applications/Chromium.app/Contents/MacOS/Chromium"),
        PathBuf::from("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
        home_path.join("Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
    ];
    let Some(app_bin) = chrome_candidates.into_iter().find(|p| p.is_file()) else {
        crate::singbox::terminate_inspector_process(pid, &cfg_path);
        return Err(
            "未检测到 Chrome / Chromium / Brave，请先在「环境引导」安装 Chrome，或将登录链接复制到 AdsPower 指纹浏览器打开。"
                .to_string(),
        );
    };

    let region_spec = crate::accounts::region_locale_for_country(
        node.last_probe.as_ref().and_then(|p| p.country.as_deref()),
    );
    let profile_dir = slot_dir(&slot.id).join("chrome-profile");
    if let Err(e) = crate::accounts::seed_hardened_chrome_profile_with_locale(
        &profile_dir,
        region_spec.accept_languages,
    ) {
        crate::singbox::terminate_inspector_process(pid, &cfg_path);
        return Err(e);
    }

    let tz = crate::accounts::resolve_node_timezone(slot.timezone.as_deref(), Some(node));
    let home = home_dir().to_string_lossy().to_string();
    let user = std::env::var("USER").unwrap_or_else(|_| "user".to_string());
    let tmpdir = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".to_string());

    let apple_langs = format!("<array><string>{}</string></array>", region_spec.bcp47);
    let apple_locale = format!("<string>{}</string>", region_spec.apple_locale);
    let lang_flag = format!("--lang={}", region_spec.bcp47);

    let mut cmd = Command::new(app_bin);
    cmd.env_clear()
        .env("HOME", &home)
        .env("USER", &user)
        .env("TMPDIR", &tmpdir)
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("TZ", &tz)
        .env("LANG", "en_US.UTF-8")
        .env("LC_ALL", "en_US.UTF-8")
        .env("LANGUAGE", region_spec.apple_locale)
        .args([
            "-AppleLanguages",
            apple_langs.as_str(),
            "-AppleLocale",
            apple_locale.as_str(),
            &format!("--user-data-dir={}", profile_dir.to_string_lossy()),
            lang_flag.as_str(),
            &format!("--proxy-server=http://127.0.0.1:{port}"),
            "--proxy-bypass-list=127.0.0.1;localhost;[::1]",
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--enforce-webrtc-ip-permission-check",
            "--disable-quic",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--disable-default-apps",
            "--disable-domain-reliability",
            "--disable-breakpad",
            "--disable-crash-reporter",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-features=AsyncDns,DnsOverHttps,MediaRouter,OptimizationHints,Translate,AutofillServerCommunication",
            url,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            crate::singbox::terminate_inspector_process(pid, &cfg_path);
            return Err(format!("启动隔离浏览器失败: {e}"));
        }
    };

    let registry = singbox.inspector_registry();
    std::thread::spawn(move || {
        let _ = child.wait();
        crate::singbox::terminate_inspector_process(pid, &cfg_path);
        if let Ok(mut list) = registry.lock() {
            list.retain(|(p, _)| *p != pid);
        }
    });

    Ok(ActionFeedback {
        ok: true,
        message: format!("已为硬件槽「{}」打开独立隔离浏览器", slot.name),
        detail: Some(format!(
            "节点 {} · 专属临时代理 127.0.0.1:{port} · 时区 {tz} · 禁 WebRTC/QUIC/DoH（关闭窗口后自动回收代理）",
            node.name
        )),
    })
}

/// Live 5-way isolation self-test executed inside `cph-slot-<alias>`:
/// 1) Direct egress MUST fail (proves `--internal` network has zero default gateway);
/// 2) Proxied egress via `egress` returns real residential IP;
/// 3) Telemetry (`sentry.io`) MUST fail (proves `egress` `sing-box` rejects telemetry);
/// 4) Container hardware fingerprint (`machine-id`, `hostname`, `MAC`, `/etc/cph-dmi`) matches persisted spec;
/// 5) Host loopback gateway (`127.0.0.1:<gw_port>`) is reachable & healthy.
pub async fn run_hardware_slot_self_test(
    slot: &HardwareSlot,
    node: Option<&ProxyNode>,
) -> Result<HardwareSlotSelfTestReport, String> {
    let slot_name = slot_container_name(&slot.alias);
    let slot_name_check = slot_name.clone();
    let running = tokio::task::spawn_blocking(move || docker_container_running(&slot_name_check))
        .await
        .unwrap_or(false);
    if !running {
        if !is_docker_daemon_reachable_fast() {
            crate::installer::record_middleware_demand(
                "docker",
                None,
                &format!("实测硬件隔离槽「{}」需要运行 Docker / OrbStack", slot.name),
            );
            return Err("Docker / OrbStack 引擎未运行，请先启动后再实测硬件隔离槽。".to_string());
        }
        return Err(format!("硬件隔离槽「{}」未在运行，无法实测。", slot.name));
    }

    // Fold all 8 container checks into ONE single `docker exec` running network probes concurrently!
    let slot_name_exec = slot_name.clone();
    let exec_fut = tokio::task::spawn_blocking(move || -> Result<HashMap<String, String>, String> {
        let script = r#"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
( ! ip route | grep -q '^default ' && ! curl -sS --noproxy '*' --max-time 4 https://api.ipify.org >/dev/null 2>&1 && echo 1 || echo 0 ) >"$tmp/direct" &
( curl -sS --max-time 12 https://api.ipify.org 2>/dev/null | tr -d '\r\n' ) >"$tmp/ip" &
( ! curl -sS --max-time 5 https://sentry.io >/dev/null 2>&1 && echo 1 || echo 0 ) >"$tmp/sentry" &
( ! curl -sS --max-time 5 https://browser-intake-us5-datadoghq.com >/dev/null 2>&1 && echo 1 || echo 0 ) >"$tmp/dd" &
( /usr/local/bin/magpie healthcheck >/dev/null 2>&1 && echo 1 || echo 0 ) >"$tmp/hc" &
mid=$(cat /etc/machine-id 2>/dev/null | tr -d '\r\n')
hst=$(hostname 2>/dev/null | tr -d '\r\n')
mac=$(cat /sys/class/net/eth0/address 2>/dev/null | tr -d '\r\n')
dmi=$(cat /etc/cph-dmi/sys_vendor 2>/dev/null | tr -d '\r\n')
dmi_ok=0; [ -f /etc/cph-dmi/sys_vendor ] && dmi_ok=1
wait
printf 'DIRECT=%s\n' "$(cat "$tmp/direct")"
printf 'IP=%s\n' "$(cat "$tmp/ip")"
printf 'SENTRY=%s\n' "$(cat "$tmp/sentry")"
printf 'DD=%s\n' "$(cat "$tmp/dd")"
printf 'HC=%s\n' "$(cat "$tmp/hc")"
printf 'MID=%s\n' "$mid"
printf 'HOST=%s\n' "$hst"
printf 'MAC=%s\n' "$mac"
printf 'DMI_OK=%s\n' "$dmi_ok"
printf 'DMI=%s\n' "$dmi"
"#;
        let out = docker_cmd()?
            .args(["exec", &slot_name_exec, "/bin/bash", "-c", script])
            .output()
            .map_err(|e| format!("在槽内执行检测命令失败: {e}"))?;
        let mut map = HashMap::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        Ok(map)
    });

    // Run host loopback gateway auth check CONCURRENTLY with the single `docker exec`!
    let gw_port_opt = slot.gateway_port;
    let gw_key = slot.gateway_key.trim().to_string();
    let host_auth_fut = async move {
        let Some(gw_port) = gw_port_opt else {
            return false;
        };
        if gw_key.is_empty() {
            return false;
        }
        match reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(4))
            .build()
        {
            Ok(client) => client
                .get(format!("http://127.0.0.1:{gw_port}/v1/models"))
                .header("Authorization", format!("Bearer {gw_key}"))
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false),
            Err(_) => false,
        }
    };

    let (exec_res, host_auth_ok) = tokio::join!(exec_fut, host_auth_fut);
    let kv = exec_res.map_err(|e| format!("实测任务异常: {e}"))??;

    let direct_blocked = kv.get("DIRECT").map(|s| s == "1").unwrap_or(false);
    let ip_out = kv.get("IP").cloned().unwrap_or_default();
    let proxied_exit_ip = if !ip_out.is_empty() && ip_out.len() <= 64 {
        Some(ip_out)
    } else {
        None
    };
    let telemetry_blocked = kv.get("SENTRY").map(|s| s == "1").unwrap_or(false)
        && kv.get("DD").map(|s| s == "1").unwrap_or(false);

    let mid_out = kv.get("MID").cloned().unwrap_or_default();
    let host_out = kv.get("HOST").cloned().unwrap_or_default();
    let mac_out = kv.get("MAC").cloned().unwrap_or_default();
    let dmi_ok = kv.get("DMI_OK").map(|s| s == "1").unwrap_or(false);
    let dmi_vendor = kv.get("DMI").map(String::as_str).unwrap_or("");

    let fp = &slot.fingerprint;
    let machine_id_verified = mid_out.eq_ignore_ascii_case(&fp.machine_id);
    let hostname_verified = host_out == fp.hostname;
    let mac_verified = mac_out.eq_ignore_ascii_case(&fp.mac_address);
    let dmi_verified = dmi_ok && dmi_vendor == fp.sys_vendor;

    let hc_ok = kv.get("HC").map(|s| s == "1").unwrap_or(false);
    let gateway_healthy = hc_ok && host_auth_ok;

    let expected_exit_ip = node
        .and_then(|n| n.last_probe.as_ref())
        .and_then(|p| p.exit_ip.clone());

    let ok = direct_blocked
        && proxied_exit_ip.is_some()
        && telemetry_blocked
        && machine_id_verified
        && hostname_verified
        && mac_verified
        && dmi_verified
        && gateway_healthy;

    let summary = if ok {
        format!(
            "5 项硬件隔离实测全部通过 ✓ · 断网防直连 ✓ · 出口 IP {} · 遥测拦截 ✓ · 指纹 ({} / {} / {}) ✓ · 回环网关 ✓",
            proxied_exit_ip.as_deref().unwrap_or("-"),
            fp.hostname,
            &fp.machine_id[..8],
            fp.mac_address
        )
    } else {
        let mut errs = Vec::new();
        if !direct_blocked {
            errs.push("存在直连风险");
        }
        if proxied_exit_ip.is_none() {
            errs.push("代理出口不通");
        }
        if !telemetry_blocked {
            errs.push("遥测未被拦截");
        }
        if !machine_id_verified || !hostname_verified || !mac_verified || !dmi_verified {
            errs.push("硬件指纹未完整生效");
        }
        if !gateway_healthy {
            errs.push("回环网关未就绪");
        }
        format!("部分隔离项未通过：{}", errs.join("、"))
    };

    Ok(HardwareSlotSelfTestReport {
        slot_id: slot.id.clone(),
        ok,
        direct_egress_blocked: direct_blocked,
        proxied_exit_ip,
        expected_exit_ip,
        telemetry_blocked,
        machine_id_verified,
        hostname_verified,
        mac_verified,
        dmi_verified,
        gateway_healthy,
        observed_machine_id: (!mid_out.is_empty()).then_some(mid_out),
        observed_hostname: (!host_out.is_empty()).then_some(host_out),
        observed_mac: (!mac_out.is_empty()).then_some(mac_out),
        summary,
        checked_at: Utc::now().to_rfc3339(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Protocol;

    fn sample_vless_node() -> ProxyNode {
        ProxyNode {
            id: "node-1".into(),
            name: "US-Res-01".into(),
            protocol: Protocol::Vless,
            server: "198.51.100.10".into(),
            server_port: 443,
            raw_link: String::new(),
            outbound_json: json!({
                "type": "vless",
                "tag": "upstream",
                "server": "198.51.100.10",
                "server_port": 443,
                "uuid": "00000000-0000-4000-8000-000000000001",
                "tls": { "enabled": true, "server_name": "example.com" }
            }),
            detour_enabled: false,
            detour_host: "127.0.0.1".into(),
            detour_port: 7897,
            local_socks_enabled: false,
            local_socks_port: None,
            last_probe: None,
            created_at: Utc::now().to_rfc3339(),
            updated_at: None,
        }
    }

    #[test]
    fn test_slot_egress_config_is_strictly_fail_closed_and_detour_rewrites_to_host_docker_internal() {
        let mut node = sample_vless_node();
        let cfg = build_slot_egress_singbox_config(&node, "172.30.20.3").unwrap();
        assert!(verify_slot_egress_fail_closed(&cfg, "172.30.20.3"));
        // Must fail verification if checked against wrong slot IP
        assert!(!verify_slot_egress_fail_closed(&cfg, "172.30.20.9"));

        // With Clash detour + locked stats API enabled, must still pass fail-closed and sing-box check
        node.detour_enabled = true;
        node.detour_port = 7897;
        let cfg_detour = build_slot_egress_singbox_config_with_stats(
            &node,
            "172.30.21.3",
            Some("0123456789abcdef0123456789abcdef"),
        )
        .unwrap();
        assert!(verify_slot_egress_fail_closed(&cfg_detour, "172.30.21.3"));
        // Tampered clash_api (external_ui or weak secret) must fail fail-closed verification
        let mut tampered = cfg_detour.clone();
        tampered["experimental"]["clash_api"]["external_ui"] = json!("ui");
        assert!(!verify_slot_egress_fail_closed(&tampered, "172.30.21.3"));
        let mut weak_secret = cfg_detour.clone();
        weak_secret["experimental"]["clash_api"]["secret"] = json!("short");
        assert!(!verify_slot_egress_fail_closed(&weak_secret, "172.30.21.3"));
        let jump = cfg_detour["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "node-exit-jump")
            .unwrap();
        assert_eq!(jump["server"], "host.docker.internal");
        assert_eq!(jump["server_port"], 7897);

        // If bundled sing-box exists on disk, validate syntax with real `sing-box check`!
        if let Some(sb) = crate::singbox::find_singbox_binary() {
            let tmp = std::env::temp_dir().join(format!("cph-egress-test-{}.json", Uuid::new_v4()));
            fs::write(&tmp, serde_json::to_vec_pretty(&cfg_detour).unwrap()).unwrap();
            let check = crate::singbox::check_config_with_singbox(&sb, &tmp);
            let _ = fs::remove_file(&tmp);
            assert!(check.is_ok(), "sing-box check failed: {check:?}");
        }
    }

    #[test]
    fn test_hardware_fingerprint_generation_uniqueness_and_non_docker_mac() {
        let mut slots = Vec::new();
        for i in 0..5 {
            let fp = generate_hardware_fingerprint(&slots, &format!("slot-{i}"));
            assert_eq!(fp.machine_id.len(), 32);
            assert!(fp.machine_id.chars().all(|c| c.is_ascii_hexdigit()));
            assert!(!fp.mac_address.starts_with("02:42:ac"));
            assert_eq!(fp.mac_address.split(':').count(), 6);
            assert!(!fp.hostname.is_empty());
            assert!(!fp.sys_vendor.is_empty());
            slots.push(HardwareSlot {
                id: format!("hw-{i}"),
                name: format!("Slot {i}"),
                alias: format!("slot{i}"),
                node_id: None,
                gateway_port: Some(13425 + i as u16),
                subnet_octet: 20 + i as u8,
                timezone: None,
                browser_mode: crate::models::BrowserMode::IsolatedChrome,
                fingerprint: fp,
                gateway_key: generate_slot_gateway_key(),
                magpie_provider_id: format!("cph-slot-slot{i}"),
                magpie_group_id: None,
                hide_single_provider: false,
                source_magpie_dir_hash: None,
                source_magpie_email: None,
                enabled: false,
                created_at: Utc::now().to_rfc3339(),
            });
        }
        let mids: HashSet<&str> = slots
            .iter()
            .map(|s| s.fingerprint.machine_id.as_str())
            .collect();
        let hosts: HashSet<&str> = slots
            .iter()
            .map(|s| s.fingerprint.hostname.as_str())
            .collect();
        let macs: HashSet<&str> = slots
            .iter()
            .map(|s| s.fingerprint.mac_address.as_str())
            .collect();
        assert_eq!(mids.len(), 5);
        assert_eq!(hosts.len(), 5);
        assert_eq!(macs.len(), 5);
        for s in &slots {
            assert!(s.gateway_key.starts_with("sk-cph-slot-"));
            assert!(!s.gateway_key.starts_with("sk-magpie-"));
            assert!(s.gateway_key.len() >= 32);
        }
    }

    #[test]
    fn test_parse_sha256sums_and_docker_build_proxy_rewrite() {
        let sums = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef  magpie-cli-linux-arm64\n\
                    0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef *magpie-cli-linux-amd64\n";
        assert_eq!(
            parse_sha256sums_for(sums, "magpie-cli-linux-arm64").as_deref(),
            Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
        );
        assert_eq!(
            parse_sha256sums_for(sums, "magpie-cli-linux-amd64").as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert!(parse_sha256sums_for(sums, "missing").is_none());

        assert_eq!(
            docker_build_proxy_url("http://127.0.0.1:7897").as_deref(),
            Some("http://host.docker.internal:7897")
        );
        assert_eq!(
            docker_build_proxy_url("http://localhost:2081/").as_deref(),
            Some("http://host.docker.internal:2081")
        );

        assert_eq!(DownloadNetworkMode::parse(None), DownloadNetworkMode::Auto);
        assert_eq!(DownloadNetworkMode::parse(Some("auto")), DownloadNetworkMode::Auto);
        assert_eq!(DownloadNetworkMode::parse(Some("direct")), DownloadNetworkMode::Direct);
        assert_eq!(DownloadNetworkMode::parse(Some("proxy")), DownloadNetworkMode::Proxy);
        assert!(is_valid_claude_version_str("2.1.357"));
        assert!(!is_valid_claude_version_str("<html>blocked</html>"));
        assert!(!is_valid_claude_version_str(""));

        // Residential sing-box ports owned by hub accounts/nodes must NEVER be returned as download proxies
        let mut st = crate::storage::default_state();
        st.nodes.push(ProxyNode {
            local_socks_enabled: true,
            local_socks_port: Some(10808),
            ..sample_vless_node()
        });
        let cands = detect_local_fast_proxy_candidates(&st);
        assert!(
            !cands.iter().any(|u| u.ends_with(":10808")),
            "hub residential port 10808 leaked into download proxy candidates: {cands:?}"
        );
    }

    #[test]
    fn test_extract_oauth_url_and_strip_ansi() {
        let sample = "\x1b[33mSign in anyway? [y/N]\x1b[0m Open this link in the browser you sign in with:\r\n\
            https://claude.com/cai/oauth/authorize?code=true&client_id=abc&redirect_uri=http%3A%2F%2Flocalhost%3A44497%2Fcallback&state=XYZ_123\r\n\
            If the page the browser ends on won't load, paste its whole address here and press Enter:\r\n";
        let url = extract_oauth_authorize_url(sample).expect("should capture oauth url");
        assert_eq!(
            url,
            "https://claude.com/cai/oauth/authorize?code=true&client_id=abc&redirect_uri=http%3A%2F%2Flocalhost%3A44497%2Fcallback&state=XYZ_123"
        );
        assert_eq!(
            strip_ansi_escapes("\x1b[31mwrong state\x1b[0m\r\n"),
            "wrong state\n"
        );
        assert!(extract_oauth_authorize_url("no link here").is_none());
    }

    #[test]
    fn test_parse_top_level_clash_ports_ignores_indented_remote_servers() {
        let yaml = "\
mixed-port: 7897 # main
port: 7890
proxies:
  - name: hk-01
    server: 198.51.100.1
    port: 8080
  - name: us-02
    server: 198.51.100.2
    port: 3000
dns:
  port: 5353
";
        assert_eq!(parse_top_level_clash_ports(yaml), vec![7897, 7890]);
    }

    #[test]
    fn test_slot_catalog_identity_files_zoneinfo_and_entrypoint_syntax() {
        // 1. Expanded realistic catalog: >= 20 workstations, unique non-Docker OUIs
        assert!(WORKSTATION_CATALOG.len() >= 20);
        assert!(LINUX_USERNAMES.len() >= 18);
        let ouis: HashSet<&str> = WORKSTATION_CATALOG.iter().map(|t| t.oui).collect();
        assert_eq!(ouis.len(), WORKSTATION_CATALOG.len());
        for t in WORKSTATION_CATALOG {
            assert!(!t.oui.eq_ignore_ascii_case("02:42:ac"));
        }

        // 2. Username sanitizer & zoneinfo path traversal defense
        assert_eq!(safe_slot_linux_user("Alex_9"), "alex_9");
        assert_eq!(safe_slot_linux_user("root"), "alex1");
        assert_eq!(safe_slot_linux_user("../bad"), "alex1");
        assert!(host_zoneinfo_file_for_tz("America/Los_Angeles").is_some());
        assert!(host_zoneinfo_file_for_tz("Asia/Tokyo").is_some());
        assert!(host_zoneinfo_file_for_tz("../etc/passwd").is_none());
        assert!(host_zoneinfo_file_for_tz("/etc/passwd").is_none());

        // 3. SLOT_ENTRYPOINT_SH passes bash -n syntax validation
        let tmp = std::env::temp_dir().join(format!("cph-slot-id-{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let ep = tmp.join("entrypoint.sh");
        fs::write(&ep, SLOT_ENTRYPOINT_SH).unwrap();
        let syntax = Command::new("/bin/bash").arg("-n").arg(&ep).output().unwrap();
        assert!(
            syntax.status.success(),
            "SLOT_ENTRYPOINT_SH syntax error: {}",
            String::from_utf8_lossy(&syntax.stderr)
        );

        // 4. Identity file materialization creates passwd/group/hostname/timezone/localtime/machine-id/dmi
        let fp = generate_hardware_fingerprint(&[], "slot-realism-test");
        let slot = HardwareSlot {
            id: "hw-test".into(),
            name: "Test Slot".into(),
            alias: "testslot".into(),
            node_id: None,
            gateway_port: Some(13425),
            subnet_octet: 20,
            timezone: Some("Asia/Tokyo".into()),
            browser_mode: crate::models::BrowserMode::IsolatedChrome,
            fingerprint: fp.clone(),
            gateway_key: generate_slot_gateway_key(),
            magpie_provider_id: "cph-slot-testslot".into(),
            magpie_group_id: None,
            hide_single_provider: false,
            source_magpie_dir_hash: None,
            source_magpie_email: None,
            enabled: false,
            created_at: Utc::now().to_rfc3339(),
        };
        let slot_root = tmp.join("slot-root");
        write_slot_identity_files_at(&slot_root, &slot, Some("Asia/Tokyo")).unwrap();

        assert_eq!(
            fs::read_to_string(slot_root.join("identity/machine-id")).unwrap().trim(),
            fp.machine_id
        );
        assert_eq!(
            fs::read_to_string(slot_root.join("identity/hostname")).unwrap().trim(),
            fp.hostname
        );
        assert_eq!(
            fs::read_to_string(slot_root.join("identity/timezone")).unwrap().trim(),
            "Asia/Tokyo"
        );
        assert!(slot_root.join("identity/localtime").is_file());
        let passwd = fs::read_to_string(slot_root.join("identity/passwd")).unwrap();
        let expected_user = safe_slot_linux_user(&fp.linux_user);
        assert!(passwd.contains(&format!("{expected_user}:x:")));
        assert!(passwd.contains(&format!(":/home/{expected_user}:/bin/bash")));
        let group = fs::read_to_string(slot_root.join("identity/group")).unwrap();
        assert!(group.contains(&format!("{expected_user}:x:")));
        assert!(slot_root.join("config/home").is_dir());

        let _ = fs::remove_dir_all(&tmp);
    }
}
