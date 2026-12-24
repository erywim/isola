//! Advanced Opt-In Docker Hardware Isolation Slots (Coexisting Seamlessly with Local Mode).
//!
//! Architecture (100% open-source, zero closed-source kernel dependencies):
//!   Host Foreground (`claude` CLI / Orca / IDE — runs local Skills, Files, Git, MCP natively)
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
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tar::Archive;
use url::Url;
use uuid::Uuid;

use crate::accounts::{run_terminal_script_safely, sanitize_alias, seed_hardened_chrome_profile};
use crate::installer::{
    build_http_client, detect_anthropic_proxy, detect_github_download_proxy,
    validate_github_asset_url, verify_firewall_ready_for_launch,
};
use crate::magpie_bridge::{magpie_binary_path, mask_email, read_magpie_claude_provider_config};
use crate::models::{
    AccountKind, ActionFeedback, AppState, HardwareFingerprint, HardwareSlot,
    HardwareSlotComponentStatus, HardwareSlotRuntime, HardwareSlotSelfTestReport,
    HardwareSlotsOverview, ProxyNode, ServiceProvider,
};
use crate::singbox::{
    build_node_outbounds, restricted_region_name, SingboxManager, TELEMETRY_DOMAINS,
};
use crate::storage::{
    atomic_write, ensure_hub_dirs, home_dir, hub_root, is_port_listening, slot_assets_dir,
    slot_dir,
};

pub const DOCKER_TEAM_ID: &str = "9BNSXJN65R";
pub const EGRESS_IMAGE: &str = "claude-hub-egress:latest";
pub const SLOT_IMAGE: &str = "claude-hub-slot:latest";
pub const DEFAULT_UNIFIED_GROUP_ID: &str = "cph-hw-claude";
const SLOT_ENV_PATH: &str =
    "/Applications/Docker.app/Contents/Resources/bin:/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin";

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
        host_prefix: "fw13-dev",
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
];

const LINUX_USERNAMES: &[&str] = &["alex", "jordan", "morgan", "taylor", "casey", "riley", "devon", "quinn"];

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
    match docker_arch.unwrap_or(std::env::consts::ARCH) {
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
    Path::new("/Applications/Docker.app").is_dir()
        || home_dir().join("Applications").join("Docker.app").is_dir()
}

pub fn find_docker_cli() -> Option<PathBuf> {
    let home = home_dir();
    let candidates = [
        PathBuf::from("/Applications/Docker.app/Contents/Resources/bin/docker"),
        PathBuf::from("/usr/local/bin/docker"),
        PathBuf::from("/opt/homebrew/bin/docker"),
        home.join(".docker").join("bin").join("docker"),
        home.join("Applications")
            .join("Docker.app")
            .join("Contents")
            .join("Resources")
            .join("bin")
            .join("docker"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

fn docker_cmd() -> Result<Command, String> {
    let bin = find_docker_cli().ok_or_else(|| {
        "未检测到 Docker CLI，请先在「进阶组件准备」一键安装 Docker Desktop。".to_string()
    })?;
    let mut cmd = Command::new(bin);
    cmd.env("PATH", SLOT_ENV_PATH);
    Ok(cmd)
}

fn docker_daemon_info() -> (bool, Option<String>, Option<String>) {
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

fn docker_image_exists(image_tag: &str) -> bool {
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

fn docker_container_running(name: &str) -> bool {
    let Ok(mut cmd) = docker_cmd() else {
        return false;
    };
    cmd.args(["inspect", "-f", "{{.State.Running}}", name])
        .output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
        .unwrap_or(false)
}

fn docker_network_is_internal(name: &str) -> bool {
    let Ok(mut cmd) = docker_cmd() else {
        return false;
    };
    cmd.args(["network", "inspect", "-f", "{{.Internal}}", name])
        .output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
        .unwrap_or(false)
}

fn docker_rm_force(name: &str) {
    if let Ok(mut cmd) = docker_cmd() {
        let _ = cmd.args(["rm", "-f", name]).output();
    }
}

fn docker_network_rm(name: &str) {
    if let Ok(mut cmd) = docker_cmd() {
        let _ = cmd.args(["network", "rm", name]).output();
    }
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

pub fn materialize_slot_identity_files(slot: &HardwareSlot) -> Result<PathBuf, String> {
    ensure_hub_dirs()?;
    let root = slot_dir(&slot.id);
    let identity_dir = root.join("identity");
    let dmi_dir = identity_dir.join("dmi");
    let config_dir = root.join("config");
    let secrets_dir = root.join("secrets");

    for dir in [&root, &identity_dir, &dmi_dir, &config_dir, &secrets_dir] {
        fs::create_dir_all(dir)
            .map_err(|e| format!("创建硬件槽目录失败 {}: {e}", dir.display()))?;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }

    let fp = &slot.fingerprint;
    atomic_write(
        &identity_dir.join("machine-id"),
        format!("{}\n", fp.machine_id).as_bytes(),
        0o644,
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
        atomic_write(&dmi_dir.join(fname), format!("{val}\n").as_bytes(), 0o644)?;
    }

    if !slot.gateway_key.trim().is_empty() {
        atomic_write(
            &secrets_dir.join("gateway.key"),
            format!("{}\n", slot.gateway_key.trim()).as_bytes(),
            0o600,
        )?;
    }

    Ok(root)
}

// ============================================================================
// Component Readiness Inspection & 1-Click Downloaders
// ============================================================================

pub fn inspect_slot_components(state: &AppState) -> HardwareSlotComponentStatus {
    let docker_app_installed = is_docker_app_installed();
    let docker_cli = find_docker_cli();
    let (docker_running, docker_arch, docker_version) = docker_daemon_info();
    let arch = normalized_host_linux_arch(docker_arch.as_deref());

    let sb_path = singbox_linux_asset_path(arch);
    let mg_path = magpie_linux_asset_path(arch);
    let cl_path = claude_linux_asset_path(arch);

    let singbox_linux_ready = sb_path.is_file();
    let magpie_linux_ready = mg_path.is_file();
    let claude_linux_ready = cl_path.is_file();

    let egress_image_ready = docker_running && docker_image_exists(EGRESS_IMAGE);
    let slot_image_ready = docker_running && docker_image_exists(SLOT_IMAGE);

    let all_ready = docker_running
        && singbox_linux_ready
        && magpie_linux_ready
        && claude_linux_ready
        && egress_image_ready
        && slot_image_ready;

    let download_proxy_hint = detect_github_download_proxy(state);
    let anthropic_proxy_ready =
        detect_anthropic_proxy(state).is_some() || find_any_non_restricted_node(state).is_some();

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

fn find_any_non_restricted_node(state: &AppState) -> Option<ProxyNode> {
    // Prefer already-probed healthy non-restricted nodes, otherwise any non-restricted node
    if let Some(n) = state.nodes.iter().find(|n| {
        n.last_probe
            .as_ref()
            .is_some_and(|p| p.ok && p.country.as_deref().and_then(restricted_region_name).is_none())
    }) {
        return Some(n.clone());
    }
    state
        .nodes
        .iter()
        .find(|n| {
            n.last_probe
                .as_ref()
                .and_then(|p| p.country.as_deref())
                .and_then(restricted_region_name)
                .is_none()
        })
        .cloned()
}

/// 1-click download & install official Docker Desktop DMG for Apple Silicon / Intel,
/// strictly verifying Docker Inc.'s Apple Team ID (`9BNSXJN65R`).
pub async fn install_docker_desktop(
    state: &AppState,
    download_proxy: Option<&str>,
) -> Result<ActionFeedback, String> {
    if is_docker_app_installed() {
        return start_docker_desktop().await;
    }

    ensure_hub_dirs()?;
    let dmg_url = match std::env::consts::ARCH {
        "aarch64" => "https://desktop.docker.com/mac/main/arm64/Docker.dmg",
        "x86_64" => "https://desktop.docker.com/mac/main/amd64/Docker.dmg",
        other => return Err(format!("不支持的 CPU 架构: {other}")),
    };

    let eff_proxy = download_proxy
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| detect_github_download_proxy(state));
    let client = build_http_client(eff_proxy.as_deref(), 600)?;

    let dmg_bytes = client
        .get(dmg_url)
        .send()
        .await
        .map_err(|e| format!("下载 Docker Desktop DMG 失败（可在下方填写下载代理后重试）: {e}"))?
        .error_for_status()
        .map_err(|e| format!("下载 Docker Desktop HTTP 错误: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("读取 Docker Desktop DMG 失败: {e}"))?;

    let work_id = Uuid::new_v4().to_string();
    let dmg_path = hub_root()
        .join("runtime")
        .join(format!("Docker-{work_id}.dmg"));
    let mount_point = hub_root()
        .join("runtime")
        .join(format!("Docker-mnt-{work_id}"));
    atomic_write(&dmg_path, &dmg_bytes, 0o600)?;
    fs::create_dir_all(&mount_point).map_err(|e| format!("创建挂载目录失败: {e}"))?;
    let _ = fs::set_permissions(&mount_point, fs::Permissions::from_mode(0o700));

    let attach = Command::new("hdiutil")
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
        let _ = Command::new("hdiutil")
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
    let verify = Command::new("codesign")
        .args(["--verify", "--strict", "-R", &requirement])
        .arg(&src_app)
        .output();
    if !verify.map(|o| o.status.success()).unwrap_or(false) {
        let _ = Command::new("hdiutil")
            .args(["detach", "-quiet", "-force"])
            .arg(&mount_point)
            .output();
        let _ = fs::remove_file(&dmg_path);
        let _ = fs::remove_dir_all(&mount_point);
        return Err(format!(
            "Docker.app 代码签名或 Team ID ({DOCKER_TEAM_ID}) 校验未通过，已终止安装！"
        ));
    }

    let direct = Command::new("ditto")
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

    let _ = Command::new("hdiutil")
        .args(["detach", "-quiet", "-force"])
        .arg(&mount_point)
        .output();
    let _ = fs::remove_file(&dmg_path);
    let _ = fs::remove_dir_all(&mount_point);

    if !installed {
        return Err("安装 Docker Desktop 到 /Applications 未完成（可能取消了系统授权弹窗）".to_string());
    }

    let _ = Command::new("open").args(["-a", "Docker"]).spawn();

    Ok(ActionFeedback {
        ok: true,
        message: "Docker Desktop 已通过官方签名校验并安装成功！".to_string(),
        detail: Some("已自动拉起 Docker Desktop，首次启动需完成一次引导授权；待状态变为运行中后即可继续一键构建槽位镜像。".to_string()),
    })
}

/// Launch Docker Desktop and wait up to 45s for the Docker daemon to accept connections.
pub async fn start_docker_desktop() -> Result<ActionFeedback, String> {
    if docker_daemon_info().0 {
        return Ok(ActionFeedback {
            ok: true,
            message: "Docker 引擎已在运行中".to_string(),
            detail: None,
        });
    }
    if !is_docker_app_installed() {
        return Err("尚未安装 Docker Desktop，请先点击「一键下载安装 Docker Desktop」。".to_string());
    }
    let _ = Command::new("open").args(["-a", "Docker"]).spawn();
    let deadline = Instant::now() + Duration::from_secs(45);
    while Instant::now() < deadline {
        if docker_daemon_info().0 {
            return Ok(ActionFeedback {
                ok: true,
                message: "Docker Desktop 启动完成，引擎已就绪".to_string(),
                detail: None,
            });
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Ok(ActionFeedback {
        ok: false,
        message: "已拉起 Docker Desktop，但守护进程尚未就绪".to_string(),
        detail: Some("请检查菜单栏 Docker 图标是否完成初始化（或首次许可弹窗），稍候再刷新。".to_string()),
    })
}

/// 1-click download official SagerNet/sing-box Linux binary for the Docker container arch.
pub async fn download_linux_singbox(
    state: &AppState,
    download_proxy: Option<&str>,
) -> Result<ActionFeedback, String> {
    ensure_hub_dirs()?;
    let (_, docker_arch, _) = docker_daemon_info();
    let arch = normalized_host_linux_arch(docker_arch.as_deref());
    let suffix = format!("linux-{arch}.tar.gz");

    let eff_proxy = download_proxy
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| detect_github_download_proxy(state));
    let client = build_http_client(eff_proxy.as_deref(), 180)?;

    let release: Value = client
        .get("https://api.github.com/repos/SagerNet/sing-box/releases/latest")
        .send()
        .await
        .map_err(|e| format!("查询 Linux sing-box 最新版本失败: {e}"))?
        .error_for_status()
        .map_err(|e| format!("GitHub API 错误: {e}"))?
        .json()
        .await
        .map_err(|e| format!("解析 sing-box release JSON 失败: {e}"))?;

    let tag = release
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("latest")
        .to_string();

    let download_url = release
        .get("assets")
        .and_then(|a| a.as_array())
        .and_then(|assets| {
            assets.iter().find_map(|item| {
                let name = item.get("name")?.as_str()?;
                if name.ends_with(&suffix) && !name.contains("musl") {
                    item.get("browser_download_url")?.as_str().map(String::from)
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| format!("未在 sing-box {tag} Release 中找到 {suffix}"))?;

    let safe_url = validate_github_asset_url(&download_url)?;
    let bytes = client
        .get(safe_url)
        .send()
        .await
        .map_err(|e| format!("下载 Linux sing-box 失败: {e}"))?
        .error_for_status()
        .map_err(|e| format!("下载 Linux sing-box HTTP 错误: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("读取 Linux sing-box 压缩包失败: {e}"))?;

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

    Ok(ActionFeedback {
        ok: true,
        message: format!("Linux sing-box ({tag} · {arch}) 下载校验完成"),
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
    download_proxy: Option<&str>,
) -> Result<ActionFeedback, String> {
    ensure_hub_dirs()?;
    let (_, docker_arch, _) = docker_daemon_info();
    let arch = normalized_host_linux_arch(docker_arch.as_deref());
    let asset_name = format!("magpie-cli-linux-{arch}");

    let eff_proxy = download_proxy
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| detect_github_download_proxy(state));
    let client = build_http_client(eff_proxy.as_deref(), 240)?;

    let release: Value = client
        .get("https://api.github.com/repos/yetone/magpie/releases/latest")
        .send()
        .await
        .map_err(|e| format!("查询 Magpie 最新版本失败: {e}"))?
        .error_for_status()
        .map_err(|e| format!("GitHub API 错误: {e}"))?
        .json()
        .await
        .map_err(|e| format!("解析 Magpie release JSON 失败: {e}"))?;

    let tag = release
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("latest")
        .to_string();

    let assets = release
        .get("assets")
        .and_then(|a| a.as_array())
        .ok_or_else(|| format!("Magpie {tag} Release 缺少资产列表"))?;

    let find_url = |wanted: &str| -> Option<String> {
        assets.iter().find_map(|item| {
            if item.get("name")?.as_str()? == wanted {
                item.get("browser_download_url")?.as_str().map(String::from)
            } else {
                None
            }
        })
    };

    let bin_url = find_url(&asset_name)
        .ok_or_else(|| format!("未在 Magpie {tag} Release 找到 {asset_name}"))?;
    let sums_url = find_url("SHA256SUMS")
        .ok_or_else(|| format!("未在 Magpie {tag} Release 找到 SHA256SUMS 校验文件"))?;

    let safe_sums_url = validate_github_asset_url(&sums_url)?;
    let sums_text = client
        .get(safe_sums_url)
        .send()
        .await
        .map_err(|e| format!("下载 Magpie SHA256SUMS 失败: {e}"))?
        .error_for_status()
        .map_err(|e| format!("下载 SHA256SUMS HTTP 错误: {e}"))?
        .text()
        .await
        .map_err(|e| format!("读取 SHA256SUMS 失败: {e}"))?;

    let expected_sha = parse_sha256sums_for(&sums_text, &asset_name)
        .ok_or_else(|| format!("SHA256SUMS 中未找到 {asset_name} 的校验值"))?;

    let safe_bin_url = validate_github_asset_url(&bin_url)?;
    let bin_bytes = client
        .get(safe_bin_url)
        .send()
        .await
        .map_err(|e| format!("下载 {asset_name} 失败: {e}"))?
        .error_for_status()
        .map_err(|e| format!("下载 {asset_name} HTTP 错误: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("读取 {asset_name} 失败: {e}"))?;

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

    Ok(ActionFeedback {
        ok: true,
        message: format!("Linux Magpie CLI ({tag} · {arch}) 下载并通过 SHA-256 校验"),
        detail: Some(format!("SHA-256: {}…", &actual_sha[..16])),
    })
}

/// Resolve a strictly safe fail-closed sing-box proxy for downloading official Linux Claude Code
/// from `downloads.claude.ai` (NEVER direct IP, NEVER Clash/airport!).
fn resolve_safe_anthropic_download_proxy(
    state: &AppState,
    singbox: &SingboxManager,
) -> Result<(String, Option<(u32, PathBuf)>), String> {
    if let Some(p) = detect_anthropic_proxy(state) {
        return Ok((p, None));
    }
    for n in &state.nodes {
        if n.local_socks_enabled {
            if let Some(p) = n.local_socks_port {
                if is_port_listening(p) {
                    return Ok((format!("http://127.0.0.1:{p}"), None));
                }
            }
        }
    }
    if let Some(node) = find_any_non_restricted_node(state) {
        let (port, pid, cfg_path) = singbox.spawn_inspector_proxy(&node)?;
        return Ok((format!("http://127.0.0.1:{port}"), Some((pid, cfg_path))));
    }
    Err(
        "安全拦截：下载官方 Linux Claude CLI 必须经已导入的非受限独立代理节点（严禁直连或走 Clash）。请先在「IP 节点池」导入至少 1 个海外节点后重试。"
            .to_string(),
    )
}

/// 1-click download official Anthropic Linux Claude Code binary via safe sing-box proxy,
/// strictly verifying BOTH manifest SHA-256 checksum AND exact byte size.
pub async fn download_linux_claude(
    state: &AppState,
    singbox: &SingboxManager,
) -> Result<ActionFeedback, String> {
    ensure_hub_dirs()?;
    let (_, docker_arch, _) = docker_daemon_info();
    let arch = normalized_host_linux_arch(docker_arch.as_deref());
    let platform = if arch == "arm64" {
        "linux-arm64"
    } else {
        "linux-x64"
    };

    let (proxy_url, ephemeral) = resolve_safe_anthropic_download_proxy(state, singbox)?;
    let result = async {
        let client = build_http_client(Some(&proxy_url), 300)?;
        let base = "https://downloads.claude.ai/claude-code-releases";

        let version_raw = client
            .get(format!("{base}/latest"))
            .send()
            .await
            .map_err(|e| format!("经安全代理获取官方 Claude Code 最新版本号失败: {e}"))?
            .error_for_status()
            .map_err(|e| format!("获取 Claude Code 版本号 HTTP 错误: {e}"))?
            .text()
            .await
            .map_err(|e| format!("读取版本号失败: {e}"))?;
        let version = version_raw.trim().to_string();
        if version.is_empty()
            || version.len() > 32
            || !version
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        {
            return Err(format!(
                "downloads.claude.ai 返回了异常版本串（可能代理出口受地区限制）: {}",
                &version[..version.len().min(60)]
            ));
        }

        let manifest: Value = client
            .get(format!("{base}/{version}/manifest.json"))
            .send()
            .await
            .map_err(|e| format!("获取 Claude Code {version} manifest.json 失败: {e}"))?
            .error_for_status()
            .map_err(|e| format!("manifest.json HTTP 错误: {e}"))?
            .json()
            .await
            .map_err(|e| format!("解析 manifest.json 失败: {e}"))?;

        let entry = manifest
            .pointer(&format!("/platforms/{platform}"))
            .ok_or_else(|| format!("manifest.json 中未找到 {platform} 平台条目"))?;
        let expected_sha = entry
            .get("checksum")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
            .ok_or_else(|| "manifest.json 缺少有效的 SHA-256 checksum".to_string())?;
        let expected_size = entry
            .get("size")
            .and_then(|v| v.as_u64())
            .filter(|sz| *sz > 1024)
            .ok_or_else(|| "manifest.json 缺少有效的二进制文件大小".to_string())?;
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

        let bytes = client
            .get(parsed)
            .send()
            .await
            .map_err(|e| format!("下载官方 Linux Claude Code ({version}) 失败: {e}"))?
            .error_for_status()
            .map_err(|e| format!("下载 Claude Code HTTP 错误: {e}"))?
            .bytes()
            .await
            .map_err(|e| format!("读取 Claude Code 二进制失败: {e}"))?;

        if bytes.len() as u64 != expected_size {
            return Err(format!(
                "Linux Claude Code 文件大小校验失败！期望 {expected_size} 字节，实际 {} 字节",
                bytes.len()
            ));
        }
        if !is_valid_elf_binary(&bytes) {
            return Err("下载的 Linux Claude Code 不是有效的 ELF 二进制文件".to_string());
        }
        let actual_sha = sha256_hex(&bytes);
        if actual_sha != expected_sha {
            return Err(format!(
                "Linux Claude Code SHA-256 校验失败！期望 {expected_sha}，实际 {actual_sha}"
            ));
        }

        let target = claude_linux_asset_path(arch);
        atomic_write(&target, &bytes, 0o755)?;
        atomic_write(
            &asset_version_path(&target),
            format!("{version}\n").as_bytes(),
            0o600,
        )?;

        Ok(ActionFeedback {
            ok: true,
            message: format!("官方 Linux Claude Code ({version} · {platform}) 下载并校验成功"),
            detail: Some(format!(
                "经安全节点代理下载 · SHA-256 {}… · 全部隔离槽只读共享复用",
                &actual_sha[..16]
            )),
        })
    }
    .await;

    if let Some((pid, cfg_path)) = ephemeral {
        crate::singbox::terminate_inspector_process(pid, &cfg_path);
    }

    result
}

const SLOT_ENTRYPOINT_SH: &str = r#"#!/usr/bin/env bash
set -euo pipefail
umask 077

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
/// using ONLY our verified local assets.
pub async fn build_slot_images(
    state: &AppState,
    download_proxy: Option<&str>,
) -> Result<ActionFeedback, String> {
    ensure_hub_dirs()?;
    let (running, docker_arch, _) = docker_daemon_info();
    if !running {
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

    let dockerfile_slot = r#"FROM debian:13-slim
ARG HTTP_PROXY
ARG HTTPS_PROXY
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl iproute2 tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 1000 devuser \
    && useradd -u 1000 -g 1000 -m -d /config/home -s /bin/bash devuser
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
    DISABLE_GROWTHBOOK=1 \
    CLAUDE_CODE_DISABLE_FEATURE_FLAGS=1 \
    CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY=1 \
    DO_NOT_TRACK=1 \
    OTEL_SDK_DISABLED=true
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

    let raw_proxy = download_proxy
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| detect_github_download_proxy(state));
    let container_proxy = raw_proxy.as_deref().and_then(docker_build_proxy_url);

    let run_build = |dockerfile: &str, tag: &str| -> Result<(), String> {
        let mut cmd = docker_cmd()?;
        cmd.args([
            "build",
            "--add-host=host.docker.internal:host-gateway",
            "-f",
            &ctx_dir.join(dockerfile).to_string_lossy(),
            "-t",
            tag,
        ]);
        if let Some(ref px) = container_proxy {
            cmd.args(["--build-arg", &format!("HTTP_PROXY={px}")]);
            cmd.args(["--build-arg", &format!("HTTPS_PROXY={px}")]);
        }
        cmd.arg(&ctx_dir);
        let out = cmd
            .output()
            .map_err(|e| format!("执行 docker build ({tag}) 失败: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let tail: String = err.lines().rev().take(12).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n");
            return Err(format!("构建镜像 {tag} 失败：\n{tail}"));
        }
        Ok(())
    };

    let res = (|| -> Result<(), String> {
        run_build("Dockerfile.egress", EGRESS_IMAGE)?;
        run_build("Dockerfile.slot", SLOT_IMAGE)?;
        Ok(())
    })();

    let _ = fs::remove_dir_all(&ctx_dir);
    res?;

    Ok(ActionFeedback {
        ok: true,
        message: "硬件隔离槽镜像构建完成（egress + slot）".to_string(),
        detail: Some(format!(
            "已本地构建 {EGRESS_IMAGE} 与 {SLOT_IMAGE}（架构 linux/{arch}），零第三方闭源依赖。"
        )),
    })
}

/// 1-click prepare EVERY missing component needed for hardware isolation slots.
pub async fn prepare_all_slot_components(
    state: &AppState,
    singbox: &SingboxManager,
    download_proxy: Option<&str>,
) -> Result<ActionFeedback, String> {
    let mut done = Vec::new();
    let st = inspect_slot_components(state);

    if !st.docker_app_installed {
        let fb = install_docker_desktop(state, download_proxy).await?;
        done.push(fb.message);
        // Fresh Docker install usually needs user onboarding click before daemon accepts builds
        if !docker_daemon_info().0 {
            return Ok(ActionFeedback {
                ok: true,
                message: "已安装并拉起 Docker Desktop，请先完成首次启动引导后再点一次「一键准备全部组件」".to_string(),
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
        let fb = download_linux_singbox(state, download_proxy).await?;
        done.push(fb.message);
    }
    if !st2.magpie_linux_ready {
        let fb = download_linux_magpie(state, download_proxy).await?;
        done.push(fb.message);
    }
    if !st2.claude_linux_ready {
        let fb = download_linux_claude(state, singbox).await?;
        done.push(fb.message);
    }

    let st3 = inspect_slot_components(state);
    if !st3.egress_image_ready || !st3.slot_image_ready {
        let fb = build_slot_images(state, download_proxy).await?;
        done.push(fb.message);
    }

    if done.is_empty() {
        Ok(ActionFeedback {
            ok: true,
            message: "全部硬件隔离槽组件均已就绪，可直接新建或升级硬件隔离槽".to_string(),
            detail: None,
        })
    } else {
        Ok(ActionFeedback {
            ok: true,
            message: format!("全部进阶组件一键准备完成（共完成 {} 步）", done.len()),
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
pub fn build_slot_egress_singbox_config(
    node: &ProxyNode,
    slot_ip: &str,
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
            "ip_cidr": ["2607:6bc0::/48", "2607:6bc0:11::/48"],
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

    Ok(json!({
        "log": {
            "level": "info",
            "timestamp": true
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": rules
        }
    }))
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
    docker_rm_force(&slot_container_name(&slot.alias));
    docker_rm_force(&egress_container_name(&slot.alias));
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
        return Err("Docker 引擎未运行，请先启动 Docker Desktop。".to_string());
    }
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

    let root = materialize_slot_identity_files(slot)?;
    let net_name = slot_network_name(&slot.alias);
    let egress_name = egress_container_name(&slot.alias);
    let slot_name = slot_container_name(&slot.alias);
    let subnet = slot_subnet_cidr(slot.subnet_octet);
    let egress_ip = egress_internal_ip(slot.subnet_octet);
    let slot_ip = slot_internal_ip(slot.subnet_octet);

    let egress_cfg = build_slot_egress_singbox_config(node, &slot_ip)?;
    if !verify_slot_egress_fail_closed(&egress_cfg, &slot_ip) {
        return Err("安全拦截：槽出口 sing-box 配置未通过 Fail-Closed 校验，已拒绝启动！".to_string());
    }
    let egress_cfg_path = root.join("egress-config.json");
    let cfg_bytes =
        serde_json::to_vec_pretty(&egress_cfg).map_err(|e| format!("序列化出口配置失败: {e}"))?;
    atomic_write(&egress_cfg_path, &cfg_bytes, 0o600)?;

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
    let tz = slot
        .timezone
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| node.last_probe.as_ref().and_then(|p| p.timezone.as_deref()))
        .unwrap_or("America/Los_Angeles");
    let internal_proxy = format!("http://{egress_ip}:2080");
    let machine_id_file = root.join("identity").join("machine-id");
    let dmi_dir = root.join("identity").join("dmi");
    let config_dir = root.join("config");
    let key_file = root.join("secrets").join("gateway.key");

    let cpus_str = format!("{:.1}", fp.cpus.clamp(0.5, 8.0));
    let mem_str = format!("{}m", fp.memory_mb.clamp(512, 8192));

    let slot_out = docker_cmd()?
        .args([
            "run",
            "-d",
            "--name",
            &slot_name,
            "--restart",
            "unless-stopped",
            "--network",
            &net_name,
            "--ip",
            &slot_ip,
            "--hostname",
            &fp.hostname,
            "--mac-address",
            &fp.mac_address,
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--cpus",
            &cpus_str,
            "--memory",
            &mem_str,
            "-e",
            &format!("TZ={tz}"),
            "-e",
            &format!("HTTP_PROXY={internal_proxy}"),
            "-e",
            &format!("HTTPS_PROXY={internal_proxy}"),
            "-e",
            &format!("ALL_PROXY={internal_proxy}"),
            "-e",
            &format!("http_proxy={internal_proxy}"),
            "-e",
            &format!("https_proxy={internal_proxy}"),
            "-e",
            &format!("all_proxy={internal_proxy}"),
            "-e",
            "NO_PROXY=localhost,127.0.0.1,::1",
            "-e",
            "no_proxy=localhost,127.0.0.1,::1",
            "-e",
            &format!("CPH_SLOT_USER={}", fp.linux_user),
            "-v",
            &format!("{}:/etc/machine-id:ro", machine_id_file.display()),
            "-v",
            &format!("{}:/var/lib/dbus/machine-id:ro", machine_id_file.display()),
            "-v",
            &format!("{}:/etc/cph-dmi:ro", dmi_dir.display()),
            "-v",
            &format!("{}:/run/cph-secret/gateway.key:ro", key_file.display()),
            "-v",
            &format!("{}:/config", config_dir.display()),
            SLOT_IMAGE,
        ])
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
    while Instant::now() < deadline {
        if !docker_container_running(&egress_name) || !docker_container_running(&slot_name) {
            let elog = docker_logs_tail(&egress_name, 12);
            let slog = docker_logs_tail(&slot_name, 12);
            stop_hardware_slot_containers(slot);
            return Err(format!(
                "隔离槽容器启动后异常退出。\n[egress] {elog}\n[slot] {slog}"
            ));
        }
        if is_port_listening(gw_port) {
            // Confirm inner magpie healthcheck passes
            let hc = docker_cmd()?
                .args(["exec", &slot_name, "/usr/local/bin/magpie", "healthcheck"])
                .output();
            if hc.map(|o| o.status.success()).unwrap_or(false) {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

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

pub fn inspect_hardware_slots_overview(state: &AppState) -> HardwareSlotsOverview {
    let components = inspect_slot_components(state);
    let host_magpie_installed = magpie_binary_path().is_some();
    let host_magpie_running = is_port_listening(3425);
    let host_providers = read_host_magpie_provider_ids();
    let group_members = read_host_magpie_group_members(DEFAULT_UNIFIED_GROUP_ID);
    let _ = read_magpie_claude_provider_config();

    let node_map: HashMap<&str, &ProxyNode> =
        state.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    // Build same-provider Claude IP usage map across official accounts, local Magpie bindings,
    // and OTHER active hardware slots (excluding a slot's own source_magpie_dir_hash!).
    let mut claude_node_users: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut claude_ip_users: HashMap<String, Vec<(String, String)>> = HashMap::new();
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
                .push((key, label));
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
        let egress_running =
            components.docker_running && docker_container_running(&egress_container_name(&s.alias));
        let slot_running =
            components.docker_running && docker_container_running(&slot_container_name(&s.alias));
        let network_internal_verified =
            components.docker_running && docker_network_is_internal(&slot_network_name(&s.alias));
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
        let mut shared_with_other_providers = Vec::new();
        if s.enabled {
            if let Some(ref nid) = s.node_id {
                if let Some(list) = claude_node_users.get(nid) {
                    for (k, lbl) in list {
                        if k != &self_key
                            && source_mb_key.as_deref() != Some(k.as_str())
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
                                && !ip_conflict_with.contains(lbl)
                            {
                                ip_conflict_with.push(format!("{lbl} (同出口 IP {ip})"));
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

/// Spawn macOS Terminal attached to `docker exec -it cph-slot-<alias> magpie accounts add claude`
/// so the user can copy the OAuth URL into the slot's isolated Chrome or AdsPower and paste back the code.
pub fn launch_hardware_slot_signin_terminal(
    slot: &HardwareSlot,
    node_name: &str,
) -> Result<ActionFeedback, String> {
    let slot_name = slot_container_name(&slot.alias);
    if !docker_container_running(&slot_name) {
        return Err(format!("硬件隔离槽「{}」未在运行，请先启用启动该槽。", slot.name));
    }
    let docker_bin = find_docker_cli()
        .ok_or_else(|| "未找到 Docker CLI".to_string())?
        .to_string_lossy()
        .to_string();

    let host_magpie_bin = magpie_binary_path()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
export PATH="{SLOT_ENV_PATH}"
clear
printf '================================================================\n'
printf '  Claude Proxy Hub · 硬件隔离槽安全登录\n'
printf '  槽位：%s (%s)  |  绑定节点：%s\n' '{}' '{}' '{}'
printf '  隔离模式：Docker --internal 无默认网关 · 独立 machine-id/MAC/hostname\n'
printf '================================================================\n\n'
printf '操作指引：\n'
printf '  1. 下方命令会打印一条官方 OAuth 链接（绝不会弹你日常浏览器）；\n'
printf '  2. 回到 Claude Proxy Hub 点该槽的「隔离浏览器」（或复制到 AdsPower 对应住宅 IP）打开链接完成授权；\n'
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
    verify_firewall_ready_for_launch()?;
    let (port, pid, cfg_path) = singbox.spawn_inspector_proxy(node)?;

    let chrome_candidates = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    ];
    let Some(app_bin) = chrome_candidates.iter().find(|p| Path::new(p).is_file()) else {
        crate::singbox::terminate_inspector_process(pid, &cfg_path);
        return Err(
            "未检测到 Chrome / Chromium / Brave，请先在「环境引导」安装 Chrome，或将登录链接复制到 AdsPower 指纹浏览器打开。"
                .to_string(),
        );
    };

    let profile_dir = slot_dir(&slot.id).join("chrome-profile");
    if let Err(e) = seed_hardened_chrome_profile(&profile_dir) {
        crate::singbox::terminate_inspector_process(pid, &cfg_path);
        return Err(e);
    }

    let tz = slot
        .timezone
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| node.last_probe.as_ref().and_then(|p| p.timezone.as_deref()))
        .unwrap_or("America/Los_Angeles");
    let home = home_dir().to_string_lossy().to_string();
    let user = std::env::var("USER").unwrap_or_else(|_| "user".to_string());
    let tmpdir = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".to_string());

    let mut cmd = Command::new(app_bin);
    cmd.env_clear()
        .env("HOME", &home)
        .env("USER", &user)
        .env("TMPDIR", &tmpdir)
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("TZ", tz)
        .env("LANG", "en_US.UTF-8")
        .env("LC_ALL", "en_US.UTF-8")
        .env("LANGUAGE", "en_US")
        .args([
            "-AppleLanguages",
            "(en-US)",
            "-AppleLocale",
            "en_US",
            &format!("--user-data-dir={}", profile_dir.to_string_lossy()),
            "--lang=en-US",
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
    if !docker_container_running(&slot_name) {
        return Err(format!("硬件隔离槽「{}」未在运行，无法实测。", slot.name));
    }

    let exec_slot = |sh_script: &str| -> Result<(bool, String), String> {
        let out = docker_cmd()?
            .args(["exec", &slot_name, "/bin/bash", "-c", sh_script])
            .output()
            .map_err(|e| format!("在槽内执行检测命令失败: {e}"))?;
        Ok((
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
        ))
    };

    // 1. Direct egress MUST fail (`--noproxy '*'`) + no default route
    let (direct_blocked, _) = exec_slot(
        "! ip route | grep -q '^default ' && ! curl -sS --noproxy '*' --max-time 4 https://api.ipify.org >/dev/null 2>&1",
    )?;

    // 2. Proxied egress IP via `egress-<alias>`
    let (ip_ok, ip_out) = exec_slot(
        "curl -sS --max-time 12 https://api.ipify.org 2>/dev/null | tr -d '\\r\\n'",
    )?;
    let proxied_exit_ip = if ip_ok && !ip_out.is_empty() && ip_out.len() <= 64 {
        Some(ip_out)
    } else {
        None
    };

    // 3. Telemetry canary MUST fail (egress sing-box rejects sentry.io & datadog)
    let (telemetry_blocked, _) = exec_slot(
        "! curl -sS --max-time 5 https://sentry.io >/dev/null 2>&1 && ! curl -sS --max-time 5 https://browser-intake-us5-datadoghq.com >/dev/null 2>&1",
    )?;

    // 4. Hardware identity verification inside container
    let (_, mid_out) = exec_slot("cat /etc/machine-id 2>/dev/null | tr -d '\\r\\n'")?;
    let (_, host_out) = exec_slot("hostname 2>/dev/null | tr -d '\\r\\n'")?;
    let (_, mac_out) = exec_slot("cat /sys/class/net/eth0/address 2>/dev/null | tr -d '\\r\\n'")?;
    let (dmi_ok, dmi_vendor) =
        exec_slot("cat /etc/cph-dmi/sys_vendor 2>/dev/null | tr -d '\\r\\n'")?;

    let fp = &slot.fingerprint;
    let machine_id_verified = mid_out.eq_ignore_ascii_case(&fp.machine_id);
    let hostname_verified = host_out == fp.hostname;
    let mac_verified = mac_out.eq_ignore_ascii_case(&fp.mac_address);
    let dmi_verified = dmi_ok && dmi_vendor == fp.sys_vendor;

    // 5. Host loopback gateway reachability + inner magpie healthcheck + end-to-end key auth check
    let (hc_ok, _) = exec_slot("/usr/local/bin/magpie healthcheck >/dev/null 2>&1")?;
    let host_auth_ok = if let Some(gw_port) = slot.gateway_port {
        if is_port_listening(gw_port) && !slot.gateway_key.trim().is_empty() {
            match reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(4))
                .build()
            {
                Ok(client) => client
                    .get(format!("http://127.0.0.1:{gw_port}/v1/models"))
                    .header("Authorization", format!("Bearer {}", slot.gateway_key.trim()))
                    .send()
                    .await
                    .map(|r| r.status().is_success())
                    .unwrap_or(false),
                Err(_) => false,
            }
        } else {
            false
        }
    } else {
        false
    };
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

        // With Clash detour enabled, jump outbound must target host.docker.internal
        node.detour_enabled = true;
        node.detour_port = 7897;
        let cfg_detour = build_slot_egress_singbox_config(&node, "172.30.21.3").unwrap();
        assert!(verify_slot_egress_fail_closed(&cfg_detour, "172.30.21.3"));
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
    }
}
