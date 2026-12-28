use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

// ============================================================================
// POSIX / macOS libSystem & libproc FFI (zero external crates, ABI-stable XNU)
// ============================================================================

#[cfg(target_os = "macos")]
mod macos_ffi {
    use std::ffi::c_void;

    pub const CTL_KERN: i32 = 1;
    pub const KERN_PROCARGS2: i32 = 49;

    pub const PROC_PIDLISTFDS: i32 = 1;
    pub const PROC_PIDTBSDINFO: i32 = 3;
    pub const PROC_PIDFDSOCKETINFO: i32 = 3;
    pub const PROX_FDTYPE_SOCKET: u32 = 2;

    pub const SOCKINFO_TCP: i32 = 2;
    pub const AF_INET: i32 = 2;
    pub const AF_INET6: i32 = 30;
    pub const TSI_S_LISTEN: i32 = 1;

    pub const SOCK_STREAM: i32 = 1;
    pub const SOL_SOCKET: i32 = 0xffff;
    pub const SO_ERROR: i32 = 0x1007;
    pub const F_GETFL: i32 = 3;
    pub const F_SETFL: i32 = 4;
    pub const O_NONBLOCK: i32 = 0x0004;
    pub const POLLOUT: i16 = 0x0004;
    pub const EINPROGRESS: i32 = 36;
    pub const ECONNREFUSED: i32 = 61;
    pub const IFF_UP: u32 = 0x1;
    pub const IFF_LOOPBACK: u32 = 0x8;
    pub const IFF_POINTOPOINT: u32 = 0x10;
    pub const IFF_RUNNING: u32 = 0x40;

    // Exact XNU offsets verified against MacOSX.sdk <sys/proc_info.h>
    pub const SIZEOF_PROC_BSDINFO: usize = 136;
    pub const OFFSET_PBI_START_TVSEC: usize = 120;

    pub const SIZEOF_SOCKET_FDINFO: usize = 792;
    pub const OFFSET_SOI_FAMILY: usize = 184;
    pub const OFFSET_SOI_KIND: usize = 256;
    pub const OFFSET_TCP_LPORT: usize = 268;
    pub const OFFSET_TCP_STATE: usize = 344;

    pub const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct ProcFdInfo {
        pub proc_fd: i32,
        pub proc_fdtype: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SockAddrIn {
        pub sin_len: u8,
        pub sin_family: u8,
        pub sin_port: u16,
        pub sin_addr: u32,
        pub sin_zero: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct PollFd {
        pub fd: i32,
        pub events: i16,
        pub revents: i16,
    }

    #[repr(C)]
    pub struct IfAddrs {
        pub ifa_next: *mut IfAddrs,
        pub ifa_name: *mut std::ffi::c_char,
        pub ifa_flags: u32,
        pub ifa_addr: *mut c_void,
        pub ifa_netmask: *mut c_void,
        pub ifa_dstaddr: *mut c_void,
        pub ifa_data: *mut c_void,
    }

    extern "C" {
        pub fn getuid() -> u32;
        pub fn kill(pid: i32, sig: i32) -> i32;
        pub fn getifaddrs(ifap: *mut *mut IfAddrs) -> i32;
        pub fn freeifaddrs(ifa: *mut IfAddrs);
        pub fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        pub fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        pub fn bind(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
        pub fn connect(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
        pub fn poll(fds: *mut PollFd, nfds: u32, timeout: i32) -> i32;
        pub fn getsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *mut c_void,
            optlen: *mut u32,
        ) -> i32;
        pub fn close(fd: i32) -> i32;
        pub fn sysctl(
            name: *mut i32,
            namelen: u32,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> i32;
        pub fn sysctlbyname(
            name: *const std::ffi::c_char,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> i32;
        pub fn proc_listallpids(buffer: *mut c_void, buffersize: i32) -> i32;
        pub fn proc_pidinfo(
            pid: i32,
            flavor: i32,
            arg: u64,
            buffer: *mut c_void,
            buffersize: i32,
        ) -> i32;
        pub fn proc_pidfdinfo(
            pid: i32,
            fd: i32,
            flavor: i32,
            buffer: *mut c_void,
            buffersize: i32,
        ) -> i32;
        pub fn proc_pidpath(pid: i32, buffer: *mut c_void, buffersize: u32) -> i32;
    }
}

pub const SIGTERM: i32 = 15;
pub const SIGKILL: i32 = 9;

// ============================================================================
// Process-lifetime immutable values (0ns on every call after first)
// ============================================================================

pub fn current_uid() -> u32 {
    #[cfg(target_os = "macos")]
    {
        static UID: OnceLock<u32> = OnceLock::new();
        *UID.get_or_init(|| unsafe { macos_ffi::getuid() })
    }
    #[cfg(not(target_os = "macos"))]
    {
        static UID: OnceLock<u32> = OnceLock::new();
        *UID.get_or_init(|| {
            Command::new("id")
                .arg("-u")
                .output()
                .ok()
                .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u32>().ok())
                .unwrap_or(501)
        })
    }
}

pub fn current_uid_str() -> &'static str {
    static UID_STR: OnceLock<String> = OnceLock::new();
    UID_STR.get_or_init(|| current_uid().to_string()).as_str()
}

/// Real host CPU architecture (`"aarch64"` on Apple Silicon even when this binary runs under
/// Rosetta 2 translation as `x86_64`, `"x86_64"` on Intel Macs).
pub fn host_cpu_arch() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        static HOST_ARCH: OnceLock<&'static str> = OnceLock::new();
        *HOST_ARCH.get_or_init(|| {
            if std::env::consts::ARCH == "aarch64" {
                return "aarch64";
            }
            let mut arm64: i32 = 0;
            let mut len = std::mem::size_of::<i32>();
            let rc = unsafe {
                macos_ffi::sysctlbyname(
                    b"hw.optional.arm64\0".as_ptr() as *const std::ffi::c_char,
                    (&mut arm64 as *mut i32).cast(),
                    &mut len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if rc == 0 && arm64 == 1 {
                "aarch64"
            } else {
                std::env::consts::ARCH
            }
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        std::env::consts::ARCH
    }
}

pub fn macos_product_version() -> &'static str {
    static VER: OnceLock<String> = OnceLock::new();
    VER.get_or_init(|| {
        Command::new("/usr/bin/sw_vers")
            .arg("-productVersion")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    })
    .as_str()
}

// ============================================================================
// File Stamp (mtime + len) — cheap stat()-based invalidation key
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileStamp {
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
    pub len: u64,
}

pub fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    let dur = modified.duration_since(UNIX_EPOCH).unwrap_or_default();
    Some(FileStamp {
        mtime_secs: dur.as_secs(),
        mtime_nanos: dur.subsec_nanos(),
        len: meta.len(),
    })
}

// ============================================================================
// Native POSIX process control & inspection
// ============================================================================

pub fn pid_exists(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        let rc = unsafe { macos_ffi::kill(pid as i32, 0) };
        if rc == 0 {
            return true;
        }
        // EPERM (1) means the process exists, owned by another user.
        std::io::Error::last_os_error().raw_os_error() == Some(1)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Command::new("/bin/kill")
            .args(["-0", &pid.to_string()])
            .status()
            .is_ok_and(|s| s.success())
    }
}

pub fn send_signal(pid: u32, sig: i32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        unsafe { macos_ffi::kill(pid as i32, sig) == 0 }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let arg = match sig {
            SIGTERM => "-TERM",
            SIGKILL => "-KILL",
            _ => "-TERM",
        };
        Command::new("/bin/kill")
            .args([arg, &pid.to_string()])
            .status()
            .is_ok_and(|s| s.success())
    }
}

/// Wait for all `pids` to exit using fast adaptive polling via `kill(pid, 0)`.
/// Returns the subset of PIDs still alive when `max_wait` expires.
pub fn wait_pids_exit(pids: &[u32], max_wait: Duration) -> Vec<u32> {
    let mut alive: Vec<u32> = pids.iter().copied().filter(|p| pid_exists(*p)).collect();
    if alive.is_empty() {
        return alive;
    }
    let deadline = Instant::now() + max_wait;
    let mut delay_ms = 10u64;
    while !alive.is_empty() && Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(Duration::from_millis(delay_ms).min(rem));
        alive.retain(|p| pid_exists(*p));
        delay_ms = (delay_ms * 2).min(45);
    }
    alive
}

/// Gracefully terminate PIDs with SIGTERM, fast-wait up to `grace`, then SIGKILL any survivors.
pub fn terminate_pids_gracefully(pids: &[u32], grace: Duration) -> usize {
    if pids.is_empty() {
        return 0;
    }
    let mut signaled = 0usize;
    for &pid in pids {
        if send_signal(pid, SIGTERM) {
            signaled += 1;
        }
    }
    let survivors = wait_pids_exit(pids, grace);
    for pid in survivors {
        let _ = send_signal(pid, SIGKILL);
    }
    invalidate_process_cache();
    invalidate_port_cache();
    signaled
}

/// Executable path of `pid` (the current path, also after the file was renamed).
pub fn pid_exe_path(pid: u32) -> Option<std::path::PathBuf> {
    #[cfg(target_os = "macos")]
    {
        native_pid_path(pid).map(std::path::PathBuf::from)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
        None
    }
}

/// Native macOS process start timestamp in Unix seconds (~5µs vs 15-30ms `ps -o etime=`).
pub fn pid_start_epoch_secs(pid: u32) -> Option<u64> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        let mut buf = [0u8; macos_ffi::SIZEOF_PROC_BSDINFO];
        let ret = unsafe {
            macos_ffi::proc_pidinfo(
                pid as i32,
                macos_ffi::PROC_PIDTBSDINFO,
                0,
                buf.as_mut_ptr() as *mut _,
                buf.len() as i32,
            )
        };
        if ret as usize >= macos_ffi::OFFSET_PBI_START_TVSEC + 8 {
            let secs = u64::from_ne_bytes(
                buf[macos_ffi::OFFSET_PBI_START_TVSEC..macos_ffi::OFFSET_PBI_START_TVSEC + 8]
                    .try_into()
                    .ok()?,
            );
            if secs > 0 {
                return Some(secs);
            }
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
        None
    }
}

#[cfg(target_os = "macos")]
fn parse_kern_procargs2(buf: &[u8]) -> Option<String> {
    if buf.len() <= 4 {
        return None;
    }
    let argc = i32::from_ne_bytes(buf[0..4].try_into().ok()?);
    if argc <= 0 || argc > 65536 {
        return None;
    }
    // Layout: [argc: i32][exec_path\0][\0 padding...][argv[0]\0][argv[1]\0]...
    let mut pos = 4usize;
    while pos < buf.len() && buf[pos] != 0 {
        pos += 1;
    }
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }
    if pos >= buf.len() {
        // Fallback to exec_path if argv section is empty
        let end = buf[4..].iter().position(|&b| b == 0).unwrap_or(buf.len() - 4);
        let s = String::from_utf8_lossy(&buf[4..4 + end]).trim().to_string();
        return if s.is_empty() { None } else { Some(s) };
    }
    let mut out = String::new();
    let mut collected = 0i32;
    while collected < argc && pos < buf.len() {
        let start = pos;
        while pos < buf.len() && buf[pos] != 0 {
            pos += 1;
        }
        if collected > 0 {
            out.push(' ');
        }
        out.push_str(&String::from_utf8_lossy(&buf[start..pos]));
        collected += 1;
        pos += 1; // skip trailing NUL
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        None
    } else if trimmed.len() == out.len() {
        Some(out)
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(target_os = "macos")]
fn native_pid_cmdline_into(pid: u32, buf: &mut Vec<u8>) -> Option<String> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    let mut mib = [macos_ffi::CTL_KERN, macos_ffi::KERN_PROCARGS2, pid as i32];
    if buf.len() < 16384 {
        buf.resize(16384, 0);
    }
    let mut len = buf.len();
    let rc = unsafe {
        macos_ffi::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr() as *mut _,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && len > 4 {
        return parse_kern_procargs2(&buf[..len]);
    }
    // Retry once with larger buffer if ENOMEM (12)
    if std::io::Error::last_os_error().raw_os_error() == Some(12) {
        let mut needed: usize = 0;
        if unsafe {
            macos_ffi::sysctl(
                mib.as_mut_ptr(),
                3,
                std::ptr::null_mut(),
                &mut needed,
                std::ptr::null_mut(),
                0,
            )
        } == 0
            && needed > 4
            && needed <= 2 * 1024 * 1024
        {
            buf.resize(needed, 0);
            let mut len2 = needed;
            if unsafe {
                macos_ffi::sysctl(
                    mib.as_mut_ptr(),
                    3,
                    buf.as_mut_ptr() as *mut _,
                    &mut len2,
                    std::ptr::null_mut(),
                    0,
                )
            } == 0
                && len2 > 4
            {
                return parse_kern_procargs2(&buf[..len2]);
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn native_pid_path(pid: u32) -> Option<String> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    let mut buf = [0u8; macos_ffi::PROC_PIDPATHINFO_MAXSIZE];
    let ret = unsafe {
        macos_ffi::proc_pidpath(pid as i32, buf.as_mut_ptr() as *mut _, buf.len() as u32)
    };
    if ret > 0 {
        let len = (ret as usize).min(buf.len());
        let s = String::from_utf8_lossy(&buf[..len]).trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    }
    None
}

/// Fast command line lookup for a single PID (~25µs via `sysctl KERN_PROCARGS2`).
/// Falls back to `proc_pidpath` / `ps` if EPERM (process owned by another user).
pub fn pid_command_line(pid: u32) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let mut buf = Vec::with_capacity(16384);
        if let Some(cmd) = native_pid_cmdline_into(pid, &mut buf) {
            return Some(cmd);
        }
        if !pid_exists(pid) {
            return None;
        }
        if let Some(p) = native_pid_path(pid) {
            return Some(p);
        }
    }
    let out = Command::new("/bin/ps")
        .args(["-ww", "-p", &pid.to_string(), "-o", "command="])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

#[cfg(target_os = "macos")]
fn list_all_pids_native() -> Vec<u32> {
    let estimated = unsafe { macos_ffi::proc_listallpids(std::ptr::null_mut(), 0) };
    let cap = if estimated > 0 {
        (estimated as usize) * 2 + 64
    } else {
        2048
    };
    let mut raw: Vec<i32> = vec![0; cap];
    let got = unsafe {
        macos_ffi::proc_listallpids(
            raw.as_mut_ptr() as *mut _,
            (raw.len() * std::mem::size_of::<i32>()) as i32,
        )
    };
    if got <= 0 {
        return Vec::new();
    }
    raw.truncate((got as usize).min(raw.len()));
    raw.into_iter().filter(|&p| p > 0).map(|p| p as u32).collect()
}

/// Enumerate all user-accessible processes' `(pid, command_line)` natively (~10-12ms cold, 0 forks).
pub fn process_snapshot_fresh() -> Vec<(u32, String)> {
    #[cfg(target_os = "macos")]
    {
        let pids = list_all_pids_native();
        if !pids.is_empty() {
            let mut out = Vec::with_capacity(pids.len());
            let mut buf = vec![0u8; 32768];
            for pid in pids {
                if let Some(cmd) = native_pid_cmdline_into(pid, &mut buf) {
                    out.push((pid, cmd));
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    // Portable fallback
    let Ok(o) = Command::new("/bin/ps")
        .args(["-axww", "-o", "pid=,command="])
        .output()
    else {
        return Vec::new();
    };
    if !o.status.success() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(&o.stdout).lines() {
        let t = line.trim();
        let Some((pid_s, cmd)) = t.split_once(char::is_whitespace) else {
            continue;
        };
        if let Ok(pid) = pid_s.parse::<u32>() {
            out.push((pid, cmd.trim().to_string()));
        }
    }
    out
}

const PROCESS_CACHE_TTL: Duration = Duration::from_millis(1200);

struct ProcessCache {
    fetched_at: Instant,
    entries: Arc<Vec<(u32, String)>>,
}

static PROCESS_CACHE: OnceLock<Mutex<Option<ProcessCache>>> = OnceLock::new();

pub fn invalidate_process_cache() {
    if let Some(m) = PROCESS_CACHE.get() {
        if let Ok(mut g) = m.lock() {
            *g = None;
        }
    }
}

/// Shared short-TTL process snapshot (1.2s TTL, invalidated on spawn/kill).
/// Eliminates dozens of redundant `pgrep`/`ps` forks within the same poll cycle.
pub fn process_snapshot() -> Arc<Vec<(u32, String)>> {
    let lock = PROCESS_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(g) = lock.lock() {
        if let Some(ref c) = *g {
            if c.fetched_at.elapsed() < PROCESS_CACHE_TTL {
                return Arc::clone(&c.entries);
            }
        }
    }
    let fresh = Arc::new(process_snapshot_fresh());
    if let Ok(mut g) = lock.lock() {
        *g = Some(ProcessCache {
            fetched_at: Instant::now(),
            entries: Arc::clone(&fresh),
        });
    }
    fresh
}

/// Exact process basename check (equivalent to `pgrep -x <name>`, using shared snapshot).
/// Uses `pid_exe_path()` first so macOS `.app` paths containing spaces (e.g.
/// `/Applications/Clash Verge.app/Contents/MacOS/clash-verge`) are matched accurately.
pub fn has_exact_process_name(name: &str) -> bool {
    let snap = process_snapshot();
    snap.iter().any(|(pid, cmd)| {
        if let Some(exe_path) = pid_exe_path(*pid) {
            if exe_path.file_name().and_then(|s| s.to_str()) == Some(name) {
                return true;
            }
        }
        // Fallback for non-macOS or short-lived processes where pid_exe_path failed:
        // also check `.../Contents/MacOS/<name>` before falling back to whitespace split.
        if let Some((_, tail)) = cmd.split_once("/Contents/MacOS/") {
            let app_bin = tail.split_whitespace().next().unwrap_or("");
            if app_bin == name {
                return true;
            }
        }
        let exe = cmd.split_whitespace().next().unwrap_or("");
        let base = exe.rsplit('/').next().unwrap_or(exe);
        base == name
    })
}

// ============================================================================
// Native macOS listening TCP port owners (libproc — replaces full-system lsof)
// ============================================================================

#[cfg(target_os = "macos")]
fn native_listening_tcp_port_owners() -> Option<HashMap<u16, HashSet<u32>>> {
    let pids = list_all_pids_native();
    if pids.is_empty() {
        return None;
    }
    let mut map: HashMap<u16, HashSet<u32>> = HashMap::new();
    let mut fd_buf: Vec<macos_ffi::ProcFdInfo> = Vec::with_capacity(256);
    let mut sock_buf = [0u8; macos_ffi::SIZEOF_SOCKET_FDINFO];
    let fd_elem_size = std::mem::size_of::<macos_ffi::ProcFdInfo>();
    let mut saw_socket_fd = false;
    let mut matched_socket_abi = false;

    for pid in pids {
        let needed = unsafe {
            macos_ffi::proc_pidinfo(
                pid as i32,
                macos_ffi::PROC_PIDLISTFDS,
                0,
                std::ptr::null_mut(),
                0,
            )
        };
        if needed <= 0 {
            continue;
        }
        let count_cap = (needed as usize / fd_elem_size) + 16;
        if fd_buf.len() < count_cap {
            fd_buf.resize(count_cap, macos_ffi::ProcFdInfo::default());
        }
        let got = unsafe {
            macos_ffi::proc_pidinfo(
                pid as i32,
                macos_ffi::PROC_PIDLISTFDS,
                0,
                fd_buf.as_mut_ptr() as *mut _,
                (fd_buf.len() * fd_elem_size) as i32,
            )
        };
        if got <= 0 {
            continue;
        }
        let nfds = (got as usize) / fd_elem_size;
        for fd in &fd_buf[..nfds] {
            if fd.proc_fdtype != macos_ffi::PROX_FDTYPE_SOCKET {
                continue;
            }
            saw_socket_fd = true;
            let sret = unsafe {
                macos_ffi::proc_pidfdinfo(
                    pid as i32,
                    fd.proc_fd,
                    macos_ffi::PROC_PIDFDSOCKETINFO,
                    sock_buf.as_mut_ptr() as *mut _,
                    sock_buf.len() as i32,
                )
            };
            if sret as usize != sock_buf.len() {
                continue;
            }
            matched_socket_abi = true;
            let soi_kind = i32::from_ne_bytes(
                sock_buf[macos_ffi::OFFSET_SOI_KIND..macos_ffi::OFFSET_SOI_KIND + 4]
                    .try_into()
                    .unwrap(),
            );
            if soi_kind != macos_ffi::SOCKINFO_TCP {
                continue;
            }
            let soi_family = i32::from_ne_bytes(
                sock_buf[macos_ffi::OFFSET_SOI_FAMILY..macos_ffi::OFFSET_SOI_FAMILY + 4]
                    .try_into()
                    .unwrap(),
            );
            if soi_family != macos_ffi::AF_INET && soi_family != macos_ffi::AF_INET6 {
                continue;
            }
            let tcp_state = i32::from_ne_bytes(
                sock_buf[macos_ffi::OFFSET_TCP_STATE..macos_ffi::OFFSET_TCP_STATE + 4]
                    .try_into()
                    .unwrap(),
            );
            if tcp_state != macos_ffi::TSI_S_LISTEN {
                continue;
            }
            let raw_lport = i32::from_ne_bytes(
                sock_buf[macos_ffi::OFFSET_TCP_LPORT..macos_ffi::OFFSET_TCP_LPORT + 4]
                    .try_into()
                    .unwrap(),
            );
            let port = u16::from_be((raw_lport as u32 & 0xFFFF) as u16);
            if port > 0 {
                map.entry(port).or_default().insert(pid);
            }
        }
    }
    // If socket FDs were enumerated across PIDs yet none returned the expected struct size,
    // signal ABI mismatch (`None`) so callers fall back to `/usr/sbin/lsof`.
    if saw_socket_fd && !matched_socket_abi {
        return None;
    }
    Some(map)
}

const PORT_CACHE_TTL: Duration = Duration::from_millis(1200);

struct PortCache {
    fetched_at: Instant,
    owners: Arc<HashMap<u16, HashSet<u32>>>,
}

static PORT_CACHE: OnceLock<Mutex<Option<PortCache>>> = OnceLock::new();

pub fn invalidate_port_cache() {
    if let Some(m) = PORT_CACHE.get() {
        if let Ok(mut g) = m.lock() {
            *g = None;
        }
    }
}

/// Fast native listening TCP port -> owning PIDs map (~6-8ms cold via libproc, <1µs cached).
/// When `force_fresh` is true, bypasses cache and updates it with the fresh scan.
pub fn listening_tcp_port_owners(force_fresh: bool) -> Option<Arc<HashMap<u16, HashSet<u32>>>> {
    let lock = PORT_CACHE.get_or_init(|| Mutex::new(None));
    if !force_fresh {
        if let Ok(g) = lock.lock() {
            if let Some(ref c) = *g {
                if c.fetched_at.elapsed() < PORT_CACHE_TTL {
                    return Some(Arc::clone(&c.owners));
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    let fresh = native_listening_tcp_port_owners();
    #[cfg(not(target_os = "macos"))]
    let fresh: Option<HashMap<u16, HashSet<u32>>> = None;

    if let Some(map) = fresh {
        let arc = Arc::new(map);
        if let Ok(mut g) = lock.lock() {
            *g = Some(PortCache {
                fetched_at: Instant::now(),
                owners: Arc::clone(&arc),
            });
        }
        return Some(arc);
    }
    None
}

/// Check in ~30µs via macOS `libproc` whether a SINGLE known `pid` currently has a TCP socket
/// in LISTEN state on `target_port` (zero TCP connect, zero EOF log spam, 100% real-time).
#[cfg(target_os = "macos")]
pub fn pid_listens_on_tcp_port(pid: u32, target_port: u16) -> bool {
    if pid == 0 || pid > i32::MAX as u32 || target_port == 0 {
        return false;
    }
    let fd_elem_size = std::mem::size_of::<macos_ffi::ProcFdInfo>();
    let needed = unsafe {
        macos_ffi::proc_pidinfo(
            pid as i32,
            macos_ffi::PROC_PIDLISTFDS,
            0,
            std::ptr::null_mut(),
            0,
        )
    };
    if needed <= 0 {
        return false;
    }
    let count_cap = (needed as usize / fd_elem_size) + 8;
    let mut fd_buf = vec![macos_ffi::ProcFdInfo::default(); count_cap];
    let got = unsafe {
        macos_ffi::proc_pidinfo(
            pid as i32,
            macos_ffi::PROC_PIDLISTFDS,
            0,
            fd_buf.as_mut_ptr() as *mut _,
            (fd_buf.len() * fd_elem_size) as i32,
        )
    };
    if got <= 0 {
        return false;
    }
    let nfds = (got as usize) / fd_elem_size;
    let mut sock_buf = [0u8; macos_ffi::SIZEOF_SOCKET_FDINFO];
    for fd in &fd_buf[..nfds] {
        if fd.proc_fdtype != macos_ffi::PROX_FDTYPE_SOCKET {
            continue;
        }
        let sret = unsafe {
            macos_ffi::proc_pidfdinfo(
                pid as i32,
                fd.proc_fd,
                macos_ffi::PROC_PIDFDSOCKETINFO,
                sock_buf.as_mut_ptr() as *mut _,
                sock_buf.len() as i32,
            )
        };
        if sret as usize != sock_buf.len() {
            continue;
        }
        let soi_kind = i32::from_ne_bytes(
            sock_buf[macos_ffi::OFFSET_SOI_KIND..macos_ffi::OFFSET_SOI_KIND + 4]
                .try_into()
                .unwrap(),
        );
        if soi_kind != macos_ffi::SOCKINFO_TCP {
            continue;
        }
        let soi_family = i32::from_ne_bytes(
            sock_buf[macos_ffi::OFFSET_SOI_FAMILY..macos_ffi::OFFSET_SOI_FAMILY + 4]
                .try_into()
                .unwrap(),
        );
        if soi_family != macos_ffi::AF_INET && soi_family != macos_ffi::AF_INET6 {
            continue;
        }
        let tcp_state = i32::from_ne_bytes(
            sock_buf[macos_ffi::OFFSET_TCP_STATE..macos_ffi::OFFSET_TCP_STATE + 4]
                .try_into()
                .unwrap(),
        );
        if tcp_state != macos_ffi::TSI_S_LISTEN {
            continue;
        }
        let raw_lport = i32::from_ne_bytes(
            sock_buf[macos_ffi::OFFSET_TCP_LPORT..macos_ffi::OFFSET_TCP_LPORT + 4]
                .try_into()
                .unwrap(),
        );
        let port = u16::from_be((raw_lport as u32 & 0xFFFF) as u16);
        if port == target_port {
            return true;
        }
    }
    false
}

#[cfg(not(target_os = "macos"))]
pub fn pid_listens_on_tcp_port(_pid: u32, _target_port: u16) -> bool {
    false
}

/// Check if a port is listening on localhost WITHOUT opening a TCP connection when it's
/// already known to belong to a user-owned listening socket in `libproc` (verified real-time
/// in ~30µs via `pid_listens_on_tcp_port` so closed sockets are never reported stale!).
/// Falls back to a fast 50ms loopback TCP connect (covering root-owned listeners like Mihomo service).
pub fn is_localhost_port_listening_fast(port: u16) -> bool {
    if let Some(owners) = listening_tcp_port_owners(false) {
        if let Some(pids) = owners.get(&port) {
            if pids.iter().any(|&pid| pid_listens_on_tcp_port(pid, port)) {
                return true;
            }
            if !pids.is_empty() {
                invalidate_port_cache();
            }
        }
    }
    let v4 = SocketAddr::from(([127, 0, 0, 1], port));
    if TcpStream::connect_timeout(&v4, Duration::from_millis(50)).is_ok() {
        return true;
    }
    let v6 = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port));
    TcpStream::connect_timeout(&v6, Duration::from_millis(30)).is_ok()
}

// ============================================================================
// Pure-Rust HTTP/1.1 over Unix Domain Socket & TCP (replaces curl & docker CLI)
// ============================================================================

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "incomplete HTTP response headers".to_string())?;
    let header_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = header_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| "missing HTTP status line".to_string())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid HTTP status line: {status_line}"))?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_lower = k.trim();
            let v_trim = v.trim();
            if k_lower.eq_ignore_ascii_case("transfer-encoding")
                && v_trim.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k_lower.eq_ignore_ascii_case("content-length") {
                content_length = v_trim.parse::<usize>().ok();
            }
        }
    }

    let body_raw = &raw[header_end + 4..];
    if is_chunked {
        let mut decoded = Vec::with_capacity(body_raw.len());
        let mut pos = 0usize;
        while pos < body_raw.len() {
            let Some(rel_crlf) = body_raw[pos..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let size_line = String::from_utf8_lossy(&body_raw[pos..pos + rel_crlf]);
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
                break;
            };
            pos += rel_crlf + 2;
            if chunk_len == 0 {
                break;
            }
            if pos + chunk_len > body_raw.len() {
                decoded.extend_from_slice(&body_raw[pos..]);
                break;
            }
            decoded.extend_from_slice(&body_raw[pos..pos + chunk_len]);
            pos += chunk_len;
            if body_raw[pos..].starts_with(b"\r\n") {
                pos += 2;
            }
        }
        return Ok((status, decoded));
    }

    if let Some(cl) = content_length {
        let take = cl.min(body_raw.len());
        return Ok((status, body_raw[..take].to_vec()));
    }
    Ok((status, body_raw.to_vec()))
}

fn build_http_request_bytes(
    method: &str,
    path: &str,
    host: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Vec<u8> {
    let mut req = Vec::with_capacity(256 + body.map_or(0, |b| b.len()));
    let _ = write!(
        req,
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
    );
    for (k, v) in headers {
        let _ = write!(req, "{k}: {v}\r\n");
    }
    if let Some(b) = body {
        let _ = write!(req, "Content-Length: {}\r\n", b.len());
    }
    req.extend_from_slice(b"\r\n");
    if let Some(b) = body {
        req.extend_from_slice(b);
    }
    req
}

pub fn http_unix_request(
    sock_path: &Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("unix connect {}: {e}", sock_path.display()))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = build_http_request_bytes(method, path, "localhost", headers, body);
    stream
        .write_all(&req)
        .map_err(|e| format!("unix write: {e}"))?;
    let mut raw = Vec::with_capacity(4096);
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("unix read: {e}"))?;
    parse_http_response(&raw)
}

pub fn http_tcp_request(
    host_port: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    let addrs: Vec<SocketAddr> = host_port
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host_port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no address for {host_port}"));
    }
    let mut last_err = None;
    let mut stream_opt = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                stream_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut stream = stream_opt.ok_or_else(|| {
        format!(
            "tcp connect: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unreachable".to_string())
        )
    })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = build_http_request_bytes(method, path, host_port, headers, body);
    stream
        .write_all(&req)
        .map_err(|e| format!("tcp write: {e}"))?;
    let mut raw = Vec::with_capacity(4096);
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("tcp read: {e}"))?;
    parse_http_response(&raw)
}

// ============================================================================
// Short-TTL & mtime-gated OS utility caches (scutil, launchctl, keychain, sysext)
// ============================================================================

const SCUTIL_TTL: Duration = Duration::from_millis(2000);
static SCUTIL_CACHE: OnceLock<Mutex<Option<(Instant, Arc<String>)>>> = OnceLock::new();

pub fn invalidate_scutil_cache() {
    if let Some(m) = SCUTIL_CACHE.get() {
        if let Ok(mut g) = m.lock() {
            *g = None;
        }
    }
}

pub fn scutil_proxy_output() -> Option<Arc<String>> {
    let lock = SCUTIL_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(g) = lock.lock() {
        if let Some((at, ref text)) = *g {
            if at.elapsed() < SCUTIL_TTL {
                return Some(Arc::clone(text));
            }
        }
    }
    let out = Command::new("/usr/sbin/scutil").arg("--proxy").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let arc = Arc::new(String::from_utf8_lossy(&out.stdout).to_string());
    if let Ok(mut g) = lock.lock() {
        *g = Some((Instant::now(), Arc::clone(&arc)));
    }
    Some(arc)
}

const LAUNCHCTL_TTL: Duration = Duration::from_millis(2500);
static LAUNCHCTL_PRINT_CACHE: OnceLock<Mutex<HashMap<String, (Instant, bool, Option<u32>)>>> =
    OnceLock::new();
static LAUNCHCTL_DISABLED_CACHE: OnceLock<Mutex<Option<(Instant, Arc<String>)>>> = OnceLock::new();

pub fn invalidate_launchctl_cache() {
    if let Some(m) = LAUNCHCTL_PRINT_CACHE.get() {
        if let Ok(mut g) = m.lock() {
            g.clear();
        }
    }
    if let Some(m) = LAUNCHCTL_DISABLED_CACHE.get() {
        if let Ok(mut g) = m.lock() {
            *g = None;
        }
    }
}

/// Single `launchctl print gui/<uid>/<label>` returning `(loaded, Option<pid>)`, cached 2.5s.
pub fn launchctl_service_info(label: &str, force_fresh: bool) -> (bool, Option<u32>) {
    let lock = LAUNCHCTL_PRINT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if !force_fresh {
        if let Ok(g) = lock.lock() {
            if let Some(&(at, loaded, pid)) = g.get(label) {
                if at.elapsed() < LAUNCHCTL_TTL {
                    return (loaded, pid);
                }
            }
        }
    }
    let uid = current_uid_str();
    let target = format!("gui/{uid}/{label}");
    let out = Command::new("/bin/launchctl")
        .args(["print", &target])
        .output()
        .ok();
    let (loaded, pid) = match out {
        Some(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            let mut found_pid = None;
            for line in stdout.lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("pid =") {
                    if let Ok(p) = rest.trim().parse::<u32>() {
                        if p > 0 {
                            found_pid = Some(p);
                            break;
                        }
                    }
                }
            }
            (true, found_pid)
        }
        _ => (false, None),
    };
    if let Ok(mut g) = lock.lock() {
        g.insert(label.to_string(), (Instant::now(), loaded, pid));
    }
    (loaded, pid)
}

pub fn launchctl_print_disabled_output(force_fresh: bool) -> Option<Arc<String>> {
    let lock = LAUNCHCTL_DISABLED_CACHE.get_or_init(|| Mutex::new(None));
    if !force_fresh {
        if let Ok(g) = lock.lock() {
            if let Some((at, ref text)) = *g {
                if at.elapsed() < LAUNCHCTL_TTL {
                    return Some(Arc::clone(text));
                }
            }
        }
    }
    let uid = current_uid_str();
    let out = Command::new("/bin/launchctl")
        .args(["print-disabled", &format!("gui/{uid}")])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let arc = Arc::new(String::from_utf8_lossy(&out.stdout).to_string());
    if let Ok(mut g) = lock.lock() {
        *g = Some((Instant::now(), Arc::clone(&arc)));
    }
    Some(arc)
}

// Keychain existence cache keyed by (service, login.keychain-db FileStamp) + 5s max TTL
const KEYCHAIN_MAX_TTL: Duration = Duration::from_secs(5);
static KEYCHAIN_CACHE: OnceLock<Mutex<HashMap<String, (Instant, Option<FileStamp>, bool)>>> =
    OnceLock::new();

fn login_keychain_db_path() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        crate::storage::home_dir()
            .join("Library")
            .join("Keychains")
            .join("login.keychain-db")
    })
    .clone()
}

pub fn invalidate_keychain_cache() {
    if let Some(m) = KEYCHAIN_CACHE.get() {
        if let Ok(mut g) = m.lock() {
            g.clear();
        }
    }
}

pub fn keychain_generic_password_exists(service: &str) -> bool {
    let db_stamp = file_stamp(&login_keychain_db_path());
    let lock = KEYCHAIN_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(g) = lock.lock() {
        if let Some(&(at, cached_stamp, exists)) = g.get(service) {
            if cached_stamp == db_stamp && at.elapsed() < KEYCHAIN_MAX_TTL {
                return exists;
            }
        }
    }
    let exists = Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", service])
        .output()
        .is_ok_and(|o| o.status.success());
    if let Ok(mut g) = lock.lock() {
        g.insert(service.to_string(), (Instant::now(), db_stamp, exists));
    }
    exists
}

/// Return active local IPv4 addresses on non-loopback, non-point-to-point (non-TUN) interfaces,
/// ordered with physical `en*` interfaces first. Used so the `pf` canary probe binds a local source
/// IP that has a `lo0` host route even when a TUN VPN (e.g. Clash Verge `utun*` 198.18.0.0) owns
/// the IPv4 default routes.
pub fn non_tun_local_ipv4s() -> Vec<(String, Ipv4Addr)> {
    #[cfg(target_os = "macos")]
    {
        let mut head: *mut macos_ffi::IfAddrs = std::ptr::null_mut();
        if unsafe { macos_ffi::getifaddrs(&mut head) } != 0 || head.is_null() {
            return Vec::new();
        }
        let mut out: Vec<(String, Ipv4Addr)> = Vec::new();
        let mut cur = head;
        while !cur.is_null() {
            unsafe {
                let ifa = &*cur;
                let flags = ifa.ifa_flags;
                let up_running = (flags & macos_ffi::IFF_UP) != 0
                    && (flags & macos_ffi::IFF_RUNNING) != 0
                    && (flags & macos_ffi::IFF_LOOPBACK) == 0
                    && (flags & macos_ffi::IFF_POINTOPOINT) == 0;
                if up_running && !ifa.ifa_addr.is_null() && !ifa.ifa_name.is_null() {
                    let sin = &*(ifa.ifa_addr as *const macos_ffi::SockAddrIn);
                    if sin.sin_family as i32 == macos_ffi::AF_INET {
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr));
                        let octets = ip.octets();
                        let is_tun_bench = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
                        if !ip.is_loopback()
                            && !ip.is_link_local()
                            && !ip.is_unspecified()
                            && !is_tun_bench
                        {
                            let name = std::ffi::CStr::from_ptr(ifa.ifa_name)
                                .to_string_lossy()
                                .to_string();
                            if !out.iter().any(|(_, existing)| *existing == ip) {
                                out.push((name, ip));
                            }
                        }
                    }
                }
                cur = ifa.ifa_next;
            }
        }
        unsafe { macos_ffi::freeifaddrs(head) };
        out.sort_by(|(na, _), (nb, _)| {
            let rank = |n: &str| if n.starts_with("en") { 0u8 } else { 1u8 };
            rank(na).cmp(&rank(nb)).then_with(|| na.cmp(nb))
        });
        out
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

/// Bind an IPv4 TCP socket to `local_ip:0` and perform a non-blocking connect to
/// `remote_ip:remote_port` with `timeout`.
/// Returns `Some(true)` ONLY when the kernel reports `ECONNREFUSED`, `Some(false)` when connected
/// or timed out / other error, and `None` when `bind(local_ip:0)` itself failed.
pub fn tcp_connect_bound_ipv4_refused(
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    remote_port: u16,
    timeout: Duration,
) -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        struct FdGuard(i32);
        impl Drop for FdGuard {
            fn drop(&mut self) {
                if self.0 >= 0 {
                    unsafe {
                        macos_ffi::close(self.0);
                    }
                }
            }
        }

        let fd = unsafe { macos_ffi::socket(macos_ffi::AF_INET, macos_ffi::SOCK_STREAM, 0) };
        if fd < 0 {
            return None;
        }
        let _guard = FdGuard(fd);

        let flags = unsafe { macos_ffi::fcntl(fd, macos_ffi::F_GETFL) };
        if flags < 0
            || unsafe { macos_ffi::fcntl(fd, macos_ffi::F_SETFL, flags | macos_ffi::O_NONBLOCK) }
                < 0
        {
            return None;
        }

        let local_sin = macos_ffi::SockAddrIn {
            sin_len: std::mem::size_of::<macos_ffi::SockAddrIn>() as u8,
            sin_family: macos_ffi::AF_INET as u8,
            sin_port: 0,
            sin_addr: u32::from(local_ip).to_be(),
            sin_zero: [0; 8],
        };
        if unsafe {
            macos_ffi::bind(
                fd,
                (&local_sin as *const macos_ffi::SockAddrIn).cast(),
                std::mem::size_of::<macos_ffi::SockAddrIn>() as u32,
            )
        } != 0
        {
            return None;
        }

        let remote_sin = macos_ffi::SockAddrIn {
            sin_len: std::mem::size_of::<macos_ffi::SockAddrIn>() as u8,
            sin_family: macos_ffi::AF_INET as u8,
            sin_port: remote_port.to_be(),
            sin_addr: u32::from(remote_ip).to_be(),
            sin_zero: [0; 8],
        };
        let rc = unsafe {
            macos_ffi::connect(
                fd,
                (&remote_sin as *const macos_ffi::SockAddrIn).cast(),
                std::mem::size_of::<macos_ffi::SockAddrIn>() as u32,
            )
        };
        if rc == 0 {
            return Some(false);
        }
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if err == macos_ffi::ECONNREFUSED {
            return Some(true);
        }
        if err != macos_ffi::EINPROGRESS {
            return Some(false);
        }

        let timeout_ms = timeout.as_millis().clamp(1, i32::MAX as u128) as i32;
        let mut pfd = macos_ffi::PollFd {
            fd,
            events: macos_ffi::POLLOUT,
            revents: 0,
        };
        let prc = unsafe { macos_ffi::poll(&mut pfd, 1, timeout_ms) };
        if prc <= 0 {
            return Some(false);
        }
        let mut so_err: i32 = 0;
        let mut len = std::mem::size_of::<i32>() as u32;
        if unsafe {
            macos_ffi::getsockopt(
                fd,
                macos_ffi::SOL_SOCKET,
                macos_ffi::SO_ERROR,
                (&mut so_err as *mut i32).cast(),
                &mut len,
            )
        } != 0
        {
            return Some(false);
        }
        Some(so_err == macos_ffi::ECONNREFUSED)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (local_ip, remote_ip, remote_port, timeout);
        None
    }
}

/// Invalidate all dynamic runtime caches after state-mutating system operations.
pub fn invalidate_all_runtime_caches() {
    invalidate_process_cache();
    invalidate_port_cache();
    invalidate_scutil_cache();
    invalidate_launchctl_cache();
    invalidate_keychain_cache();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn test_native_uid_pid_and_listening_ports() {
        let uid = current_uid();
        assert!(uid > 0 || uid == 0);
        assert_eq!(current_uid_str(), uid.to_string());

        let me = std::process::id();
        assert!(pid_exists(me));
        assert!(pid_start_epoch_secs(me).is_some());
        let cmd = pid_command_line(me).expect("own pid command line");
        assert!(!cmd.is_empty());

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let port = listener.local_addr().unwrap().port();
        let owners = listening_tcp_port_owners(true).expect("native libproc scan");
        let pids = owners.get(&port).expect("our listening port must be found");
        assert!(pids.contains(&me), "port {port} owners={pids:?} missing me={me}");
        assert!(is_localhost_port_listening_fast(port));
        drop(listener);
    }

    #[test]
    fn test_http_response_parser_content_length_and_chunked() {
        let raw_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloextra";
        let (st, body) = parse_http_response(raw_cl).unwrap();
        assert_eq!(st, 200);
        assert_eq!(body, b"hello");

        let raw_ch = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (st2, body2) = parse_http_response(raw_ch).unwrap();
        assert_eq!(st2, 200);
        assert_eq!(body2, b"hello world");
    }

    #[test]
    fn test_host_cpu_arch_and_exact_process_name() {
        let arch = host_cpu_arch();
        assert!(arch == "aarch64" || arch == "x86_64", "unexpected host arch: {arch}");
        let me_name = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()))
            .expect("test binary name");
        invalidate_process_cache();
        assert!(
            has_exact_process_name(&me_name),
            "has_exact_process_name must match current test binary {me_name}"
        );
    }

    #[test]
    fn test_bound_ipv4_connect_detects_refused_and_connected() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let port = listener.local_addr().unwrap().port();
        // Live listener -> connected (NOT refused)
        assert_eq!(
            tcp_connect_bound_ipv4_refused(
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::LOCALHOST,
                port,
                Duration::from_millis(300),
            ),
            Some(false)
        );
        // Closed port -> ECONNREFUSED
        drop(listener);
        assert_eq!(
            tcp_connect_bound_ipv4_refused(
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::LOCALHOST,
                port,
                Duration::from_millis(300),
            ),
            Some(true)
        );
    }
}
