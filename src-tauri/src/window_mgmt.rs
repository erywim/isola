//! macOS foreground window activation, tray/menu hiding, watchdog tick, and foreground relaunch.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem, Submenu, WINDOW_SUBMENU_ID},
    AppHandle, Manager,
};

use crate::commands::nodes::close_embedded_session_inner;
use crate::hardware_slots::cleanup_all_hardware_slot_signin_sessions;
use crate::models::AppState;
use crate::ManagedState;

#[cfg(target_os = "macos")]
mod macos_activation {
    use std::ffi::{c_char, c_void, CString};
    use std::ptr::null_mut;

    const NS_APPLICATION_ACTIVATE_ALL_WINDOWS: usize = 1 << 0;
    const NS_APPLICATION_ACTIVATE_IGNORING_OTHER_APPS: usize = 1 << 1;

    extern "C" {
        fn pthread_main_np() -> std::ffi::c_int;
    }

    pub(super) fn is_main_thread() -> bool {
        unsafe { pthread_main_np() != 0 }
    }

    #[link(name = "objc")]
    extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }

    #[inline]
    unsafe fn cls(name: &[u8]) -> *mut c_void {
        objc_getClass(name.as_ptr() as *const c_char)
    }

    #[inline]
    unsafe fn sel(name: &[u8]) -> *mut c_void {
        sel_registerName(name.as_ptr() as *const c_char)
    }

    #[inline]
    unsafe fn msg_obj_0(obj: *mut c_void, s: *mut c_void) -> *mut c_void {
        let f: extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, s)
    }

    #[inline]
    unsafe fn msg_void_0(obj: *mut c_void, s: *mut c_void) {
        let f: extern "C" fn(*mut c_void, *mut c_void) =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, s)
    }

    #[inline]
    unsafe fn msg_void_ptr(obj: *mut c_void, s: *mut c_void, arg: *mut c_void) {
        let f: extern "C" fn(*mut c_void, *mut c_void, *mut c_void) =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, s, arg)
    }

    #[inline]
    unsafe fn msg_void_bool(obj: *mut c_void, s: *mut c_void, arg: i8) {
        let f: extern "C" fn(*mut c_void, *mut c_void, i8) =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, s, arg)
    }

    #[inline]
    unsafe fn responds_to(obj: *mut c_void, s: *mut c_void) -> bool {
        if obj.is_null() {
            return false;
        }
        let f: extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> i8 =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, sel(b"respondsToSelector:\0"), s) != 0
    }

    #[inline]
    unsafe fn shared_ns_app() -> *mut c_void {
        let c = cls(b"NSApplication\0");
        if c.is_null() {
            return null_mut();
        }
        msg_obj_0(c, sel(b"sharedApplication\0"))
    }

    /// Bring Isola to the foreground on the main thread using both macOS 14+ Cooperative
    /// Activation (`-[NSApplication activate]`) and legacy fallback APIs.
    pub(super) fn activate_app_foreground() {
        unsafe {
            let pool = objc_autoreleasePoolPush();
            let ns_app = shared_ns_app();
            if !ns_app.is_null() {
                msg_void_ptr(ns_app, sel(b"unhide:\0"), null_mut());
                let activate_sel = sel(b"activate\0");
                if responds_to(ns_app, activate_sel) {
                    msg_void_0(ns_app, activate_sel);
                }
                msg_void_bool(ns_app, sel(b"activateIgnoringOtherApps:\0"), 1);
            }
            let running_cls = cls(b"NSRunningApplication\0");
            if !running_cls.is_null() {
                let current = msg_obj_0(running_cls, sel(b"currentApplication\0"));
                if !current.is_null() {
                    let f: extern "C" fn(*mut c_void, *mut c_void, usize) -> i8 =
                        std::mem::transmute(objc_msgSend as *const c_void);
                    let _ = f(
                        current,
                        sel(b"activateWithOptions:\0"),
                        NS_APPLICATION_ACTIVATE_ALL_WINDOWS
                            | NS_APPLICATION_ACTIVATE_IGNORING_OTHER_APPS,
                    );
                }
            }
            objc_autoreleasePoolPop(pool);
        }
    }

    /// Cooperatively yield foreground activation to the newly relaunched instance sharing our
    /// bundle identifier (macOS 14+ Cooperative Activation). Must be called on the main thread.
    pub(super) fn yield_activation_to_bundle_id(bundle_id: &str) {
        let Ok(c_bid) = CString::new(bundle_id) else {
            return;
        };
        unsafe {
            let pool = objc_autoreleasePoolPush();
            let ns_app = shared_ns_app();
            let yield_sel = sel(b"yieldActivationToApplicationWithBundleIdentifier:\0");
            if responds_to(ns_app, yield_sel) {
                let ns_str_cls = cls(b"NSString\0");
                if !ns_str_cls.is_null() {
                    let f_str: extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> *mut c_void =
                        std::mem::transmute(objc_msgSend as *const c_void);
                    let ns_bid = f_str(
                        ns_str_cls,
                        sel(b"stringWithUTF8String:\0"),
                        c_bid.as_ptr(),
                    );
                    if !ns_bid.is_null() {
                        msg_void_ptr(ns_app, yield_sel, ns_bid);
                    }
                }
            }
            objc_autoreleasePoolPop(pool);
        }
    }

    /// Yield cooperative activation to a specific relaunched child PID (dev / unbundled binary).
    /// Returns true once WindowServer has registered the child `NSRunningApplication`.
    pub(super) fn yield_activation_and_activate_pid(pid: u32) -> bool {
        unsafe {
            let pool = objc_autoreleasePoolPush();
            let mut handed_off = false;
            let running_cls = cls(b"NSRunningApplication\0");
            if !running_cls.is_null() {
                let f_lookup: extern "C" fn(*mut c_void, *mut c_void, i32) -> *mut c_void =
                    std::mem::transmute(objc_msgSend as *const c_void);
                let target = f_lookup(
                    running_cls,
                    sel(b"runningApplicationWithProcessIdentifier:\0"),
                    pid as i32,
                );
                if !target.is_null() {
                    let ns_app = shared_ns_app();
                    let yield_sel = sel(b"yieldActivationToApplication:\0");
                    if responds_to(ns_app, yield_sel) {
                        msg_void_ptr(ns_app, yield_sel, target);
                    }
                    let f_act: extern "C" fn(*mut c_void, *mut c_void, usize) -> i8 =
                        std::mem::transmute(objc_msgSend as *const c_void);
                    let _ = f_act(
                        target,
                        sel(b"activateWithOptions:\0"),
                        NS_APPLICATION_ACTIVATE_ALL_WINDOWS
                            | NS_APPLICATION_ACTIVATE_IGNORING_OTHER_APPS,
                    );
                    handed_off = true;
                }
            }
            objc_autoreleasePoolPop(pool);
            handed_off
        }
    }

    /// Ask another running macOS app PID to terminate gracefully via AppKit (`-[NSRunningApplication terminate]`).
    /// Returns true if the process was found and accepted the terminate request.
    pub(super) fn terminate_pid_appkit(pid: u32) -> bool {
        unsafe {
            let pool = objc_autoreleasePoolPush();
            let mut accepted = false;
            let running_cls = cls(b"NSRunningApplication\0");
            if !running_cls.is_null() {
                let f_lookup: extern "C" fn(*mut c_void, *mut c_void, i32) -> *mut c_void =
                    std::mem::transmute(objc_msgSend as *const c_void);
                let target = f_lookup(
                    running_cls,
                    sel(b"runningApplicationWithProcessIdentifier:\0"),
                    pid as i32,
                );
                if !target.is_null() {
                    let f_term: extern "C" fn(*mut c_void, *mut c_void) -> i8 =
                        std::mem::transmute(objc_msgSend as *const c_void);
                    accepted = f_term(target, sel(b"terminate\0")) != 0;
                }
            }
            objc_autoreleasePoolPop(pool);
            accepted
        }
    }

    /// Bring another running macOS app PID to the foreground via AppKit.
    pub(super) fn activate_pid_appkit(pid: u32) -> bool {
        unsafe {
            let pool = objc_autoreleasePoolPush();
            let mut ok = false;
            let running_cls = cls(b"NSRunningApplication\0");
            if !running_cls.is_null() {
                let f_lookup: extern "C" fn(*mut c_void, *mut c_void, i32) -> *mut c_void =
                    std::mem::transmute(objc_msgSend as *const c_void);
                let target = f_lookup(
                    running_cls,
                    sel(b"runningApplicationWithProcessIdentifier:\0"),
                    pid as i32,
                );
                if !target.is_null() {
                    let f_act: extern "C" fn(*mut c_void, *mut c_void, usize) -> i8 =
                        std::mem::transmute(objc_msgSend as *const c_void);
                    ok = f_act(
                        target,
                        sel(b"activateWithOptions:\0"),
                        NS_APPLICATION_ACTIVATE_ALL_WINDOWS
                            | NS_APPLICATION_ACTIVATE_IGNORING_OTHER_APPS,
                    ) != 0;
                }
            }
            objc_autoreleasePoolPop(pool);
            ok
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn terminate_pid_appkit(pid: u32) -> bool {
    macos_activation::terminate_pid_appkit(pid)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn terminate_pid_appkit(_pid: u32) -> bool {
    false
}

#[cfg(target_os = "macos")]
pub(crate) fn activate_pid_appkit(pid: u32) -> bool {
    macos_activation::activate_pid_appkit(pid)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn activate_pid_appkit(_pid: u32) -> bool {
    false
}

/// If `exe` lives inside a macOS `.app` bundle (`.../Foo.app/Contents/MacOS/<bin>`),
/// return the `.app` bundle root path.
pub(crate) fn resolve_macos_app_bundle_root(exe: &Path) -> Option<PathBuf> {
    let macos_dir = exe.parent()?;
    if macos_dir.file_name().and_then(|s| s.to_str()) != Some("MacOS") {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name().and_then(|s| s.to_str()) != Some("Contents") {
        return None;
    }
    let bundle_root = contents_dir.parent()?;
    Some(bundle_root.to_path_buf())
}

/// Filter incoming launch arguments before carrying them across relaunch: drops macOS `-psn_*`
/// and any stale `--wait-pid <n>` from a previous restart/update cycle.
pub(crate) fn filter_relaunch_extra_args(extra_args: &[OsString]) -> Vec<OsString> {
    let mut out = Vec::new();
    let mut skip_next = false;
    for a in extra_args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if let Some(s) = a.to_str() {
            if s.starts_with("-psn_") {
                continue;
            }
            if s == "--wait-pid" {
                skip_next = true;
                continue;
            }
            if s.starts_with("--wait-pid=") {
                continue;
            }
        }
        out.push(a.clone());
    }
    out
}

/// Build `/usr/bin/open` arguments to relaunch a macOS `.app` bundle in the **foreground**
/// (`-n` opens a fresh instance; intentionally omits `-g`/`--background` which Tauri's default
/// `AppHandle::restart()` passes and which prevents foreground restoration on macOS 14+).
pub(crate) fn build_macos_relaunch_open_args(
    bundle_root: &Path,
    extra_args: &[OsString],
) -> Vec<OsString> {
    let mut args = vec![OsString::from("-n"), bundle_root.as_os_str().to_os_string()];
    let filtered: Vec<&OsString> = extra_args
        .iter()
        .filter(|a| !a.to_str().is_some_and(|s| s.starts_with("-psn_")))
        .collect();
    if !filtered.is_empty() {
        args.push(OsString::from("--args"));
        for a in filtered {
            args.push(a.clone());
        }
    }
    args
}

pub(crate) fn show_and_focus_main_window(app: &AppHandle) {
    if let Some(mgr) = app.try_state::<ManagedState>() {
        mgr.main_window_revealed.store(true, Ordering::Release);
    }
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        #[cfg(target_os = "macos")]
        {
            let _ = handle.set_activation_policy(tauri::ActivationPolicy::Regular);
            let _ = handle.show();
            macos_activation::activate_app_foreground();
        }
        // Always use `get_window("main")` instead of `get_webview_window("main")`:
        // when an embedded child checker webview is attached, `is_webview_window()` is false
        // and `get_webview_window("main")` returns `None`!
        if let Some(win) = handle.get_window("main") {
            let _ = win.unminimize();
            let _ = win.show();
            let _ = win.set_focus();
        }
        #[cfg(target_os = "macos")]
        {
            macos_activation::activate_app_foreground();
        }
    });
}

pub(crate) fn hide_all_windows(app: &AppHandle) {
    let mgr = app.state::<ManagedState>();
    close_embedded_session_inner(app, &mgr);
    let singbox = Arc::clone(&mgr.singbox);
    std::thread::spawn(move || {
        singbox.cleanup_inspector_only();
    });
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        for (_, win) in handle.windows() {
            if win.is_fullscreen().unwrap_or(false) {
                let _ = win.set_fullscreen(false);
            }
            let _ = win.hide();
        }
        #[cfg(target_os = "macos")]
        {
            let _ = handle.hide();
            let _ = handle.set_activation_policy(tauri::ActivationPolicy::Accessory);
        }
    });
}

pub(crate) const MENU_QUIT_ID: &str = "app-quit";

pub(crate) fn is_keep_app_in_background(app: &AppHandle) -> bool {
    app.try_state::<ManagedState>()
        .and_then(|mgr| {
            mgr.app_state
                .lock()
                .ok()
                .map(|g| g.persistence.keep_app_in_background)
        })
        .unwrap_or(true)
}

/// Standard macOS application menu.
/// Closing the window (`Cmd+W` / red close button) hides to the menu bar when
/// `keep_app_in_background` is enabled, while `Cmd+Q` always quits Isola cleanly so
/// users can exit or replace `Isola.app` without toggling background settings.
pub(crate) fn build_app_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let quit_item = MenuItem::with_id(
        app,
        MENU_QUIT_ID,
        "退出 Isola",
        true,
        Some("CmdOrCtrl+Q"),
    )?;
    let app_menu = Submenu::with_items(
        app,
        "Isola",
        true,
        &[
            &PredefinedMenuItem::about(app, None, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::services(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::hide(app, None)?,
            &PredefinedMenuItem::hide_others(app, None)?,
            &PredefinedMenuItem::show_all(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &quit_item,
        ],
    )?;
    // Needed for Cmd+C / Cmd+V etc. to work inside the webview.
    let edit_menu = Submenu::with_items(
        app,
        "Edit",
        true,
        &[
            &PredefinedMenuItem::undo(app, None)?,
            &PredefinedMenuItem::redo(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::cut(app, None)?,
            &PredefinedMenuItem::copy(app, None)?,
            &PredefinedMenuItem::paste(app, None)?,
            &PredefinedMenuItem::select_all(app, None)?,
        ],
    )?;
    let view_menu = Submenu::with_items(
        app,
        "View",
        true,
        &[&PredefinedMenuItem::fullscreen(app, None)?],
    )?;
    let window_menu = Submenu::with_id_and_items(
        app,
        WINDOW_SUBMENU_ID,
        "Window",
        true,
        &[
            &PredefinedMenuItem::minimize(app, None)?,
            &PredefinedMenuItem::maximize(app, None)?,
            &PredefinedMenuItem::separator(app)?,
            &PredefinedMenuItem::close_window(app, None)?,
        ],
    )?;
    Menu::with_items(app, &[&app_menu, &edit_menu, &view_menu, &window_menu])
}

/// One watchdog pass (see the thread in setup()).
/// Bring the Antigravity protection in line with the settings and show what changed.
pub(crate) fn reconcile_ag_and_note(mgr: &ManagedState, st: &AppState) {
    if !mgr.state_loaded_cleanly {
        return;
    }
    let notes = crate::ag_guard::reconcile(st);
    if let Ok(mut w) = mgr.last_maintenance_warnings.lock() {
        for n in notes {
            if !w.contains(&n) {
                w.push(n);
            }
        }
    }
}

pub(crate) fn watchdog_tick(handle: &AppHandle) {
    static TICK_COUNT: AtomicU64 = AtomicU64::new(0);
    let tick = TICK_COUNT.fetch_add(1, Ordering::Relaxed);
    let mgr = handle.state::<ManagedState>();
    let st = mgr
        .app_state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let mut alert = None;
    let foreign = crate::singbox::kill_sessions_on_foreign_ports(&st);
    if !foreign.is_empty() {
        let list = foreign.iter().map(|p| p.to_string()).collect::<Vec<_>>().join("、");
        alert = Some(format!(
            "看门狗：端口 {list} 正被非本软件的程序占用，已强制结束使用这些端口的 Claude 会话与浏览器（防止流量经该程序发出）。请查明占用程序后重启引擎。"
        ));
    }
    // In-app checker view: its port must stay held by the hub sing-box / its own inspector.
    let viewer = mgr.embedded_viewer.lock().ok().and_then(|v| {
        v.port.map(|p| (p, v.ephemeral_proxy.as_ref().map(|(pid, _)| *pid)))
    });
    if let Some((port, inspector_pid)) = viewer {
        if crate::singbox::port_taken_by_foreign(port, inspector_pid) {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            if crate::singbox::port_taken_by_foreign(port, inspector_pid) {
                close_embedded_session_inner(handle, &mgr);
                alert.get_or_insert_with(|| {
                    format!("看门狗：内嵌检测页的端口 {port} 被其他程序占用，已关闭内嵌检测页。")
                });
            }
        }
    }
    // The live alert clears on the next tick; also keep what was killed/closed in the banner.
    if let (Some(msg), Ok(mut w)) = (&alert, mgr.last_maintenance_warnings.lock()) {
        if !w.contains(msg) {
            w.push(msg.clone());
        }
    }
    if let Ok(mut a) = mgr.watchdog_alert.lock() {
        *a = alert;
    }
    // IDE extension directory scanning + shim verification is I/O-heavy and only needs to run
    // immediately on first tick and every 30s (6 × 5s) thereafter; foreign-port protection stays 5s.
    // Every tick: an Antigravity server still going direct is ended.
    let ended = crate::ag_guard::kill_unprotected(&st);
    if !ended.is_empty() {
        if let Ok(mut w) = mgr.last_maintenance_warnings.lock() {
            for n in ended {
                if !w.contains(&n) {
                    w.push(n);
                }
            }
        }
    }
    // Every tick too: a replaced Antigravity launcher is put back (Google has no system-wide guard).
    reconcile_ag_and_note(&mgr, &st);
    // Every 5s tick: verify required local middlewares (Clash / Magpie / Docker) are running.
    crate::poll_required_middlewares_tick(handle, &st);
    // Every 15s (3 × 5s): self-heal split relay if an external daemon died unexpectedly so
    // `sing-box` `via-clash` never stays pointed at a closed loopback port.
    if tick % 3 == 0 && crate::split_relay::active_split_relay_port().is_none() {
        let revived = crate::ensure_split_relay_for_app(handle, &st);
        if revived.is_some()
            && mgr.singbox.is_running_fast()
            && !crate::singbox::is_live_config_in_sync(&st)
        {
            let _ = mgr.singbox.start_or_reload(&st);
        }
    }
    if tick % 6 == 0 {
        let mut notes = crate::installer::redirect_ide_bundled_claude();
        notes.extend(crate::installer::repoint_global_shim_if_needed());
        if !notes.is_empty() {
            if let Ok(mut w) = mgr.last_maintenance_warnings.lock() {
                for n in notes {
                    if !w.contains(&n) {
                        w.push(n);
                    }
                }
            }
        }
    }
}

pub(crate) fn restart_app_inner(app: &AppHandle, mgr: &ManagedState) {
    mgr.is_restarting.store(true, Ordering::Release);
    close_embedded_session_inner(app, mgr);
    mgr.traffic.flush_now();
    // Clean ONLY disposable inspector proxies — NEVER stop main sing-box carrying Claude traffic!
    mgr.singbox.cleanup_inspector_only();
    cleanup_all_hardware_slot_signin_sessions();

    #[cfg(target_os = "macos")]
    {
        if let Ok(exe) = tauri::process::current_binary(&app.env()) {
            let incoming: Vec<OsString> = app.env().args_os.iter().skip(1).cloned().collect();
            let mut extra_args = filter_relaunch_extra_args(&incoming);
            extra_args.push(OsString::from("--wait-pid"));
            extra_args.push(OsString::from(std::process::id().to_string()));
            if let Some(bundle_root) = resolve_macos_app_bundle_root(&exe) {
                // 1. Yield macOS 14+ cooperative activation to our own bundle ID while still active.
                // Must not block the main thread waiting for a closure dispatched to the main thread!
                let bundle_id = app.config().identifier.clone();
                if macos_activation::is_main_thread() {
                    macos_activation::yield_activation_to_bundle_id(&bundle_id);
                } else {
                    let (tx, rx) = std::sync::mpsc::sync_channel(1);
                    if app
                        .run_on_main_thread(move || {
                            macos_activation::yield_activation_to_bundle_id(&bundle_id);
                            let _ = tx.send(());
                        })
                        .is_ok()
                    {
                        let _ = rx.recv_timeout(Duration::from_millis(300));
                    }
                }

                // 2. Relaunch via LaunchServices in the FOREGROUND (`/usr/bin/open -n` WITHOUT `-g`).
                // Tauri's built-in `app.restart()` passes `-g` (`--background`), which launches the
                // restarted app behind other windows on macOS 14+.
                let open_args = build_macos_relaunch_open_args(&bundle_root, &extra_args);
                let ok = Command::new("/usr/bin/open")
                    .args(&open_args)
                    .stdin(std::process::Stdio::null())
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false);
                if ok {
                    crate::updater::cleanup_single_instance_socket();
                    app.cleanup_before_exit();
                    std::process::exit(0);
                }
            } else {
                // Non-bundle (dev) binary: spawn fresh process, wait briefly for WindowServer
                // registration, and cooperatively yield foreground activation to the child PID.
                let filtered_args: Vec<&OsString> = extra_args
                    .iter()
                    .filter(|a| !a.to_str().is_some_and(|s| s.starts_with("-psn_")))
                    .collect();
                if let Ok(child) = Command::new(&exe).args(&filtered_args).spawn() {
                    let child_pid = child.id();
                    let deadline = Instant::now() + Duration::from_millis(300);
                    let on_main = macos_activation::is_main_thread();
                    while Instant::now() < deadline {
                        let handed_off = if on_main {
                            macos_activation::yield_activation_and_activate_pid(child_pid)
                        } else {
                            let (tx, rx) = std::sync::mpsc::sync_channel(1);
                            if app
                                .run_on_main_thread(move || {
                                    let ok = macos_activation::yield_activation_and_activate_pid(
                                        child_pid,
                                    );
                                    let _ = tx.send(ok);
                                })
                                .is_ok()
                            {
                                rx.recv_timeout(Duration::from_millis(100)).unwrap_or(false)
                            } else {
                                break;
                            }
                        };
                        if handed_off {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    crate::updater::cleanup_single_instance_socket();
                    app.cleanup_before_exit();
                    std::process::exit(0);
                }
            }
        }
    }

    app.restart();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_relaunch_resolves_bundle_and_omits_background_flag() {
        let exe = Path::new("/Applications/Isola.app/Contents/MacOS/claude-proxy-hub");
        let bundle = resolve_macos_app_bundle_root(exe).expect("should resolve .app root");
        assert_eq!(bundle, PathBuf::from("/Applications/Isola.app"));

        let dev_exe = Path::new("/Users/test/claude-hub/src-tauri/target/debug/claude-proxy-hub");
        assert!(resolve_macos_app_bundle_root(dev_exe).is_none());

        // Must use `-n` (new instance) and NEVER pass `-g` / `--background`, while stripping `-psn_*`.
        let args = build_macos_relaunch_open_args(
            &bundle,
            &[
                OsString::from("-psn_0_123456"),
                OsString::from("--custom-flag"),
            ],
        );
        assert_eq!(
            args,
            vec![
                OsString::from("-n"),
                OsString::from("/Applications/Isola.app"),
                OsString::from("--args"),
                OsString::from("--custom-flag"),
            ]
        );
        assert!(!args.iter().any(|a| a == "-g" || a == "--background"));

        // When only `-psn_*` is present, omit dangling `--args`.
        let clean_args =
            build_macos_relaunch_open_args(&bundle, &[OsString::from("-psn_0_999999")]);
        assert_eq!(
            clean_args,
            vec![
                OsString::from("-n"),
                OsString::from("/Applications/Isola.app"),
            ]
        );

        // Stale `--wait-pid` args are stripped before appending a fresh one.
        let filtered = filter_relaunch_extra_args(&[
            OsString::from("-psn_0_1"),
            OsString::from("--wait-pid"),
            OsString::from("4242"),
            OsString::from("--wait-pid=9999"),
            OsString::from("--keep"),
        ]);
        assert_eq!(filtered, vec![OsString::from("--keep")]);
    }

}
