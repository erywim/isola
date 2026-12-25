fn main() {
    #[cfg(target_os = "macos")]
    compile_macos_notifications();
    tauri_build::build();
}

#[cfg(target_os = "macos")]
fn compile_macos_notifications() {
    use std::path::PathBuf;
    use std::process::Command;

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    let manifest_dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let src = manifest_dir.join("objc").join("macos_notifications.m");
    let obj = out_dir.join("macos_notifications.o");
    let lib = out_dir.join("libisola_macos_notifications.a");

    println!("cargo:rerun-if-changed={}", src.display());

    let deployment_target = std::env::var("MACOSX_DEPLOYMENT_TARGET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "14.0".to_string());

    let mut clang = Command::new("/usr/bin/clang");
    clang.args([
        "-c",
        "-fobjc-arc",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror=objc-method-access",
    ]);
    clang.arg(format!("-mmacosx-version-min={deployment_target}"));
    if let Ok(arch) = std::env::var("CARGO_CFG_TARGET_ARCH") {
        let apple_arch = match arch.as_str() {
            "aarch64" => Some("arm64"),
            "x86_64" => Some("x86_64"),
            _ => None,
        };
        if let Some(a) = apple_arch {
            clang.args(["-arch", a]);
        }
    }
    let status = clang
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .status()
        .expect("failed to execute /usr/bin/clang for macos_notifications.m");
    assert!(
        status.success(),
        "clang failed compiling {}",
        src.display()
    );

    if lib.exists() {
        let _ = std::fs::remove_file(&lib);
    }
    let ar_status = Command::new("/usr/bin/ar")
        .arg("rcs")
        .arg(&lib)
        .arg(&obj)
        .status()
        .expect("failed to execute /usr/bin/ar for libisola_macos_notifications.a");
    assert!(ar_status.success(), "ar failed creating {}", lib.display());

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=isola_macos_notifications");
    println!("cargo:rustc-link-lib=framework=UserNotifications");
    println!("cargo:rustc-link-lib=framework=Foundation");
}
