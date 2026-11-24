//! 构建脚本：在 Windows 目标平台将 NebulaTerm 应用图标、DPI 清单与版本信息嵌入 PE 可执行文件。

fn main() {
    println!("cargo:rerun-if-changed=assets/branding/nebulaterm.rc");
    println!("cargo:rerun-if-changed=assets/branding/nebulaterm.ico");

    #[cfg(target_os = "windows")]
    embed_windows_resources();
}

#[cfg(target_os = "windows")]
fn embed_windows_resources() {
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_owned());
    let clean_ver = version.split(['-', '+']).next().unwrap_or("0.0.0");
    let mut parts = clean_ver
        .split('.')
        .map(|s| s.parse::<u16>().unwrap_or(0));
    let major = parts.next().unwrap_or(0);
    let minor = parts.next().unwrap_or(0);
    let patch = parts.next().unwrap_or(0);

    let macros = [
        format!("VER_MAJOR={major}"),
        format!("VER_MINOR={minor}"),
        format!("VER_PATCH={patch}"),
        format!("VER_STR=\"{version}\""),
    ];

    embed_resource::compile("assets/branding/nebulaterm.rc", &macros)
        .manifest_required()
        .expect("Failed to compile NebulaTerm Windows resource file");
}
