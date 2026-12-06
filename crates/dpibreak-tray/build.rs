// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=res/on.ico");
    println!("cargo:rerun-if-changed=res/off.ico");
    println!("cargo:rerun-if-env-changed=DPIBREAK_SKIP_BUILD_RS");

    if std::env::var_os("DPIBREAK_SKIP_BUILD_RS").is_some() {
        println!("cargo:warning=build.rs skipped (DPIBREAK_SKIP_BUILD_RS is set)");
        return;
    }
    if std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default() != "windows" {
        return;
    }

    // The ids are those of src/tray.rs. The lowest one is the icon of
    // the exe.
    let mut res = winres::WindowsResource::new();
    res.set_manifest_file("app.manifest");
    res.set_icon_with_id("res/on.ico", "1");
    res.set_icon_with_id("res/off.ico", "2");
    res.compile().expect("Failed to compile resources");
}
