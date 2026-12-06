// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Show in the notification area whether the dpibreak service runs,
//! and update DPIBreak.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod gpg;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod tray;
#[cfg(windows)]
mod unelevate;
#[cfg(windows)]
mod update;

fn main() {
    #[cfg(windows)]
    match std::env::args_os()
        .nth(1)
        .as_deref()
        .and_then(|a| a.to_str())
    {
        Some("/update") => tray::update(),
        Some("/on") => std::process::exit(tray::elevated(service::on, "turn on")),
        Some("/off") => std::process::exit(tray::elevated(service::off, "turn off")),
        _ => tray::run(),
    }
}
