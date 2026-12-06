// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Show in the notification area whether the dpibreak service runs,
//! and update DPIBreak.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod gpg;
#[cfg(windows)]
mod tray;
#[cfg(windows)]
mod unelevate;
#[cfg(windows)]
mod update;

fn main() {
    #[cfg(windows)]
    if std::env::args_os().nth(1).is_some_and(|a| a == "/update") {
        tray::update();
    } else {
        tray::run();
    }
}
