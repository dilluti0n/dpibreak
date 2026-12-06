// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Show in the notification area whether the dpibreak service runs.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod tray;

fn main() {
    #[cfg(windows)]
    tray::run();
}
