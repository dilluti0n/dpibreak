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
    let mut args = std::env::args_os().skip(1);
    #[cfg(windows)]
    match args.next().as_deref().and_then(|a| a.to_str()) {
        Some("/apply") => {
            // Quoted again where split at spaces, as given by Job::Apply.
            let args: Vec<String> = args
                .map(|a| {
                    let a = a.to_string_lossy();
                    if a.contains([' ', '\t']) {
                        format!("\"{a}\"")
                    } else {
                        a.into_owned()
                    }
                })
                .collect();
            let job = || service::apply(&args.join(" "));
            std::process::exit(tray::elevated(job, "change the settings of"))
        }
        Some("/update") => tray::update(),
        Some("/on") => std::process::exit(tray::elevated(service::on, "turn on")),
        Some("/off") => std::process::exit(tray::elevated(service::off, "turn off")),
        _ => tray::run(),
    }
}
