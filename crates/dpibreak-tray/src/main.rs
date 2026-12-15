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
    {
        let mut args = std::env::args_os().skip(1);
        match args.next().as_deref().and_then(|a| a.to_str()) {
            Some("/apply") => {
                // A bad one is left for Settings::parse to refuse.
                let rest: Vec<String> = args.map(|a| a.into_string().unwrap_or_default()).collect();
                let apply = || {
                    let settings = service::Settings::parse(rest.iter().map(String::as_str))?;
                    service::apply(settings)
                };
                std::process::exit(tray::elevated(apply, "change the settings of"))
            }
            Some("/update") => tray::update(),
            Some("/on") => std::process::exit(tray::elevated(service::on, "turn on")),
            Some("/off") => std::process::exit(tray::elevated(service::off, "turn off")),
            _ => tray::run(),
        }
    }
}
