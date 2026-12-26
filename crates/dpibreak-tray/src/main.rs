// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! The notification area icon of DPIBreak, and the service behind it.
//!
//! - no argument: the icon; `/logon` is the same, but only if DPIBreak
//!   is on
//! - `/on`, `/off`, `/set NAME=VALUE...`: for other programs. Exits
//!   with 0 if done, 1 if not, 2 if the service cannot be reached.
//! - `/managerservice`: the service
//! - `/update`: update DPIBreak, elevated

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod gpg;
#[cfg(windows)]
mod manager;
#[cfg(windows)]
mod pipe;
#[cfg(windows)]
mod settings;
#[cfg(windows)]
mod tray;
#[cfg(windows)]
mod unelevate;
#[cfg(windows)]
mod update;

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        [] => {
            tray::run(false);
            Ok(())
        }
        ["/logon"] => {
            tray::run(true);
            Ok(())
        }
        ["/on"] => pipe::request("on"),
        ["/off"] => pipe::request("off"),
        ["/set", ref changes @ ..] => pipe::request(&format!("set {}", changes.join(" "))),
        ["/managerservice"] => manager::run(),
        ["/update"] => {
            tray::update();
            Ok(())
        }
        _ => Err(anyhow::anyhow!(
            "usage: dpibreak-tray [/on | /off | /set NAME=VALUE...]"
        )),
    };
    if let Err(e) = done {
        tray::report(&format!("{e:#}"));
        let unavailable = e.downcast_ref::<pipe::Unavailable>().is_some();
        std::process::exit(if unavailable { 2 } else { 1 });
    }
}

#[cfg(not(windows))]
fn main() {}
