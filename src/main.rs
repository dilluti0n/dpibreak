// Copyright 2025-2026 Dillution <hskimse1@gmail.com>.
//
// This file is part of DPIBreak.
//
// DPIBreak is free software: you can redistribute it and/or modify it
// under the terms of the GNU General Public License as published by the
// Free Software Foundation, either version 3 of the License, or (at your
// option) any later version.
//
// DPIBreak is distributed in the hope that it will be useful, but WITHOUT
// ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
// FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License
// for more details.
//
// You should have received a copy of the GNU General Public License
// along with DPIBreak. If not, see <https://www.gnu.org/licenses/>.

use ::log::{error, info};
use anyhow::Result;

mod log;
mod opt;
mod pkt;
mod platform;
mod tls;

const PROJECT_NAME: &str = "DPIBreak";
const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");
const PKG_DESCRIPTION: &str = env!("CARGO_PKG_DESCRIPTION");
const PKG_HOMEPAGE: &str = env!("CARGO_PKG_HOMEPAGE");

fn main_1() -> Result<()> {
    log::init();
    let opt = opt::Opt::from_args()?;
    let initialized = opt.set_opt()?;
    pkt::fake::init();
    log::set_level(opt::log_level());
    #[cfg(windows)]
    if opt::update() {
        if !platform::windows::update::run()? {
            platform::paexit(0);
        }
        return Ok(());
    }
    splash!("{PROJECT_NAME} v{PKG_VERSION}");
    splash!("{PKG_DESCRIPTION}");
    splash!("{PKG_HOMEPAGE}");
    splash!("");
    // Before the logging below, which goes to the log file as a daemon.
    #[cfg(target_os = "linux")]
    {
        use anyhow::Context;
        use platform::linux;

        linux::exit_if_not_root();
        let pid_file = linux::lock_pid_file()?;
        if opt::daemon() {
            linux::daemonize(pid_file).context("fail to start as daemon")?;
        } else {
            linux::write_pid_file(pid_file)?;
        }
    }
    info!("{PROJECT_NAME} v{PKG_VERSION}");
    initialized.log();
    #[cfg(windows)]
    if opt::daemon() {
        return platform::windows::service::run();
    } else {
        // A service gets CTRL_LOGOFF_EVENT whenever a user logs off.
        platform::windows::install_ctrl_handler();
    }
    platform::run()?;

    Ok(())
}

fn main() {
    match main_1() {
        Ok(()) => {
            std::process::exit(0);
        }
        Err(e) => {
            error!("{e}");

            for (i, cause) in e.chain().skip(1).enumerate() {
                error!("caused by[{i}]: {cause}");
            }
            platform::paexit(1);
        }
    };
}
