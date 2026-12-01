// SPDX-FileCopyrightText: 2026 Dilluti0n <hskim@dilluti0n.com>
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs::File;
use std::io::{PipeWriter, Read, Result, Write};
use std::os::fd::AsRawFd;

use log::error;

use super::libc_s::{_exit, dup2, fork, setsid, umask, waitpid};

/// The daemon process, before it has told the original process to exit.
pub struct Daemon {
    ready: PipeWriter,
}

/// Fork twice and return in the grandchild, detached from the terminal.
///
/// The original process waits until [`Daemon::ready`] is called and exits
/// with 0, or with 1 if the daemon exits before that.
pub fn daemonize() -> Result<Daemon> {
    let (mut rx, tx) = std::io::pipe()?;

    let child = fork()?;
    if child != 0 {
        drop(tx);
        _ = waitpid(child, 0);
        let ok = rx.read_exact(&mut [0]).is_ok();
        _exit(if ok { 0 } else { 1 });
    }
    drop(rx);

    if let Err(e) = setsid() {
        error!("setsid: {e}");
        _exit(1);
    }
    match fork() {
        Ok(0) => {}
        Ok(_) => _exit(0),
        Err(e) => {
            error!("fork: {e}");
            _exit(1);
        }
    }

    std::env::set_current_dir("/")?;
    umask(0o027);

    Ok(Daemon { ready: tx })
}

impl Daemon {
    /// Send stdout to `log` and stdin and stderr to /dev/null, then let
    /// the original process exit.
    pub fn ready(mut self, log: &File) -> Result<()> {
        let null = File::options().read(true).write(true).open("/dev/null")?;

        dup2(null.as_raw_fd(), libc::STDIN_FILENO)?;
        dup2(log.as_raw_fd(), libc::STDOUT_FILENO)?;
        dup2(null.as_raw_fd(), libc::STDERR_FILENO)?;

        self.ready.write_all(&[0])
    }
}
