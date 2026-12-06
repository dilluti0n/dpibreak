// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! The dpibreak service, as far as the tray changes it.

use anyhow::{Context, Result, bail, ensure};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::ERROR_SERVICE_NOT_ACTIVE;
use windows::Win32::System::Services::*;
use windows::core::{PCWSTR, w};

pub const SERVICE: PCWSTR = w!("dpibreak");
/// The standard access right to delete an object.
const DELETE: u32 = 0x0001_0000;
/// How long to wait for the service to stop.
const STOP_TIMEOUT: Duration = Duration::from_secs(30);

/// A service handle, closed on drop.
struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn open(scm: SC_HANDLE, access: u32) -> Option<Handle> {
    unsafe { OpenServiceW(scm, SERVICE, access) }
        .ok()
        .map(Handle)
}

/// Whether `service` runs the dpibreak.exe next to this program, as the
/// installer makes it, rather than another copy, as service_install.bat
/// of a portable one does.
fn runs_ours(service: &Handle) -> Result<bool> {
    let mut needed = 0;
    // Fails with ERROR_INSUFFICIENT_BUFFER, giving the size.
    _ = unsafe { QueryServiceConfigW(service.0, None, 0, &mut needed) };
    // u64 for the alignment of QUERY_SERVICE_CONFIGW.
    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
    let config = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    unsafe { QueryServiceConfigW(service.0, Some(config), needed, &mut needed) }
        .context("cannot read the config of the service")?;
    let path = unsafe { (*config).lpBinaryPathName.to_string() }?;

    let exe = std::env::current_exe()?
        .parent()
        .context("dpibreak-tray.exe has no directory")?
        .join("dpibreak.exe");
    let ours = format!("\"{}\"", exe.display()).to_lowercase();
    Ok(path.to_lowercase().starts_with(&ours))
}

/// Whether there is a dpibreak service, and the tray's own. None if
/// there is none.
pub fn ours(scm: SC_HANDLE) -> Option<bool> {
    let service = open(scm, SERVICE_QUERY_CONFIG)?;
    Some(runs_ours(&service).unwrap_or(false))
}

fn query(service: &Handle) -> Result<u32> {
    let mut status = SERVICE_STATUS::default();
    unsafe { QueryServiceStatus(service.0, &mut status) }?;
    Ok(status.dwCurrentState.0)
}

/// Stop and delete the service. Run elevated, with `/off`.
pub fn off() -> Result<()> {
    let scm = unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) }
        .context("cannot open the service control manager")?;
    let scm = Handle(scm);
    let access = SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_STOP | DELETE;
    let Some(service) = open(scm.0, access) else {
        return Ok(());
    };
    ensure!(
        runs_ours(&service)?,
        "the dpibreak service runs another copy of DPIBreak; leaving it alone"
    );

    let mut status = SERVICE_STATUS::default();
    match unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) } {
        Err(e) if e.code() != ERROR_SERVICE_NOT_ACTIVE.to_hresult() => {
            return Err(e).context("cannot stop the service");
        }
        _ => {}
    }
    let start = Instant::now();
    while query(&service)? != SERVICE_STOPPED.0 {
        if start.elapsed() > STOP_TIMEOUT {
            bail!("the service did not stop");
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    unsafe { DeleteService(service.0) }.context("cannot delete the service")
}
