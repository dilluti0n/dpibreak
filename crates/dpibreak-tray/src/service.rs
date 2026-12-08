// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! The dpibreak service, as far as the tray changes it.

use anyhow::{Context, Result, bail, ensure};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_NOT_ACTIVE};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, ENUM_SERVICE_TYPE, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
    QueryServiceConfigW, QueryServiceStatus, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG,
    SERVICE_CONFIG_DESCRIPTION, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_DISABLED,
    SERVICE_ERROR, SERVICE_ERROR_NORMAL, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING,
    SERVICE_START_TYPE, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STOP,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};
use windows::core::{HSTRING, PCWSTR, PWSTR, w};

pub const SERVICE: PCWSTR = w!("dpibreak");
/// As the installer makes the service; see res/dpibreak.iss.
const ARGS: &str = "-d";
/// The description of the dpibreak package; a test checks it against
/// Cargo.toml.
const DESCRIPTION: &str = "System-wide DPI circumvention with minimal configuration";
/// How long to wait for the service to start or stop.
const TIMEOUT: Duration = Duration::from_secs(30);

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
    let ours = format!("\"{}\"", dpibreak_exe()?.display()).to_lowercase();
    Ok(path.to_lowercase().starts_with(&ours))
}

/// The dpibreak.exe next to this program.
fn dpibreak_exe() -> Result<PathBuf> {
    Ok(std::env::current_exe()?
        .parent()
        .context("dpibreak-tray.exe has no directory")?
        .join("dpibreak.exe"))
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

/// Wait for the service to leave `pending`, and return the state then.
fn wait(service: &Handle, pending: SERVICE_STATUS_CURRENT_STATE) -> Result<u32> {
    let start = Instant::now();
    loop {
        let state = query(service)?;
        if state != pending.0 || start.elapsed() > TIMEOUT {
            return Ok(state);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Change when the service starts: at boot, or never.
fn set_start(service: &Handle, start: SERVICE_START_TYPE) -> Result<()> {
    unsafe {
        ChangeServiceConfigW(
            service.0,
            ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            start,
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            PCWSTR::null(),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .context("cannot change the service")
}

/// Make the service as the installer does, starting at boot.
fn create(scm: SC_HANDLE, access: u32) -> Result<Handle> {
    let path = HSTRING::from(format!("\"{}\" {ARGS}", dpibreak_exe()?.display()));
    let service = unsafe {
        CreateServiceW(
            scm,
            SERVICE,
            SERVICE,
            access | SERVICE_CHANGE_CONFIG,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            &path,
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .context("cannot create the service")?;
    let service = Handle(service);
    let mut text: Vec<u16> = DESCRIPTION.encode_utf16().chain([0]).collect();
    let description = SERVICE_DESCRIPTIONW {
        lpDescription: PWSTR(text.as_mut_ptr()),
    };
    // Only a description; the service works without it.
    _ = unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_DESCRIPTION,
            Some((&raw const description).cast()),
        )
    };
    Ok(service)
}

/// Make the service if there is none, and start it, at boot too. Run
/// elevated, with `/on`.
pub fn on() -> Result<()> {
    let scm = unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE) }
        .context("cannot open the service control manager")?;
    let scm = Handle(scm);
    let access =
        SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG | SERVICE_START;
    let service = match open(scm.0, access) {
        Some(service) => {
            ensure!(
                runs_ours(&service)?,
                "the dpibreak service runs another copy of DPIBreak; leaving it alone"
            );
            set_start(&service, SERVICE_AUTO_START)?;
            service
        }
        None => create(scm.0, access)?,
    };

    match unsafe { StartServiceW(service.0, None) } {
        Err(e) if e.code() != ERROR_SERVICE_ALREADY_RUNNING.to_hresult() => {
            return Err(e).context("cannot start the service");
        }
        _ => {}
    }
    ensure!(
        wait(&service, SERVICE_START_PENDING)? == SERVICE_RUNNING.0,
        "the service did not start"
    );
    Ok(())
}

/// Stop the service, and keep it from starting at boot. Run elevated,
/// with `/off`. It is kept, with any options added to it.
pub fn off() -> Result<()> {
    let scm = unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) }
        .context("cannot open the service control manager")?;
    let scm = Handle(scm);
    let access = SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG | SERVICE_STOP;
    let Some(service) = open(scm.0, access) else {
        return Ok(());
    };
    ensure!(
        runs_ours(&service)?,
        "the dpibreak service runs another copy of DPIBreak; leaving it alone"
    );
    set_start(&service, SERVICE_DISABLED)?;

    let mut status = SERVICE_STATUS::default();
    match unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) } {
        Err(e) if e.code() != ERROR_SERVICE_NOT_ACTIVE.to_hresult() => {
            return Err(e).context("cannot stop the service");
        }
        _ => {}
    }
    if wait(&service, SERVICE_STOP_PENDING)? != SERVICE_STOPPED.0 {
        bail!("the service did not stop");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn description() {
        let toml = include_str!("../../../Cargo.toml");
        let line = format!("description = \"{}\"", super::DESCRIPTION);
        assert!(toml.lines().any(|l| l == line), "{line} not in Cargo.toml");
    }
}
