// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! The dpibreak service, as far as the tray changes it.

use anyhow::{Context, Result, bail, ensure};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_NOT_ACTIVE,
};
use windows::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, REG_SZ, RRF_RT_REG_SZ, RegGetValueW, RegSetKeyValueW,
};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, ENUM_SERVICE_TYPE, OpenSCManagerW, OpenServiceW,
    QUERY_SERVICE_CONFIGW, QueryServiceConfigW, QueryServiceStatus, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG,
    SERVICE_CONFIG_DESCRIPTION, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR,
    SERVICE_ERROR_NORMAL, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_START_TYPE, SERVICE_STATUS,
    SERVICE_STATUS_CURRENT_STATE, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};
use windows::core::{HSTRING, PCWSTR, PWSTR, w};

pub const SERVICE: PCWSTR = w!("dpibreak");
/// As the installer makes the service; see res/dpibreak.iss.
const ARGS: &str = "-d";
/// The description of the dpibreak package; a test checks it against
/// Cargo.toml.
const DESCRIPTION: &str = "System-wide DPI circumvention with minimal configuration";
/// The standard access right to delete an object.
const DELETE: u32 = 0x0001_0000;
/// How long to wait for the service to start or stop.
const TIMEOUT: Duration = Duration::from_secs(30);
/// Where [`Settings`] stay, as dpibreak arguments, so that they outlive
/// the service, which is deleted when turned off.
const KEY: PCWSTR = w!(r"Software\DPIBreak");
const VALUE: PCWSTR = w!("Args");

/// The options of the service that the tray sets.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct Settings {
    pub autottl: bool,
}

impl Settings {
    /// From dpibreak arguments, which may only be those [`Self::args`]
    /// gives.
    pub fn parse<'a>(args: impl IntoIterator<Item = &'a str>) -> Result<Self> {
        let mut settings = Self::default();
        for arg in args {
            match arg {
                "--fake-autottl" => settings.autottl = true,
                _ => bail!("unexpected argument {arg:?}"),
            }
        }
        Ok(settings)
    }

    pub fn args(self) -> String {
        let mut args = Vec::new();
        if self.autottl {
            args.push("--fake-autottl");
        }
        args.join(" ")
    }

    /// As saved, or the default if none are.
    pub fn load() -> Result<Self> {
        let mut buf = [0u16; 256];
        let mut len = std::mem::size_of_val(&buf) as u32;
        // SAFETY: len is the size of buf in bytes, as pcbData takes it.
        let err = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                KEY,
                VALUE,
                RRF_RT_REG_SZ,
                None,
                Some(buf.as_mut_ptr().cast()),
                Some(&raw mut len),
            )
        };
        if err == ERROR_FILE_NOT_FOUND {
            return Ok(Self::default());
        }
        err.ok().context("cannot read the settings")?;
        let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let args = String::from_utf16(&buf[..n])?;
        Self::parse(args.split_whitespace())
    }

    fn save(self) -> Result<()> {
        let data: Vec<u16> = self.args().encode_utf16().chain([0]).collect();
        // SAFETY: the size is that of data in bytes, its NUL included.
        let err = unsafe {
            RegSetKeyValueW(
                HKEY_LOCAL_MACHINE,
                KEY,
                VALUE,
                REG_SZ.0,
                Some(data.as_ptr().cast()),
                std::mem::size_of_val(data.as_slice()) as u32,
            )
        };
        err.ok().context("cannot save the settings")
    }
}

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

/// The command line of the service, with `settings`.
fn bin_path(settings: Settings) -> Result<HSTRING> {
    let exe = dpibreak_exe()?;
    let args = settings.args();
    Ok(if args.is_empty() {
        format!("\"{}\" {ARGS}", exe.display())
    } else {
        format!("\"{}\" {ARGS} {args}", exe.display())
    }
    .into())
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

fn start(service: &Handle) -> Result<()> {
    match unsafe { StartServiceW(service.0, None) } {
        Err(e) if e.code() != ERROR_SERVICE_ALREADY_RUNNING.to_hresult() => {
            return Err(e).context("cannot start the service");
        }
        _ => {}
    }
    ensure!(
        wait(service, SERVICE_START_PENDING)? == SERVICE_RUNNING.0,
        "the service did not start"
    );
    Ok(())
}

fn stop(service: &Handle) -> Result<()> {
    let mut status = SERVICE_STATUS::default();
    match unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) } {
        Err(e) if e.code() != ERROR_SERVICE_NOT_ACTIVE.to_hresult() => {
            return Err(e).context("cannot stop the service");
        }
        _ => {}
    }
    ensure!(
        wait(service, SERVICE_STOP_PENDING)? == SERVICE_STOPPED.0,
        "the service did not stop"
    );
    Ok(())
}

/// Make the service with the saved settings, starting at boot.
fn create(scm: SC_HANDLE, access: u32) -> Result<Handle> {
    let path = bin_path(Settings::load()?)?;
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

/// Make the service if there is none, and start it. Run elevated, with
/// `/on`.
pub fn on() -> Result<()> {
    let scm = unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE) }
        .context("cannot open the service control manager")?;
    let scm = Handle(scm);
    let access = SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_START;
    let service = match open(scm.0, access) {
        Some(service) => {
            ensure!(
                runs_ours(&service)?,
                "the dpibreak service runs another copy of DPIBreak; leaving it alone"
            );
            service
        }
        None => create(scm.0, access)?,
    };
    start(&service)
}

/// Stop and delete the service. Run elevated, with `/off`. Deleting
/// alone would leave it running until it stops.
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
    stop(&service)?;
    unsafe { DeleteService(service.0) }.context("cannot delete the service")
}

/// Save `settings`, and give them to the service if there is one of
/// ours, restarting it if it runs. Run elevated, with `/apply`.
pub fn apply(settings: Settings) -> Result<()> {
    settings.save()?;
    let scm = unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) }
        .context("cannot open the service control manager")?;
    let scm = Handle(scm);
    let access = SERVICE_QUERY_CONFIG
        | SERVICE_QUERY_STATUS
        | SERVICE_CHANGE_CONFIG
        | SERVICE_START
        | SERVICE_STOP;
    // Off: /on makes it with them.
    let Some(service) = open(scm.0, access) else {
        return Ok(());
    };
    ensure!(
        runs_ours(&service)?,
        "the dpibreak service runs another copy of DPIBreak; leaving it alone"
    );

    let path = bin_path(settings)?;
    unsafe {
        ChangeServiceConfigW(
            service.0,
            ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            SERVICE_START_TYPE(SERVICE_NO_CHANGE),
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            &path,
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .context("cannot change the service")?;
    if query(&service)? == SERVICE_RUNNING.0 {
        stop(&service)?;
        start(&service)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Settings;

    #[test]
    fn settings() {
        for settings in [Settings::default(), Settings { autottl: true }] {
            let args = settings.args();
            assert_eq!(Settings::parse(args.split_whitespace()).unwrap(), settings);
        }
        assert!(Settings::parse(["--fake-sni", "x"]).is_err());
    }

    #[test]
    fn description() {
        let toml = include_str!("../../../Cargo.toml");
        let line = format!("description = \"{}\"", super::DESCRIPTION);
        assert!(toml.lines().any(|l| l == line), "{line} not in Cargo.toml");
    }
}
