// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Keep the tray unelevated, even when what starts it is elevated.
//!
//! An elevated tray starts itself again through the shell, which runs
//! it with the credentials of the user, as in
//! <https://devblogs.microsoft.com/oldnewthing/20131118-00/?p=2643>.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Com::{
    CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize, IServiceProvider,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Shell::{
    CSIDL_DESKTOP, IShellBrowser, IShellDispatch2, IShellFolderViewDual, IShellWindows,
    SID_STopLevelBrowser, SVGIO_BACKGROUND, SWC_DESKTOP, SWFO_NEEDDISPATCH, ShellWindows,
};
use windows::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};
use windows::core::{BSTR, Interface, Result};

fn elevated(process: HANDLE) -> Option<bool> {
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.ok()?;
    let mut elevation = TOKEN_ELEVATION::default();
    let mut len = 0;
    let got = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    };
    _ = unsafe { CloseHandle(token) };
    got.ok()?;
    Some(elevation.TokenIsElevated != 0)
}

/// Whether the shell is elevated too, as with UAC off.
fn shell_elevated() -> Option<bool> {
    let hwnd = unsafe { GetShellWindow() };
    if hwnd.is_invalid() {
        return None;
    }
    let mut pid = 0;
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let shell = elevated(process);
    _ = unsafe { CloseHandle(process) };
    shell
}

/// Have the shell run `exe`, through the view of the desktop.
fn shell_execute(exe: &OsStr) -> Result<()> {
    let none = VARIANT::default();
    unsafe {
        let windows: IShellWindows = CoCreateInstance(&ShellWindows, None, CLSCTX_LOCAL_SERVER)?;
        let mut hwnd = 0;
        let desktop = windows.FindWindowSW(
            &VARIANT::from(CSIDL_DESKTOP as i32),
            &none,
            SWC_DESKTOP,
            &mut hwnd,
            SWFO_NEEDDISPATCH,
        )?;
        let browser: IShellBrowser = desktop
            .cast::<IServiceProvider>()?
            .QueryService(&SID_STopLevelBrowser)?;
        let view: IShellFolderViewDual = browser
            .QueryActiveShellView()?
            .GetItemObject(SVGIO_BACKGROUND)?;
        let shell: IShellDispatch2 = view.Application()?.cast()?;
        let file = BSTR::from_wide(&exe.encode_wide().collect::<Vec<_>>());
        shell.ShellExecute(&file, &none, &none, &none, &none)
    }
}

/// Whether this process is elevated and so must exit, having started
/// itself again unelevated if it could. Not if the shell is elevated
/// too, as then nothing runs unelevated.
pub fn restart() -> bool {
    if elevated(unsafe { GetCurrentProcess() }) != Some(true) || shell_elevated() == Some(true) {
        return false;
    }
    if let Ok(exe) = std::env::current_exe()
        && unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.is_ok()
    {
        _ = shell_execute(exe.as_os_str());
        unsafe { CoUninitialize() };
    }
    true
}
