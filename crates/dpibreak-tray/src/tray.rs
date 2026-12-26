// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! The icon follows the status that the manager sends; see pipe.rs.
//! Threads talk to the manager and post to the window here.

use crate::pipe::{self, State, Status};
use crate::update;
use std::cell::RefCell;
use std::ffi::c_void;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_CANCELLED, GetLastError, HANDLE, HINSTANCE, HWND,
    LPARAM, LRESULT, WPARAM,
};
use windows::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION,
    NIN_SELECT, NINF_KEY, NOTIFY_ICON_MESSAGE, NOTIFYICON_VERSION_4, NOTIFYICONDATAW,
    SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, Shell_NotifyIconW, ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, GetMessageW, GetSystemMetrics, HICON, IDYES, IMAGE_ICON, LR_DEFAULTCOLOR,
    LoadImageW, MB_ICONINFORMATION, MB_ICONQUESTION, MB_ICONWARNING, MB_YESNO, MESSAGEBOX_RESULT,
    MESSAGEBOX_STYLE, MF_CHECKED, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, MessageBoxW,
    PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SM_CXSMICON,
    SW_SHOWNORMAL, SetForegroundWindow, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON,
    TrackPopupMenuEx, WINDOW_EX_STYLE, WM_APP, WM_CONTEXTMENU, WM_DESTROY, WM_ENDSESSION, WM_NULL,
    WM_QUERYENDSESSION, WNDCLASSW, WS_OVERLAPPED,
};
use windows::core::{HSTRING, PCWSTR, w};

/// Resource ids of the icons; see build.rs.
const ICON_ON: u16 = 1;
const ICON_OFF: u16 = 2;
/// Posted when the status changes, with an `Option<Status>` in lParam.
const WM_STATUS: u32 = WM_APP + 1;
/// Sent by the shell on input to the icon.
const WM_TRAY: u32 = WM_APP + 2;
/// Posted when a check for an update ends, with a [`Checked`] in
/// lParam.
const WM_UPDATE: u32 = WM_APP + 3;
/// Posted when a request to the manager ends, with a [`Done`] in
/// lParam.
const WM_DONE: u32 = WM_APP + 4;

const ID_TOGGLE: usize = 1;
const ID_UPDATE: usize = 2;
const ID_EXIT: usize = 3;
const ID_AUTOTTL: usize = 4;

const AUTOTTL: &str = "fake-autottl";
/// How long to wait before trying to reach the manager again.
const RETRY: Duration = Duration::from_secs(3);
/// How long `/logon` waits for the manager, which starts at boot too.
const LOGON_TIMEOUT: Duration = Duration::from_secs(60);

struct Done {
    result: anyhow::Result<()>,
    /// Whether to exit if it is done.
    exit: bool,
}

type Checked = anyhow::Result<Option<update::Setup>>;

/// Sent to all top-level windows when Explorer (re)starts. Unset if it
/// cannot be registered, as it would be 0, which is WM_NULL.
static WM_TASKBAR_CREATED: OnceLock<u32> = OnceLock::new();

struct Tray {
    hwnd: HWND,
    /// None while the manager cannot be reached.
    status: Option<Status>,
    /// Whether a check for an update is under way.
    checking: bool,
    /// Whether a request to the manager is.
    busy: bool,
    on: HICON,
    off: HICON,
}

impl Tray {
    fn state(&self) -> Option<State> {
        self.status.as_ref().map(|s| s.state)
    }
}

thread_local! {
    static TRAY: RefCell<Option<Tray>> = const { RefCell::new(None) };
}

fn notify_icon(t: &Tray, message: NOTIFY_ICON_MESSAGE, tip: &str) {
    let mut data = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: t.hwnd,
        uID: 1,
        uFlags: NIF_ICON | NIF_TIP | NIF_SHOWTIP | NIF_MESSAGE,
        uCallbackMessage: WM_TRAY,
        hIcon: if t.state() == Some(State::On) {
            t.on
        } else {
            t.off
        },
        ..Default::default()
    };
    // Leave the nul at the end.
    let len = data.szTip.len() - 1;
    for (d, s) in data.szTip[..len].iter_mut().zip(tip.encode_utf16()) {
        *d = s;
    }
    // Fails if Explorer is not up yet; TaskbarCreated adds it then.
    _ = unsafe { Shell_NotifyIconW(message, &data) };
}

/// Show the status on the icon.
fn show(t: &Tray) {
    let tip = match &t.status {
        None => "DPIBreak: service not running".into(),
        Some(s) => match s.state {
            State::On => "DPIBreak: on".into(),
            State::Off => "DPIBreak: off".into(),
            State::Failed => format!("DPIBreak: failed: {}", s.error),
        },
    };
    notify_icon(t, NIM_MODIFY, &tip);
}

/// The shell keeps the tooltip the icon is first added with as its
/// name, so add it with the name and then show the state.
fn add(t: &Tray) {
    notify_icon(t, NIM_ADD, "DPIBreak");
    let mut data = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: t.hwnd,
        uID: 1,
        ..Default::default()
    };
    // For WM_CONTEXTMENU, which the keyboard opens too.
    data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
    _ = unsafe { Shell_NotifyIconW(NIM_SETVERSION, &data) };
    show(t);
}

fn hide(t: &Tray) {
    let data = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: t.hwnd,
        uID: 1,
        ..Default::default()
    };
    _ = unsafe { Shell_NotifyIconW(NIM_DELETE, &data) };
}

/// Post `msg` with `value` from another thread; [`take`] gets it.
fn post<T>(hwnd: usize, msg: u32, value: T) {
    let value = Box::into_raw(Box::new(value));
    let hwnd = HWND(hwnd as *mut c_void);
    if unsafe { PostMessageW(Some(hwnd), msg, WPARAM(0), LPARAM(value as isize)) }.is_err() {
        drop(unsafe { Box::from_raw(value) });
    }
}

/// Safety: `lparam` must be that of a message that [`post`] posted with
/// a `T`.
unsafe fn take<T>(lparam: LPARAM) -> T {
    *unsafe { Box::from_raw(lparam.0 as *mut T) }
}

/// Follow the status on another thread, which posts WM_STATUS.
fn follow(hwnd: HWND) {
    let hwnd = hwnd.0 as usize;
    std::thread::spawn(move || {
        loop {
            if let Ok(mut watch) = pipe::watch() {
                while let Ok(status) = watch.next() {
                    post(hwnd, WM_STATUS, Some(status));
                }
                post(hwnd, WM_STATUS, None::<Status>);
            }
            std::thread::sleep(RETRY);
        }
    });
}

/// Run `f` on the tray, unless the window is not set up yet or is
/// being destroyed. Not across a modal loop, such as of a menu or a
/// message box, which calls wndproc again.
fn with_tray<R>(f: impl FnOnce(&mut Tray) -> R) -> Option<R> {
    TRAY.with_borrow_mut(|t| t.as_mut().map(f))
}

fn message(hwnd: Option<HWND>, text: &str, style: MESSAGEBOX_STYLE) -> MESSAGEBOX_RESULT {
    unsafe { MessageBoxW(hwnd, &HSTRING::from(text), w!("DPIBreak"), style) }
}

/// Show why something failed: on stderr if there is one, as when another
/// program runs us, or else in a message box.
pub fn report(text: &str) {
    let stderr = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
    if stderr.is_ok_and(|h| !h.is_invalid() && !h.0.is_null()) {
        eprintln!("dpibreak-tray: {text}");
    } else {
        message(None, text, MB_ICONWARNING);
    }
}

fn menu(hwnd: HWND, x: i32, y: i32) {
    let Some((checking, busy, status)) = with_tray(|t| (t.checking, t.busy, t.status.clone()))
    else {
        return;
    };
    let Ok(menu) = (unsafe { CreatePopupMenu() }) else {
        return;
    };
    let enabled = |b: bool| if b { MF_STRING } else { MF_STRING | MF_GRAYED };
    let state = status.as_ref().map(|s| s.state);
    let ready = enabled(status.is_some() && !busy);

    let (label, toggle) = if state == Some(State::On) {
        (w!("Turn off"), "off")
    } else {
        (w!("Turn on"), "on")
    };
    _ = unsafe { AppendMenuW(menu, ready, ID_TOGGLE, label) };
    let autottl = status.is_some_and(|s| s.options.contains(&format!("{AUTOTTL}=true")));
    let checked = if autottl { MF_CHECKED } else { MF_STRING };
    let label = w!("Fake packets (auto TTL)");
    _ = unsafe { AppendMenuW(menu, ready | checked, ID_AUTOTTL, label) };
    _ = unsafe { AppendMenuW(menu, MF_SEPARATOR, 0, None) };
    let label = if checking {
        w!("Checking for updates...")
    } else {
        w!("Check for updates")
    };
    _ = unsafe { AppendMenuW(menu, enabled(!checking), ID_UPDATE, label) };
    _ = unsafe { AppendMenuW(menu, enabled(!busy), ID_EXIT, w!("Exit")) };

    // So that the menu closes when clicked away from.
    _ = unsafe { SetForegroundWindow(hwnd) };
    let flags = TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON;
    let id = unsafe { TrackPopupMenuEx(menu, flags.0, x, y, hwnd, None) };
    _ = unsafe { PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0)) };
    _ = unsafe { DestroyMenu(menu) };

    match id.0 as usize {
        ID_TOGGLE => request(hwnd, toggle.into(), false),
        ID_AUTOTTL => request(hwnd, format!("set {AUTOTTL}={}", !autottl), false),
        ID_UPDATE if with_tray(|t| t.checking = true).is_some() => check(hwnd),
        // Exit turns it off too, if there is anything to turn off.
        ID_EXIT if matches!(state, Some(State::On | State::Failed)) => {
            request(hwnd, "off".into(), true);
        }
        ID_EXIT => {
            _ = unsafe { DestroyWindow(hwnd) };
        }
        _ => {}
    }
}

/// Ask the manager on another thread, which posts WM_DONE.
fn request(hwnd: HWND, line: String, exit: bool) {
    if with_tray(|t| std::mem::replace(&mut t.busy, true)) != Some(false) {
        return;
    }
    let hwnd = hwnd.0 as usize;
    std::thread::spawn(move || {
        let result = pipe::request(&line);
        post(hwnd, WM_DONE, Done { result, exit });
    });
}

fn on_done(hwnd: HWND, done: Done) {
    with_tray(|t| t.busy = false);
    match done.result {
        Ok(()) if done.exit => {
            _ = unsafe { DestroyWindow(hwnd) };
        }
        Ok(()) => {}
        Err(e) => {
            message(Some(hwnd), &format!("{e:#}"), MB_ICONWARNING);
        }
    }
}

/// Check for an update on another thread, which posts WM_UPDATE.
fn check(hwnd: HWND) {
    let hwnd = hwnd.0 as usize;
    std::thread::spawn(move || post(hwnd, WM_UPDATE, update::check()));
}

fn on_update(hwnd: HWND, checked: Checked) {
    with_tray(|t| t.checking = false);
    match checked {
        Err(e) => {
            let text = format!("Cannot check for updates:\n\n{e:#}");
            message(Some(hwnd), &text, MB_ICONWARNING);
        }
        Ok(None) => {
            let text = format!("DPIBreak v{} is up to date.", update::OURS);
            message(Some(hwnd), &text, MB_ICONINFORMATION);
        }
        Ok(Some(setup)) => {
            let text = format!(
                "DPIBreak v{} is available; this is v{}.\n\nUpdate now?",
                setup.version,
                update::OURS
            );
            if message(Some(hwnd), &text, MB_ICONQUESTION | MB_YESNO) != IDYES {
                return;
            }
            match elevate(hwnd, w!("/update")) {
                Ok(Some(process)) => {
                    _ = unsafe { CloseHandle(process) };
                }
                Ok(None) => {}
                Err(e) => {
                    let text = format!("Cannot update:\n\n{e:#}");
                    message(Some(hwnd), &text, MB_ICONWARNING);
                }
            }
        }
    }
}

/// Run this program elevated with `params`, and return its process.
/// None if the user declines.
fn elevate(hwnd: HWND, params: PCWSTR) -> anyhow::Result<Option<HANDLE>> {
    let exe = HSTRING::from(std::env::current_exe()?.as_os_str());
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(exe.as_ptr()),
        lpParameters: params,
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    match unsafe { ShellExecuteExW(&mut info) } {
        Err(e) if e.code() == ERROR_CANCELLED.to_hresult() => Ok(None),
        r => {
            r?;
            Ok(Some(info.hProcess))
        }
    }
}

/// Update with `/update`, elevated: check again, and start the
/// installer if there is a newer release.
pub fn update() {
    let updated = update::check().and_then(|setup| {
        let Some(setup) = setup else {
            return Ok(false);
        };
        update::install(&setup)?;
        Ok(true)
    });
    match updated {
        Ok(true) => {}
        Ok(false) => {
            let text = format!("DPIBreak v{} is up to date.", update::OURS);
            message(None, &text, MB_ICONINFORMATION);
        }
        Err(e) => {
            message(None, &format!("Cannot update:\n\n{e:#}"), MB_ICONWARNING);
        }
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_STATUS => {
            let status = unsafe { take::<Option<Status>>(lparam) };
            with_tray(|t| {
                t.status = status;
                show(t);
            });
        }
        WM_TRAY => {
            let event = (lparam.0 & 0xffff) as u32;
            if matches!(event, WM_CONTEXTMENU | NIN_SELECT) || event == NIN_SELECT | NINF_KEY {
                // The anchor point, in screen coordinates.
                let x = (wparam.0 & 0xffff) as i16 as i32;
                let y = ((wparam.0 >> 16) & 0xffff) as i16 as i32;
                menu(hwnd, x, y);
            }
        }
        WM_UPDATE => on_update(hwnd, unsafe { take::<Checked>(lparam) }),
        WM_DONE => on_done(hwnd, unsafe { take::<Done>(lparam) }),
        // Let the Restart Manager of the installer close us.
        WM_QUERYENDSESSION => return LRESULT(1),
        WM_ENDSESSION => {
            if wparam.0 != 0 {
                _ = unsafe { DestroyWindow(hwnd) };
            }
        }
        WM_DESTROY => {
            if let Some(t) = TRAY.take() {
                hide(&t);
            }
            unsafe { PostQuitMessage(0) };
        }
        _ if WM_TASKBAR_CREATED.get() == Some(&msg) => {
            with_tray(|t| add(t));
        }
        _ => return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
    LRESULT(0)
}

fn load_icon(instance: HINSTANCE, id: u16) -> HICON {
    let size = unsafe { GetSystemMetrics(SM_CXSMICON) };
    let name = PCWSTR(id as usize as *const u16);
    let icon = unsafe {
        LoadImageW(
            Some(instance),
            name,
            IMAGE_ICON,
            size,
            size,
            LR_DEFAULTCOLOR,
        )
    };
    icon.map_or(HICON::default(), |h| HICON(h.0))
}

/// Whether DPIBreak is off, waiting for the manager to say so.
fn is_off() -> bool {
    let start = Instant::now();
    while start.elapsed() < LOGON_TIMEOUT {
        if let Ok(status) = pipe::watch().and_then(|mut w| w.next()) {
            return status.state == State::Off;
        }
        std::thread::sleep(RETRY);
    }
    false
}

/// Show the icon; at logon, only if DPIBreak is on.
pub fn run(logon: bool) {
    if crate::unelevate::restart() || (logon && is_off()) {
        return;
    }
    // One per session. The handle is left to close at exit.
    let mutex = unsafe { CreateMutexW(None, false, w!("Local\\DPIBreakTray")) };
    if mutex.is_err() || unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        return;
    }

    let Ok(module) = (unsafe { GetModuleHandleW(None) }) else {
        return;
    };
    let instance = HINSTANCE::from(module);
    let class = w!("DPIBreakTray");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(wndproc),
        hInstance: instance,
        lpszClassName: class,
        ..Default::default()
    };
    if unsafe { RegisterClassW(&wc) } == 0 {
        return;
    }
    match unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) } {
        0 => {}
        msg => _ = WM_TASKBAR_CREATED.set(msg),
    }
    // A hidden top-level window, not a message-only one, so that the
    // Restart Manager finds it.
    let Ok(hwnd) = (unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class,
            w!("DPIBreak"),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            None,
            None,
            Some(instance),
            None,
        )
    }) else {
        return;
    };

    let t = Tray {
        hwnd,
        status: None,
        checking: false,
        busy: false,
        on: load_icon(instance, ICON_ON),
        off: load_icon(instance, ICON_OFF),
    };
    add(&t);
    TRAY.set(Some(t));
    follow(hwnd);

    let mut msg = MSG::default();
    // 0 for WM_QUIT, -1 for an error.
    while unsafe { GetMessageW(&mut msg, None, 0, 0) }.0 > 0 {
        unsafe { DispatchMessageW(&msg) };
    }
}
