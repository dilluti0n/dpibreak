// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! The icon follows the state of the service through
//! NotifyServiceStatusChangeW, whose callbacks run as APCs on this
//! thread while the message loop waits.
//!
//! The service is either running or not; the pending states leave the
//! icon as it is until they end. While there is no service, the icon
//! shows it as stopped, and the tray waits for the SCM to create one.

use crate::service::{self, SERVICE, Settings};
use crate::update;
use std::cell::RefCell;
use std::ffi::c_void;
use std::sync::OnceLock;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_CANCELLED, ERROR_SERVICE_NOTIFY_CLIENT_LAGGING,
    ERROR_SUCCESS, GetLastError, HANDLE, HINSTANCE, HLOCAL, HWND, LPARAM, LRESULT, LocalFree,
    WIN32_ERROR, WPARAM,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Services::{
    CloseServiceHandle, NotifyServiceStatusChangeW, OpenSCManagerW, OpenServiceW,
    QueryServiceStatus, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE,
    SERVICE_NOTIFY_2W, SERVICE_NOTIFY_CREATED, SERVICE_NOTIFY_DELETE_PENDING,
    SERVICE_NOTIFY_RUNNING, SERVICE_NOTIFY_STATUS_CHANGE, SERVICE_NOTIFY_STOPPED,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
};
use windows::Win32::System::Threading::{
    CreateMutexW, GetExitCodeProcess, INFINITE, WaitForSingleObject,
};
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION,
    NIN_SELECT, NINF_KEY, NOTIFY_ICON_MESSAGE, NOTIFYICON_VERSION_4, NOTIFYICONDATAW,
    SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, Shell_NotifyIconW, ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, GetSystemMetrics, HICON, IDYES, IMAGE_ICON, LR_DEFAULTCOLOR, LoadImageW,
    MB_ICONINFORMATION, MB_ICONQUESTION, MB_ICONWARNING, MB_YESNO, MESSAGEBOX_RESULT,
    MESSAGEBOX_STYLE, MF_CHECKED, MF_GRAYED, MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG,
    MWMO_ALERTABLE, MWMO_INPUTAVAILABLE, MessageBoxW, MsgWaitForMultipleObjectsEx, PM_REMOVE,
    PeekMessageW, PostMessageW, PostQuitMessage, QS_ALLINPUT, RegisterClassW,
    RegisterWindowMessageW, SM_CXSMICON, SW_SHOWNORMAL, SetForegroundWindow, TPM_NONOTIFY,
    TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenuEx, WINDOW_EX_STYLE, WM_APP, WM_CONTEXTMENU,
    WM_DESTROY, WM_ENDSESSION, WM_NULL, WM_QUERYENDSESSION, WM_QUIT, WNDCLASSW, WS_OVERLAPPED,
};
use windows::core::{HSTRING, PCWSTR, PWSTR, w};

/// Resource ids of the icons; see build.rs.
const ICON_ON: u16 = 1;
const ICON_OFF: u16 = 2;
/// Posted by the callback for the service.
const WM_SERVICE: u32 = WM_APP + 1;
/// Posted by the callback for the SCM, when a service is created.
const WM_SCM: u32 = WM_APP + 2;
/// Sent by the shell on input to the icon.
const WM_TRAY: u32 = WM_APP + 3;
/// Posted when a check for an update ends, with a [`Checked`] in
/// lParam.
const WM_UPDATE: u32 = WM_APP + 4;
/// Posted when a [`Job`] ends, with its exit code in wParam.
const WM_DONE: u32 = WM_APP + 5;

const ID_TOGGLE: usize = 1;
const ID_UPDATE: usize = 2;
const ID_EXIT: usize = 3;
const ID_AUTOTTL: usize = 4;

/// What runs elevated.
#[derive(Clone, Copy, PartialEq)]
enum Job {
    On,
    Off,
    /// Off, and exit if it is done.
    Exit,
    Apply(Settings),
}

impl Job {
    fn params(self) -> HSTRING {
        match self {
            Job::On => "/on".into(),
            Job::Off | Job::Exit => "/off".into(),
            Job::Apply(settings) => format!("/apply {}", settings.args()).into(),
        }
    }
}

type Checked = anyhow::Result<Option<update::Setup>>;

/// Sent to all top-level windows when Explorer (re)starts. Unset if it
/// cannot be registered, as it would be 0, which is WM_NULL.
static WM_TASKBAR_CREATED: OnceLock<u32> = OnceLock::new();

struct Tray {
    hwnd: HWND,
    scm: SC_HANDLE,
    /// None while there is no service.
    service: Option<SC_HANDLE>,
    /// Must stay in place while a notification is pending.
    notify: Box<SERVICE_NOTIFY_2W>,
    /// The same, for the creation of a service.
    scm_notify: Box<SERVICE_NOTIFY_2W>,
    /// Whether scm_notify is pending.
    scm_armed: bool,
    running: bool,
    /// Whether a check for an update is under way.
    checking: bool,
    /// The job that runs elevated, if any.
    job: Option<Job>,
    on: HICON,
    off: HICON,
}

thread_local! {
    static TRAY: RefCell<Option<Tray>> = const { RefCell::new(None) };
}

fn query_running(service: SC_HANDLE) -> Option<bool> {
    let mut status = SERVICE_STATUS::default();
    unsafe { QueryServiceStatus(service, &mut status) }.ok()?;
    Some(status.dwCurrentState == SERVICE_RUNNING)
}

fn notify_icon(t: &Tray, message: NOTIFY_ICON_MESSAGE, tip: &str) {
    let mut data = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: t.hwnd,
        uID: 1,
        uFlags: NIF_ICON | NIF_TIP | NIF_SHOWTIP | NIF_MESSAGE,
        uCallbackMessage: WM_TRAY,
        hIcon: if t.running { t.on } else { t.off },
        ..Default::default()
    };
    for (d, s) in data.szTip.iter_mut().zip(tip.encode_utf16()) {
        *d = s;
    }
    // Fails if Explorer is not up yet; TaskbarCreated adds it then.
    _ = unsafe { Shell_NotifyIconW(message, &data) };
}

/// Show the state of the service on the icon.
fn show(t: &Tray) {
    let tip = if t.service.is_none() {
        "DPIBreak: service not installed"
    } else if t.running {
        "DPIBreak: running"
    } else {
        "DPIBreak: stopped"
    };
    notify_icon(t, NIM_MODIFY, tip);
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

/// Post `msg` to the window the notification `param` is for.
unsafe fn post(param: *const c_void, msg: u32) {
    let notify = unsafe { &*(param as *const SERVICE_NOTIFY_2W) };
    _ = unsafe { PostMessageW(Some(HWND(notify.pContext)), msg, WPARAM(0), LPARAM(0)) };
}

unsafe extern "system" fn notified(param: *const c_void) {
    unsafe { post(param, WM_SERVICE) };
}

unsafe extern "system" fn created(param: *const c_void) {
    unsafe { post(param, WM_SCM) };
}

/// Open the SCM again, as it asks when the notifications lag behind.
fn reopen_scm(t: &mut Tray) -> bool {
    let access = SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE;
    let Ok(scm) = (unsafe { OpenSCManagerW(None, None, access) }) else {
        return false;
    };
    _ = unsafe { CloseServiceHandle(t.scm) };
    t.scm = scm;
    true
}

/// Wait for the SCM to create a service, unless already waiting.
/// False if it does not let us.
fn arm(t: &mut Tray) -> bool {
    while !t.scm_armed {
        *t.scm_notify = SERVICE_NOTIFY_2W {
            dwVersion: SERVICE_NOTIFY_STATUS_CHANGE,
            pfnNotifyCallback: Some(created),
            pContext: t.hwnd.0,
            ..Default::default()
        };
        let err =
            unsafe { NotifyServiceStatusChangeW(t.scm, SERVICE_NOTIFY_CREATED, &*t.scm_notify) };
        match WIN32_ERROR(err) {
            ERROR_SUCCESS => t.scm_armed = true,
            ERROR_SERVICE_NOTIFY_CLIENT_LAGGING if reopen_scm(t) => {}
            _ => return false,
        }
    }
    true
}

/// Show the service as gone and wait for another. The wait is armed
/// before the handle is closed, as the SCM does not delete the service
/// while it is open, so its creation again is not missed. False if the
/// tray cannot follow the SCM.
fn gone(t: &mut Tray) -> bool {
    let armed = arm(t);
    if let Some(service) = t.service.take() {
        _ = unsafe { CloseServiceHandle(service) };
    }
    t.running = false;
    show(t);
    armed
}

/// Open the service again and read its state, as the SCM asks when
/// the notifications lag behind. False if it is gone.
fn reopen(t: &mut Tray) -> bool {
    let Ok(service) = (unsafe { OpenServiceW(t.scm, SERVICE, SERVICE_QUERY_STATUS) }) else {
        return false;
    };
    if let Some(old) = t.service.replace(service) {
        _ = unsafe { CloseServiceHandle(old) };
    }
    let Some(running) = query_running(service) else {
        return false;
    };
    t.running = running;
    show(t);
    true
}

/// Wait for the service to leave the state shown, or to be deleted.
/// False if the tray cannot follow the SCM.
fn watch(t: &mut Tray) -> bool {
    loop {
        let Some(service) = t.service else {
            return true;
        };
        let state = if t.running {
            SERVICE_NOTIFY_STOPPED
        } else {
            SERVICE_NOTIFY_RUNNING
        };
        *t.notify = SERVICE_NOTIFY_2W {
            dwVersion: SERVICE_NOTIFY_STATUS_CHANGE,
            pfnNotifyCallback: Some(notified),
            pContext: t.hwnd.0,
            ..Default::default()
        };
        let err = unsafe {
            NotifyServiceStatusChangeW(service, state | SERVICE_NOTIFY_DELETE_PENDING, &*t.notify)
        };
        match WIN32_ERROR(err) {
            ERROR_SUCCESS => return true,
            ERROR_SERVICE_NOTIFY_CLIENT_LAGGING if reopen(t) => {}
            _ => return gone(t),
        }
    }
}

/// Look for the service, and follow it if there is one. The creation
/// of one is armed first, so that it is not missed in between. False if
/// the tray cannot follow the SCM.
fn find(t: &mut Tray) -> bool {
    if !arm(t) {
        return false;
    }
    let Ok(service) = (unsafe { OpenServiceW(t.scm, SERVICE, SERVICE_QUERY_STATUS) }) else {
        show(t);
        return true;
    };
    t.service = Some(service);
    let Some(running) = query_running(service) else {
        return gone(t);
    };
    t.running = running;
    show(t);
    watch(t)
}

/// Handle WM_SERVICE. False if the tray cannot follow the SCM.
fn on_service(t: &mut Tray) -> bool {
    let n = &*t.notify;
    let status = WIN32_ERROR(n.dwNotificationStatus);
    let deleted = n.dwNotificationTriggered & SERVICE_NOTIFY_DELETE_PENDING.0 != 0;
    let running = n.ServiceStatus.dwCurrentState == SERVICE_RUNNING;
    match status {
        ERROR_SUCCESS if !deleted => {
            t.running = running;
            show(t);
        }
        ERROR_SERVICE_NOTIFY_CLIENT_LAGGING if reopen(t) => {}
        _ => return gone(t),
    }
    watch(t)
}

/// Handle WM_SCM. False if the tray cannot follow the SCM.
fn on_scm(t: &mut Tray) -> bool {
    t.scm_armed = false;
    let n = &mut *t.scm_notify;
    if !n.pszServiceNames.is_null() {
        _ = unsafe { LocalFree(Some(HLOCAL(n.pszServiceNames.0.cast()))) };
        n.pszServiceNames = PWSTR::null();
    }
    match WIN32_ERROR(n.dwNotificationStatus) {
        ERROR_SUCCESS => {}
        ERROR_SERVICE_NOTIFY_CLIENT_LAGGING if reopen_scm(t) => {}
        _ => return false,
    }
    // Found in between by find; gone arms again.
    if t.service.is_some() {
        return true;
    }
    find(t)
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

fn menu(hwnd: HWND, x: i32, y: i32) {
    let Some((checking, job, ours, running)) =
        with_tray(|t| (t.checking, t.job, service::ours(t.scm), t.running))
    else {
        return;
    };
    let Ok(menu) = (unsafe { CreatePopupMenu() }) else {
        return;
    };
    // The default if they cannot be read; applying writes them anew.
    let settings = Settings::load().unwrap_or_default();
    let busy = |b: bool| if b { MF_STRING | MF_GRAYED } else { MF_STRING };

    // Off is no service at all; a stopped one is turned on again.
    let (label, toggle) = if ours.is_some() && running {
        (w!("Turn off"), Job::Off)
    } else {
        (w!("Turn on"), Job::On)
    };
    // A service of another copy is left alone.
    let flags = busy(job.is_some() || ours == Some(false));
    _ = unsafe { AppendMenuW(menu, flags, ID_TOGGLE, label) };
    let checked = if settings.autottl {
        MF_CHECKED
    } else {
        MF_UNCHECKED
    };
    let label = w!("Fake packets (auto TTL)");
    _ = unsafe { AppendMenuW(menu, flags | checked, ID_AUTOTTL, label) };
    _ = unsafe { AppendMenuW(menu, MF_SEPARATOR, 0, None) };
    let label = if checking {
        w!("Checking for updates...")
    } else {
        w!("Check for updates")
    };
    _ = unsafe { AppendMenuW(menu, busy(checking), ID_UPDATE, label) };
    _ = unsafe { AppendMenuW(menu, busy(job.is_some()), ID_EXIT, w!("Exit")) };

    // So that the menu closes when clicked away from.
    _ = unsafe { SetForegroundWindow(hwnd) };
    let flags = TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON;
    let id = unsafe { TrackPopupMenuEx(menu, flags.0, x, y, hwnd, None) };
    _ = unsafe { PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0)) };
    _ = unsafe { DestroyMenu(menu) };

    match id.0 as usize {
        ID_TOGGLE => start(hwnd, toggle),
        ID_AUTOTTL => {
            let autottl = !settings.autottl;
            start(hwnd, Job::Apply(Settings { autottl }));
        }
        ID_UPDATE if with_tray(|t| t.checking = true).is_some() => check(hwnd),
        // Off first, unless the service is not ours to turn off.
        ID_EXIT if ours == Some(true) => start(hwnd, Job::Exit),
        ID_EXIT => {
            _ = unsafe { DestroyWindow(hwnd) };
        }
        _ => {}
    }
}

/// Run `job` elevated, unless another runs.
fn start(hwnd: HWND, job: Job) {
    let free = with_tray(|t| t.job.is_none() && t.job.replace(job).is_none());
    if free != Some(true) {
        return;
    }
    match elevate(hwnd, &job.params()) {
        Ok(Some(process)) => wait_job(hwnd, process),
        Ok(None) => {
            with_tray(|t| t.job = None);
        }
        Err(e) => {
            with_tray(|t| t.job = None);
            let text = format!("Cannot run DPIBreak elevated:\n\n{e:#}");
            message(Some(hwnd), &text, MB_ICONWARNING);
        }
    }
}

/// Wait for a job on another thread, which posts WM_DONE.
fn wait_job(hwnd: HWND, process: HANDLE) {
    let (hwnd, process) = (hwnd.0 as usize, process.0 as usize);
    std::thread::spawn(move || {
        let process = HANDLE(process as *mut c_void);
        let mut code = 1;
        unsafe {
            WaitForSingleObject(process, INFINITE);
            _ = GetExitCodeProcess(process, &mut code);
            _ = CloseHandle(process);
            _ = PostMessageW(
                Some(HWND(hwnd as *mut c_void)),
                WM_DONE,
                WPARAM(code as usize),
                LPARAM(0),
            );
        }
    });
}

/// Run `job`, elevated with `/on`, `/off` or `/apply`, and return the exit
/// code. It shows why it fails, as the tray does not.
pub fn elevated(job: impl FnOnce() -> anyhow::Result<()>, what: &str) -> i32 {
    match job() {
        Ok(()) => 0,
        Err(e) => {
            let text = format!("Cannot {what} DPIBreak:\n\n{e:#}");
            message(None, &text, MB_ICONWARNING);
            1
        }
    }
}

/// Check for an update on another thread, which posts WM_UPDATE.
fn check(hwnd: HWND) {
    let hwnd = hwnd.0 as usize;
    std::thread::spawn(move || {
        let checked = Box::into_raw(Box::new(update::check()));
        let posted = unsafe {
            PostMessageW(
                Some(HWND(hwnd as *mut c_void)),
                WM_UPDATE,
                WPARAM(0),
                LPARAM(checked as isize),
            )
        };
        if posted.is_err() {
            drop(unsafe { Box::from_raw(checked) });
        }
    });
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
            match elevate(hwnd, &"/update".into()) {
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
fn elevate(hwnd: HWND, params: &HSTRING) -> anyhow::Result<Option<HANDLE>> {
    let exe = HSTRING::from(std::env::current_exe()?.as_os_str());
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(exe.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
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
        WM_SERVICE | WM_SCM => {
            let handle = if msg == WM_SERVICE {
                on_service
            } else {
                on_scm
            };
            if with_tray(handle) == Some(false) {
                _ = unsafe { DestroyWindow(hwnd) };
            }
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
        WM_UPDATE => {
            let checked = unsafe { Box::from_raw(lparam.0 as *mut Checked) };
            on_update(hwnd, *checked);
        }
        WM_DONE => {
            let job = with_tray(|t| t.job.take()).flatten();
            if job == Some(Job::Exit) && wparam.0 == 0 {
                _ = unsafe { DestroyWindow(hwnd) };
            }
        }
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
                if let Some(service) = t.service {
                    _ = unsafe { CloseServiceHandle(service) };
                }
                _ = unsafe { CloseServiceHandle(t.scm) };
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

pub fn run() {
    if crate::unelevate::restart() {
        return;
    }
    // One per session. The handle is left to close at exit.
    let mutex = unsafe { CreateMutexW(None, false, w!("Local\\DPIBreakTray")) };
    if mutex.is_err() || unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        return;
    }

    let access = SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE;
    let Ok(scm) = (unsafe { OpenSCManagerW(None, None, access) }) else {
        return;
    };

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

    let mut t = Tray {
        hwnd,
        scm,
        service: None,
        notify: Box::default(),
        scm_notify: Box::default(),
        scm_armed: false,
        running: false,
        checking: false,
        job: None,
        on: load_icon(instance, ICON_ON),
        off: load_icon(instance, ICON_OFF),
    };
    add(&t);
    let ok = find(&mut t);
    TRAY.set(Some(t));
    if !ok {
        _ = unsafe { DestroyWindow(hwnd) };
    }

    let mut msg = MSG::default();
    loop {
        while unsafe { PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE) }.as_bool() {
            if msg.message == WM_QUIT {
                return;
            }
            unsafe { DispatchMessageW(&msg) };
        }
        // Alertable, so that the notification callbacks run here.
        unsafe {
            MsgWaitForMultipleObjectsEx(
                None,
                INFINITE,
                QS_ALLINPUT,
                MWMO_ALERTABLE | MWMO_INPUTAVAILABLE,
            )
        };
    }
}
