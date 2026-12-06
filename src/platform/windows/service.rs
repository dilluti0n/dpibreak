// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! `-d`: run as a Windows service.
//!
//! The service reports RUNNING only after WinDivert is open, and
//! STOPPED only after run() has closed it, so that the state the SCM
//! shows matches what the service does. A failure is left in the exit
//! code of the service.

use anyhow::{Context, Result};
use log::{error, warn};
use std::ffi::c_void;
use std::sync::Mutex;
use windows::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR,
};
use windows::Win32::System::Services::*;
use windows::core::{PWSTR, w};

const WAIT_HINT_MS: u32 = 10_000;

struct Status {
    handle: SERVICE_STATUS_HANDLE,
    status: SERVICE_STATUS,
}

// The handle is only passed to SetServiceStatus, which any thread may
// call.
unsafe impl Send for Status {}

/// None unless the process runs as a service.
static STATUS: Mutex<Option<Status>> = Mutex::new(None);

/// Report `state` to the SCM. A nonzero `code` is reported as the
/// service specific exit code. Nothing is reported once STOPPED was.
fn set_state(state: SERVICE_STATUS_CURRENT_STATE, code: u32) {
    let mut guard = STATUS.lock().expect("mutex poisoned");
    let Some(s) = guard.as_mut() else {
        return;
    };
    let st = &mut s.status;
    if st.dwCurrentState == SERVICE_STOPPED {
        return;
    }

    let pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
    st.dwCurrentState = state;
    st.dwControlsAccepted = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    st.dwCheckPoint = if pending { st.dwCheckPoint + 1 } else { 0 };
    st.dwWaitHint = if pending { WAIT_HINT_MS } else { 0 };
    if code != 0 {
        st.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR.0;
        st.dwServiceSpecificExitCode = code;
    }

    if let Err(e) = unsafe { SetServiceStatus(s.handle, st) } {
        warn!("SetServiceStatus: {e}");
    }
}

/// Tell the SCM that the service is up. Does nothing outside a service.
pub fn set_running() {
    set_state(SERVICE_RUNNING, 0);
}

unsafe extern "system" fn handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            // run() returns once the handles are shut down; then
            // service_main() reports STOPPED.
            set_state(SERVICE_STOP_PENDING, 0);
            super::shutdown_all();
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => ERROR_CALL_NOT_IMPLEMENTED.0,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    // The name is ignored for SERVICE_WIN32_OWN_PROCESS.
    let handle = match unsafe { RegisterServiceCtrlHandlerExW(w!(""), Some(handler), None) } {
        Ok(h) => h,
        Err(e) => {
            error!("RegisterServiceCtrlHandlerExW: {e}");
            std::process::exit(1);
        }
    };
    *STATUS.lock().expect("mutex poisoned") = Some(Status {
        handle,
        status: SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: SERVICE_START_PENDING,
            ..Default::default()
        },
    });
    set_state(SERVICE_START_PENDING, 0);

    let code = match super::run() {
        Ok(()) => 0,
        Err(e) => {
            error!("{e:#}");
            1
        }
    };
    set_state(SERVICE_STOPPED, code);
}

/// Run the service until it stops.
pub fn run() -> Result<()> {
    // The name is ignored for SERVICE_WIN32_OWN_PROCESS, but must not
    // be null.
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(w!("").as_ptr() as *mut u16),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];

    // Returns after the service reported STOPPED.
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
        .context("-d must be started by the service control manager")
}
