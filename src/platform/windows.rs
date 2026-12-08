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

mod gpg;
pub mod service;
pub mod update;

use crate::{opt, pkt};
use anyhow::{Context, Result, bail};
use log::{debug, info, warn};
use std::sync::{Arc, Condvar, LazyLock, Mutex, OnceLock};
use std::thread;
use std::time::Instant;
use windivert::prelude::{WinDivertError, WinDivertRecvError, WinDivertShutdownMode};
use windivert::{WinDivert, layer::NetworkLayer, prelude};
use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE};
use windows::Win32::System::Threading::CreateMutexW;
use windows::core::w;

pub fn pause() {
    println!("Press any key to exit...");

    unsafe extern "C" {
        fn _getch() -> i32;
    }
    unsafe {
        _getch();
    }
}

static RECV_HANDLES: LazyLock<Mutex<Vec<Arc<WinDivert<NetworkLayer>>>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

fn open_recv_handle(
    filter: &str,
    flags: prelude::WinDivertFlags,
) -> Result<Arc<WinDivert<NetworkLayer>>> {
    let h = Arc::new(open_handle(filter, flags)?);
    RECV_HANDLES.lock().expect("mutex poisoned").push(h.clone());
    Ok(h)
}

fn shutdown_all() {
    for h in RECV_HANDLES.lock().expect("mutex poisoned").iter() {
        if let Err(e) = h.shutdown(WinDivertShutdownMode::Both) {
            warn!("windivert: shutdown: {e}");
        }
    }
}

fn cleanup_all() {
    let handles: Vec<_> = RECV_HANDLES.lock().unwrap().drain(..).collect();
    for h in handles {
        match Arc::try_unwrap(h) {
            Ok(mut wd) => {
                _ = wd.close(windivert::CloseAction::Nothing);
            }
            Err(_still_shared) => {
                warn!("windivert: handle still referenced, skipping close");
            }
        }
    }
}

fn open_handle(filter: &str, flags: prelude::WinDivertFlags) -> Result<WinDivert<NetworkLayer>> {
    let h = WinDivert::network(filter, 0, flags)
        .with_context(|| format!("windivert: cannot open {filter}"))?;
    info!("windivert: open filter {filter}");
    Ok(h)
}

static SEND_HANDLE: OnceLock<Mutex<WinDivert<NetworkLayer>>> = OnceLock::new();

fn send_handle() -> &'static Mutex<WinDivert<NetworkLayer>> {
    SEND_HANDLE.get().expect("send handle not open")
}

fn close_send_handle() {
    if let Some(m) = SEND_HANDLE.get()
        && let Ok(mut wd) = m.lock()
        && let Err(e) = wd.close(windivert::CloseAction::Nothing)
    {
        warn!("windivert: close send handle: {e}");
    }
}

fn send_to_raw_1(pkt: &[u8]) -> Result<()> {
    use windivert::*;

    let mut p = unsafe { packet::WinDivertPacket::<NetworkLayer>::new(pkt.to_vec()) };

    p.address.set_outbound(true);
    p.address.set_ip_checksum(false);
    p.address.set_tcp_checksum(false); // For badsum; anyway it is already calculated
    p.address.set_impostor(true); // to prevent inf loop

    send_handle().lock().expect("mutex poisoned").send(&p)?;

    Ok(())
}

pub fn send_to_raw(pkt: &[u8], _dst: std::net::IpAddr, _mark: u32) -> Result<()> {
    send_to_raw_1(pkt)
}

#[derive(Default)]
struct DelayState {
    dq: pkt::DelayQueue,
    stop: bool,
}

/// Packets to be sent later, shared with the thread that sends them.
#[derive(Default)]
struct Delayed {
    state: Mutex<DelayState>,
    /// Notified when a packet is queued or the thread is to stop.
    cv: Condvar,
}

/// Send the packets on `d` when due, until told to stop.
fn send_delayed(d: &Delayed) {
    let mut st = d.state.lock().expect("mutex poisoned");
    while !st.stop {
        let now = Instant::now();
        while let Some((pkt, _, _)) = st.dq.peek_due(now) {
            if let Err(e) = send_to_raw_1(pkt) {
                warn!("send_to_raw: {e}");
            }
            st.dq.pop();
        }
        st = match st.dq.next_at() {
            Some(at) => {
                let timeout = at.saturating_duration_since(Instant::now());
                d.cv.wait_timeout(st, timeout).expect("mutex poisoned").0
            }
            None => d.cv.wait(st).expect("mutex poisoned"),
        };
    }
}

macro_rules! recv_loop {
    ($handle:expr, $pkt:ident => $body:expr) => {
        let mut buf = vec![0u8; 65536];
        loop {
            match $handle.recv(Some(&mut buf)) {
                Ok($pkt) => $body,
                // Check if it is shutdowned with WinDivertShutdown()
                Err(WinDivertError::Recv(WinDivertRecvError::NoData)) => {
                    info!("windivert: recv shutdown");
                    break;
                }
                Err(e) => {
                    warn!("windivert: recv: {}", e);
                }
            }
        }
    };
}

pub fn install_ctrl_handler() {
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    unsafe extern "system" fn sighandler(ctrl_type: u32) -> i32 {
        // CTRL_C_EVENT=0, CTRL_BREAK_EVENT=1, CTRL_CLOSE_EVENT=2,
        // CTRL_LOGOFF_EVENT=5, CTRL_SHUTDOWN_EVENT=6
        match ctrl_type {
            0 | 1 | 5 | 6 => {
                shutdown_all();
                1
            }
            2 => {
                shutdown_all();

                // When the user closes the console window by clicking the 'X' button,
                // Windows terminates the process immediately after the thread ends;
                // therefore, the program must wait at this point for `close_all` to
                // execute.
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(30));
                }
            }
            _ => 0, // FALSE
        }
    }

    let ok = unsafe { SetConsoleCtrlHandler(Some(sighandler), 1) };
    if ok == 0 {
        warn!("SetConsoleCtrlHandler() failed");
    }

    info!("cleanup handler installed");
}

/// Touch windivert service to avoid Error 1058 on WinDivertOpen()
/// See https://github.com/basil00/WinDivert/issues/406
fn touch_windivert() {
    use windows::Win32::System::Services::*;
    use windows::core::w;

    unsafe {
        match OpenSCManagerW(None, None, SC_MANAGER_CONNECT) {
            Ok(scm) => {
                match OpenServiceW(scm, w!("WinDivert"), SERVICE_QUERY_STATUS) {
                    Ok(svc) => {
                        info!("Touched WinDivert service");

                        // I really dont know why, but just opening
                        // the handle is not enough. Performing the
                        // exact action executed by `sc query
                        // windivert` resolves the bad state issue
                        // described on the link above.
                        let mut status = SERVICE_STATUS::default();
                        let q = QueryServiceStatus(svc, &mut status);
                        debug!(
                            "OpenService ok, query={:?}, state={:?}",
                            q, status.dwCurrentState
                        );
                        _ = CloseServiceHandle(svc);
                    }
                    Err(e) => {
                        debug!("No service is good service. OpenService failed: {:?}", e);
                    }
                }
                _ = CloseServiceHandle(scm);
            }
            Err(e) => debug!("OpenSCManager failed: {:?}", e),
        }
    }
}

/// Holds `Global\DPIBreak` until dropped.
struct Instance(HANDLE);

impl Drop for Instance {
    fn drop(&mut self) {
        _ = unsafe { CloseHandle(self.0) };
    }
}

/// Make sure no other DPIBreak runs, such as the service and another in
/// a console, which would both divert the same packets.
fn lock_instance() -> Result<Instance> {
    let mutex = unsafe { CreateMutexW(None, false, w!("Global\\DPIBreak")) }
        .context("cannot create the instance mutex")?;
    let instance = Instance(mutex);
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        bail!("DPIBreak is already running");
    }
    Ok(instance)
}

pub fn run() -> Result<()> {
    // Released when run() returns, before the service reports STOPPED,
    // so that it can be started again at once.
    let _instance = lock_instance()?;
    touch_windivert();

    let flags = prelude::WinDivertFlags::new().set_send_only();
    _ = SEND_HANDLE.set(Mutex::new(open_handle("false", flags)?));

    let mut buf = Vec::<u8>::with_capacity(super::PACKET_SIZE_CAP);

    let sniff_thread = if opt::fake_autottl() {
        let handle = open_recv_handle(
            "!outbound and tcp and tcp.SrcPort == 443 and tcp.Syn and tcp.Ack",
            prelude::WinDivertFlags::new().set_sniff(),
        )?;
        Some(thread::spawn(move || {
            recv_loop!(handle, pkt => pkt::put_hop(&pkt.data));
        }))
    } else {
        None
    };

    let divert = open_recv_handle(
        concat!(
            "outbound and tcp and tcp.DstPort == 443",
            " ",
            "and tcp.Payload[0] == 22",
            " ",
            "and tcp.Payload[5] == 1 and !impostor"
        ),
        prelude::WinDivertFlags::new(),
    )?;

    let delayed = Arc::new(Delayed::default());
    let delay_thread = {
        let d = delayed.clone();
        thread::spawn(move || send_delayed(&d))
    };

    service::set_running();
    crate::splash!("{}", super::MESSAGE_AT_RUN);

    recv_loop!(divert, pkt => {
        let mut st = delayed.state.lock().expect("mutex poisoned");
        crate::handle_packet!(
            &pkt.data,
            0,
            &mut buf,
            &mut st.dq,
            handled => {},
            rejected => send_to_raw_1(&pkt.data)?
        );
        drop(st);
        delayed.cv.notify_one();
    });
    drop(divert);
    delayed.state.lock().expect("mutex poisoned").stop = true;
    delayed.cv.notify_one();
    if delay_thread.join().is_err() {
        warn!("join for delay thread failed: thread paniced");
    }
    if let Some(jh) = sniff_thread
        && jh.join().is_err()
    {
        warn!("join for sniff thread failed: thread paniced");
    }
    cleanup_all();
    close_send_handle();
    if let Err(e) = windivert::WinDivert::uninstall() {
        warn!("windivert: uninstall failed: {e}");
    }

    Ok(())
}

pub fn local_time() -> (i32, u8, u8, u8, u8, u8) {
    use std::mem::zeroed;
    #[allow(clippy::upper_case_acronyms)]
    #[repr(C)]
    struct SYSTEMTIME {
        y: u16,
        m: u16,
        _dow: u16,
        d: u16,
        h: u16,
        min: u16,
        s: u16,
        _ms: u16,
    }
    unsafe extern "system" {
        fn GetLocalTime(st: *mut SYSTEMTIME);
    }
    unsafe {
        let mut st: SYSTEMTIME = zeroed();
        GetLocalTime(&mut st);
        (
            st.y as i32,
            st.m as u8,
            st.d as u8,
            st.h as u8,
            st.min as u8,
            st.s as u8,
        )
    }
}
