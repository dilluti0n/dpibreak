// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! The DPIBreakManager service. It runs as SYSTEM from boot on, and
//! runs dpibreak.exe as its child while DPIBreak is on, so that the
//! tray and other programs can turn it on and off, and set its options,
//! without elevation. See pipe.rs for how they ask.
//!
//! It runs only the dpibreak.exe next to it, which must therefore be
//! where only administrators write.

use crate::pipe::{Connection, Server, State, Status};
use crate::settings::{self, Options};
use anyhow::{Context, Result, bail};
use std::ffi::c_void;
use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR,
};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows::Win32::System::Threading::DETACHED_PROCESS;
use windows::core::{PWSTR, w};

/// How long dpibreak.exe may take to run, and to stop.
const START_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_TIMEOUT: Duration = Duration::from_secs(10);
/// How often to look whether a client that watches is still there.
const WATCH_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Inner {
    /// dpibreak.exe, with a number to tell it from later ones.
    child: Option<(u64, Child)>,
    children: u64,
    options: Options,
    /// Why there is no child although there should be one.
    error: Option<String>,
    /// Counts the changes of the status.
    version: u64,
}

struct Manager {
    exe: PathBuf,
    /// Held while dpibreak.exe starts or stops, so that requests are
    /// done one after another.
    inner: Mutex<Inner>,
    changed: Condvar,
}

impl Manager {
    fn new() -> Result<Self> {
        let exe = std::env::current_exe()?.with_file_name("dpibreak.exe");
        Ok(Manager {
            exe,
            inner: Mutex::default(),
            changed: Condvar::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("mutex poisoned")
    }

    fn notify(&self, inner: &mut Inner) {
        inner.version += 1;
        self.changed.notify_all();
    }

    fn command(&self, options: &Options) -> Command {
        let mut command = Command::new(&self.exe);
        command
            .args(settings::args(options))
            // Without a console, it gets no CTRL_LOGOFF_EVENT.
            .creation_flags(DETACHED_PROCESS.0)
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        command
    }

    /// Have dpibreak.exe itself check `options`. It parses them in
    /// order, so it gets to --help only if they are right.
    fn check(&self, options: &Options) -> Result<()> {
        let output = self
            .command(options)
            .arg("--help")
            .output()
            .context("cannot run dpibreak.exe")?;
        if !output.status.success() {
            let output = String::from_utf8_lossy(&output.stdout).into_owned();
            bail!("{}", why(output.lines().filter_map(error_of)));
        }
        Ok(())
    }

    /// Run dpibreak.exe, and wait until it runs.
    fn start(self: &Arc<Self>, inner: &mut Inner) -> Result<()> {
        let started = self.start_1(inner);
        inner.error = started.as_ref().err().map(|e| format!("{e:#}"));
        started
    }

    fn start_1(self: &Arc<Self>, inner: &mut Inner) -> Result<()> {
        let mut child = self
            .command(&inner.options)
            .arg("--until-eof")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("cannot run dpibreak.exe")?;
        let stdout = child.stdout.take().context("no stdout")?;
        inner.children += 1;
        let id = inner.children;

        let (tx, rx) = channel();
        let manager = self.clone();
        std::thread::spawn(move || manager.follow(id, stdout, tx));
        let started = match rx.recv_timeout(START_TIMEOUT) {
            Ok(started) => started,
            Err(_) => Err("dpibreak.exe did not start in time".into()),
        };
        if let Err(e) = started {
            _ = child.kill();
            _ = child.wait();
            bail!("{e}");
        }
        inner.child = Some((id, child));
        Ok(())
    }

    /// Read the output of child `id` until it ends.
    fn follow(&self, id: u64, stdout: ChildStdout, started: Sender<Result<(), String>>) {
        let mut errors = Vec::new();
        // Its log need not be UTF-8.
        for line in BufReader::new(stdout).split(b'\n').map_while(Result::ok) {
            let line = String::from_utf8_lossy(&line);
            if line.trim_end() == "running" {
                _ = started.send(Ok(()));
            } else if let Some(error) = error_of(&line) {
                errors.push(error.to_string());
            }
        }
        let error = why(errors.iter().map(String::as_str));
        _ = started.send(Err(error.clone()));

        // Not if it was stopped, or never ran.
        let mut inner = self.lock();
        if let Some((_, mut child)) = inner.child.take_if(|(i, _)| *i == id) {
            _ = child.wait();
            inner.error = Some(error);
            self.notify(&mut inner);
        }
    }

    fn stop(&self, inner: &mut Inner) {
        inner.error = None;
        let Some((_, mut child)) = inner.child.take() else {
            return;
        };
        // It stops at the end of its stdin.
        drop(child.stdin.take());
        let start = Instant::now();
        while start.elapsed() < STOP_TIMEOUT {
            if !matches!(child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        _ = child.kill();
        _ = child.wait();
    }

    /// Read the options, and start dpibreak.exe if it was on.
    fn restore(self: &Arc<Self>) {
        let mut inner = self.lock();
        let loaded = settings::load().map(|options| inner.options = options);
        if settings::enabled() {
            match loaded {
                Ok(()) => _ = self.start(&mut inner),
                Err(e) => inner.error = Some(format!("{e:#}")),
            }
        }
        self.notify(&mut inner);
    }

    fn on(self: &Arc<Self>) -> Result<()> {
        let mut inner = self.lock();
        let done = if inner.child.is_some() {
            Ok(())
        } else {
            settings::load().and_then(|options| {
                inner.options = options;
                self.start(&mut inner)
            })
        };
        let done = done.and_then(|()| settings::set_enabled(true));
        if done.is_err() && !settings::enabled() {
            // Stays off, and the caller hears why.
            self.stop(&mut inner);
        }
        self.notify(&mut inner);
        done
    }

    fn off(&self) -> Result<()> {
        let mut inner = self.lock();
        self.stop(&mut inner);
        self.notify(&mut inner);
        settings::set_enabled(false)
    }

    /// Change the options, all or none.
    fn set(self: &Arc<Self>, changes: &str) -> Result<()> {
        let mut inner = self.lock();
        let old = settings::load()?;
        let mut new = old.clone();
        settings::change(&mut new, changes)?;
        self.check(&new)?;
        settings::save(&old, &new)?;

        let running = inner.child.is_some();
        // One that failed may run with the new options.
        let start = running || inner.error.is_some();
        inner.options = new.clone();
        let mut done = Ok(());
        if start {
            self.stop(&mut inner);
            done = self.start(&mut inner);
        }
        if done.is_err() && running {
            settings::save(&new, &old)?;
            inner.options = old;
            _ = self.start(&mut inner);
        }
        self.notify(&mut inner);
        done
    }

    fn serve(self: &Arc<Self>, client: &Connection) -> Result<()> {
        let request = client.read()?;
        let done = match request.split_once(' ').unwrap_or((&request, "")) {
            ("on", "") => self.on(),
            ("off", "") => self.off(),
            ("set", changes) => self.set(changes),
            ("watch", "") => return self.watch(client),
            _ => Err(anyhow::anyhow!("unknown request")),
        };
        client.reply(&done)
    }

    /// Send the status now and when it changes, until `client` leaves.
    fn watch(&self, client: &Connection) -> Result<()> {
        let mut sent = None;
        while client.alive() {
            let (inner, _) = self
                .changed
                .wait_timeout_while(self.lock(), WATCH_INTERVAL, |i| sent == Some(i.version))
                .expect("mutex poisoned");
            if sent != Some(inner.version) {
                sent = Some(inner.version);
                let status = status(&inner);
                drop(inner);
                client.send(&status)?;
            }
        }
        Ok(())
    }
}

fn status(inner: &Inner) -> Status {
    Status {
        state: match (&inner.child, &inner.error) {
            (Some(_), _) => State::On,
            (None, Some(_)) => State::Failed,
            (None, None) => State::Off,
        },
        options: inner
            .options
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect(),
        error: inner.error.clone().unwrap_or_default(),
    }
}

/// The message of a line of the log of dpibreak.exe, if an error.
fn error_of(line: &str) -> Option<&str> {
    line.split_once("[ERROR] ").map(|(_, e)| e.trim())
}

fn why<'a>(errors: impl Iterator<Item = &'a str>) -> String {
    let errors: Vec<_> = errors.collect();
    if errors.is_empty() {
        return "dpibreak.exe exited".into();
    }
    errors.join("; ")
}

static STOP: OnceLock<Sender<()>> = OnceLock::new();

unsafe extern "system" fn handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(stop) = STOP.get() {
                _ = stop.send(());
            }
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => ERROR_CALL_NOT_IMPLEMENTED.0,
    }
}

fn report(handle: SERVICE_STATUS_HANDLE, state: SERVICE_STATUS_CURRENT_STATE, code: u32) {
    let pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
    let mut status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwWaitHint: if pending {
            (START_TIMEOUT + STOP_TIMEOUT).as_millis() as u32
        } else {
            0
        },
        ..Default::default()
    };
    if state == SERVICE_RUNNING {
        status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    }
    if code != 0 {
        status.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR.0;
        status.dwServiceSpecificExitCode = code;
    }
    _ = unsafe { SetServiceStatus(handle, &status) };
}

fn manage(handle: SERVICE_STATUS_HANDLE, stop: Receiver<()>) -> Result<()> {
    let manager = Arc::new(Manager::new()?);
    let mut server = Server::new()?;
    report(handle, SERVICE_RUNNING, 0);
    manager.restore();

    let m = manager.clone();
    std::thread::spawn(move || {
        loop {
            match server.accept() {
                Ok(client) => {
                    let m = m.clone();
                    std::thread::spawn(move || _ = m.serve(&client));
                }
                Err(_) => std::thread::sleep(Duration::from_secs(1)),
            }
        }
    });

    _ = stop.recv();
    report(handle, SERVICE_STOP_PENDING, 0);
    // DPIBreak stays enabled, to run again with the service.
    manager.stop(&mut manager.lock());
    Ok(())
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let (tx, rx) = channel();
    _ = STOP.set(tx);
    // The name is ignored for SERVICE_WIN32_OWN_PROCESS.
    let Ok(handle) = (unsafe { RegisterServiceCtrlHandlerExW(w!(""), Some(handler), None) }) else {
        std::process::exit(1);
    };
    report(handle, SERVICE_START_PENDING, 0);
    let code = u32::from(manage(handle, rx).is_err());
    report(handle, SERVICE_STOPPED, code);
}

/// Run as the service, with `/managerservice`.
pub fn run() -> Result<()> {
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(w!("").as_ptr() as *mut u16),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // Returns after the service reported STOPPED.
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
        .context("/managerservice must be started by the service control manager")
}
