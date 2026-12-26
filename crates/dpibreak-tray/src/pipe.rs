// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! How the tray and `/on`, `/off` and `/set` talk to the manager.
//!
//! A client connects, sends one line and gets one back: `ok`, or
//! `error` and why. For `watch` it gets a [`Status`] line at once and
//! at each change instead. Only the programs of one release talk to
//! each other here, so this may change at any time.

use anyhow::{Context, Result, bail, ensure};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, LocalFree,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    WinLocalSystemSid,
};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_GENERIC_READ, FILE_WRITE_DATA, FlushFileBuffers,
    PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, PeekNamedPipe,
};
use windows::core::HSTRING;

/// Only administrators can make a pipe below this prefix, so no other
/// program can take the name first.
const NAME: &str = r"\\.\pipe\ProtectedPrefix\Administrators\DPIBreak\manager";
/// FILE_GENERIC_READ | FILE_WRITE_DATA. Not GENERIC_WRITE, which would
/// let a client make another instance of the pipe.
const ACCESS: u32 = FILE_GENERIC_READ.0 | FILE_WRITE_DATA.0;
const LINE_LIMIT: u64 = 1024;
/// How long to wait for a free instance of the pipe.
const BUSY_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum State {
    On,
    Off,
    /// To be on, but dpibreak.exe does not run.
    Failed,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Status {
    pub state: State,
    /// As `name=value`.
    pub options: Vec<String>,
    /// Why the state is Failed.
    pub error: String,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let state = match self.state {
            State::On => "on",
            State::Off => "off",
            State::Failed => "failed",
        };
        let error = one_line(&self.error);
        write!(f, "{state}\t{}\t{error}", self.options.join(" "))
    }
}

impl std::str::FromStr for Status {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let mut fields = s.trim_end_matches(['\r', '\n']).splitn(3, '\t');
        let mut field = || fields.next().context("short status");
        Ok(Status {
            state: match field()? {
                "on" => State::On,
                "off" => State::Off,
                "failed" => State::Failed,
                s => bail!("unknown state {s}"),
            },
            options: field()?.split_whitespace().map(Into::into).collect(),
            error: field()?.to_string(),
        })
    }
}

/// The manager cannot be reached.
#[derive(Debug)]
pub struct Unavailable;

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "cannot reach the DPIBreakManager service")
    }
}

fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn handle(pipe: &File) -> HANDLE {
    HANDLE(pipe.as_raw_handle())
}

/// Whether the manager, rather than another program, made `pipe`.
fn made_by_system(pipe: &File) -> Result<bool> {
    let mut owner = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        GetSecurityInfo(
            handle(pipe),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut sd),
        )
        .ok()?;
        let system = IsWellKnownSid(owner, WinLocalSystemSid).as_bool();
        _ = LocalFree(Some(HLOCAL(sd.0)));
        Ok(system)
    }
}

fn connect() -> Result<File> {
    let start = Instant::now();
    let pipe = loop {
        let pipe = OpenOptions::new()
            .access_mode(ACCESS)
            // The manager may learn who we are, but not act as us.
            .security_qos_flags(SECURITY_IDENTIFICATION.0)
            .open(NAME);
        match pipe {
            Err(e)
                if e.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32)
                    && start.elapsed() < BUSY_TIMEOUT =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            pipe => break pipe.context(Unavailable)?,
        }
    };
    ensure!(made_by_system(&pipe)?, "the pipe is not of the manager");
    Ok(pipe)
}

/// Have the manager do `line`, and wait until it is done.
pub fn request(line: &str) -> Result<()> {
    let mut pipe = connect()?;
    pipe.write_all(format!("{line}\n").as_bytes())?;
    let mut reply = String::new();
    BufReader::new(pipe).read_line(&mut reply)?;
    match reply.trim_end().split_once(' ') {
        None if reply.trim_end() == "ok" => Ok(()),
        Some(("error", e)) => bail!("{e}"),
        _ => bail!("the manager stopped before it answered"),
    }
}

pub struct Watch(BufReader<File>);

/// Follow the status of the manager.
pub fn watch() -> Result<Watch> {
    let mut pipe = connect()?;
    pipe.write_all(b"watch\n")?;
    Ok(Watch(BufReader::new(pipe)))
}

impl Watch {
    /// Wait for the next status; the first is the current one.
    pub fn next(&mut self) -> Result<Status> {
        let mut line = String::new();
        self.0.read_line(&mut line)?;
        line.parse()
    }
}

/// The manager's end of a connection.
pub struct Connection(File);

impl Connection {
    pub fn read(&self) -> Result<String> {
        let mut line = String::new();
        BufReader::new(&self.0)
            .take(LINE_LIMIT)
            .read_line(&mut line)?;
        ensure!(line.ends_with('\n'), "request too long or cut");
        Ok(line.trim_end().to_string())
    }

    pub fn reply(&self, result: &Result<()>) -> Result<()> {
        let line = match result {
            Ok(()) => "ok".to_string(),
            Err(e) => format!("error {}", one_line(&format!("{e:#}"))),
        };
        (&self.0).write_all(format!("{line}\n").as_bytes())?;
        // Until the client has read it.
        unsafe { FlushFileBuffers(handle(&self.0)) }?;
        Ok(())
    }

    pub fn send(&self, status: &Status) -> Result<()> {
        Ok((&self.0).write_all(format!("{status}\n").as_bytes())?)
    }

    pub fn alive(&self) -> bool {
        unsafe { PeekNamedPipe(handle(&self.0), None, 0, None, None, None) }.is_ok()
    }
}

pub struct Server {
    sd: PSECURITY_DESCRIPTOR,
    next: File,
}

// The security descriptor is only read, and never freed.
unsafe impl Send for Server {}

impl Server {
    /// Fails if the pipe is already there.
    pub fn new() -> Result<Self> {
        // SYSTEM owns it. Whoever is logged on at this machine, and
        // administrators, may use it but not add instances.
        let sddl = format!("O:SYG:SYD:P(A;;FA;;;SY)(A;;{ACCESS:#x};;;IU)(A;;{ACCESS:#x};;;BA)");
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }?;
        let next = instance(sd, true)?;
        Ok(Server { sd, next })
    }

    /// Wait for a client.
    pub fn accept(&mut self) -> Result<Connection> {
        match unsafe { ConnectNamedPipe(handle(&self.next), None) } {
            // It connected before the call.
            Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => {}
            // Also if it has left already; reading fails then.
            _ => {}
        }
        let next = instance(self.sd, false)?;
        Ok(Connection(std::mem::replace(&mut self.next, next)))
    }
}

fn instance(sd: PSECURITY_DESCRIPTOR, first: bool) -> Result<File> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    let mut mode = PIPE_ACCESS_DUPLEX;
    if first {
        mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let pipe = unsafe {
        CreateNamedPipeW(
            &HSTRING::from(NAME),
            mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            LINE_LIMIT as u32,
            LINE_LIMIT as u32,
            0,
            Some(&attributes),
        )
    };
    if pipe.is_invalid() {
        return Err(windows::core::Error::from_thread()).context("cannot make the pipe");
    }
    Ok(unsafe { File::from_raw_handle(pipe.0) })
}

#[cfg(test)]
mod tests {
    use super::{State, Status};

    #[test]
    fn status() {
        for status in [
            Status {
                state: State::On,
                options: vec!["fake-autottl=true".into(), "segment-order=0,1".into()],
                error: String::new(),
            },
            Status {
                state: State::Failed,
                options: vec![],
                error: "cannot open windivert".into(),
            },
        ] {
            let line = format!("{status}\n");
            assert_eq!(line.parse::<Status>().unwrap(), status);
        }
        assert!("".parse::<Status>().is_err());
        assert!("bogus\t\t".parse::<Status>().is_err());
    }
}
