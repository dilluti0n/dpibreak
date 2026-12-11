// SPDX-FileCopyrightText: 2025-2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

use log::{error, info, warn};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::{
    os::fd::{AsRawFd, OwnedFd},
    path::{Path, PathBuf},
    sync::LazyLock,
    time::Instant,
};

use anyhow::{Context, Result};
use socket2::{Domain, Protocol, Socket, Type};

mod rules;
mod rxring;
#[macro_use]
mod libc_s;
mod daemon;

use crate::opt;
use crate::pkt;

const PKG_NAME: &str = env!("CARGO_PKG_NAME");

fn path_from_env(name: &str, default: &str) -> PathBuf {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from(default), PathBuf::from)
}

static PID_FILE: LazyLock<PathBuf> =
    LazyLock::new(|| path_from_env("DPIBREAK_PID_FILE", "/run/dpibreak.pid"));
static LOG_FILE: LazyLock<PathBuf> =
    LazyLock::new(|| path_from_env("DPIBREAK_LOG_FILE", "/var/log/dpibreak.log"));

/// Returns `None` if the pid file is /dev/null, which skips the lock.
pub fn lock_pid_file() -> Result<Option<File>> {
    use libc_s::flock;

    if PID_FILE.as_path() == Path::new("/dev/null") {
        return Ok(None);
    }

    let pid_file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&*PID_FILE)?;

    if flock(pid_file.as_raw_fd(), libc::LOCK_NB | libc::LOCK_EX).is_err() {
        let existing_pid = std::fs::read_to_string(&*PID_FILE)?;
        anyhow::bail!(
            "Fail to lock {}: {PKG_NAME} already running with PID {}",
            PID_FILE.display(),
            existing_pid.trim()
        );
    }

    Ok(Some(pid_file))
}

pub fn write_pid_file(pid_file: Option<File>) -> Result<()> {
    let Some(pid_file) = pid_file else {
        return Ok(());
    };

    pid_file.set_len(0)?;
    writeln!(&pid_file, "{}", std::process::id())?;
    pid_file.sync_all()?;

    std::mem::forget(pid_file); // Tell std to do not close the file

    Ok(())
}

fn open_log_file() -> Result<File> {
    if let Some(dir) = LOG_FILE.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let log_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&*LOG_FILE)?;

    // Truncate only after the pid file is locked, so that a second
    // instance does not wipe the log of the running one.
    if log_file.metadata()?.is_file() {
        log_file.set_len(0)?;
    }

    Ok(log_file)
}

pub fn daemonize(pid_file: Option<File>) -> Result<()> {
    let log_file = open_log_file().with_context(|| LOG_FILE.display().to_string())?;
    let daemon = daemon::daemonize()?;

    write_pid_file(pid_file)?;
    daemon.ready(&log_file)?;

    info!("start as daemon: pid {}", std::process::id());

    Ok(())
}

pub fn exit_if_not_root() {
    if libc_s::geteuid() != 0 {
        error!("{PKG_NAME} must be run as root. Try sudo.");
        std::process::exit(3);
    }
}

static RAW4: LazyLock<Socket> = LazyLock::new(|| {
    let sock = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP)).expect("create raw4");

    sock.set_header_included_v4(true).expect("IP_HDRINCL");

    sock
});

static RAW6: LazyLock<Socket> = LazyLock::new(|| {
    let sock = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::TCP)).expect("create raw6");

    if let Err(e) = sock.set_header_included_v6(true) {
        warn!(
            "Failed to set IPV6_HDRINCL. Maybe old kernel version? IPv6 header manipulation disabled."
        );
        warn!("Cause: {e}");
    }

    sock
});

/// `mark` is the firewall mark of the packet being replaced. Keep it,
/// as policy routing (e.g. the network ID on Android) may depend on it.
pub fn send_to_raw(pkt: &[u8], dst: std::net::IpAddr, mark: u32) -> Result<()> {
    use std::net::*;

    let mark = mark | opt::mark().0;

    match dst {
        IpAddr::V4(dst) => {
            let addr = SocketAddr::from((dst, 0u16));

            RAW4.set_mark(mark)?;
            RAW4.send_to(pkt, &addr.into())?;
        }
        IpAddr::V6(dst) => {
            let addr = SocketAddr::from((dst, 0u16));

            RAW6.set_mark(mark)?;
            RAW6.send_to(pkt, &addr.into())?;
        }
    }

    Ok(())
}

fn open_nfqueue() -> Result<nfq::Queue> {
    use libc_s::{FcntlArg, fcntl};
    use std::os::fd::AsRawFd;

    let mut q = nfq::Queue::open()?;
    q.bind(opt::queue_num())?;
    info!("nfqueue: bound to queue number {}", opt::queue_num());

    // to check inturrupts
    let fd = q.as_raw_fd();
    let fl = fcntl(fd, FcntlArg::F_GETFL)?;
    fcntl(fd, FcntlArg::F_SETFL(fl | libc::O_NONBLOCK))?;

    Ok(q)
}

/// Open AF_PACKET RX ring for syn/ack packets
fn open_rxring() -> Result<rxring::RxRing> {
    use libc::sock_filter;
    use libc_s::{SockOpt, setsockopt};

    /// cBPF filter for TCP and sport=443 and SYN,ACK packets
    ///
    /// The socket is SOCK_DGRAM, so packets start at the IP header on
    /// every link type. Produced by compiling the following for DLT_RAW
    /// (e.g. with pcap_open_dead(3PCAP)), not for Ethernet as
    /// `tcpdump -dd` does by default:
    /// '(ip and tcp src port 443 and tcp[tcpflags] & (tcp-syn|tcp-ack)
    /// == (tcp-syn|tcp-ack)) or (ip6 and tcp src port 443 and ip6[53] &
    /// 0x12 == 0x12)'
    #[rustfmt::skip]
    const SYNACK_443_CBPF: &[sock_filter] = &[
        sock_filter { code: 0x30, jt: 0,  jf: 0,  k: 0x00000000 },
        sock_filter { code: 0x54, jt: 0,  jf: 0,  k: 0x000000f0 },
        sock_filter { code: 0x15, jt: 0,  jf: 10, k: 0x00000040 },
        sock_filter { code: 0x30, jt: 0,  jf: 0,  k: 0x00000009 },
        sock_filter { code: 0x15, jt: 0,  jf: 19, k: 0x00000006 },
        sock_filter { code: 0x28, jt: 0,  jf: 0,  k: 0x00000006 },
        sock_filter { code: 0x45, jt: 17, jf: 0,  k: 0x00001fff },
        sock_filter { code: 0xb1, jt: 0,  jf: 0,  k: 0x00000000 },
        sock_filter { code: 0x48, jt: 0,  jf: 0,  k: 0x00000000 },
        sock_filter { code: 0x15, jt: 0,  jf: 14, k: 0x000001bb },
        sock_filter { code: 0x50, jt: 0,  jf: 0,  k: 0x0000000d },
        sock_filter { code: 0x54, jt: 0,  jf: 0,  k: 0x00000012 },
        sock_filter { code: 0x15, jt: 10, jf: 11, k: 0x00000012 },
        sock_filter { code: 0x30, jt: 0,  jf: 0,  k: 0x00000000 },
        sock_filter { code: 0x54, jt: 0,  jf: 0,  k: 0x000000f0 },
        sock_filter { code: 0x15, jt: 0,  jf: 8,  k: 0x00000060 },
        sock_filter { code: 0x30, jt: 0,  jf: 0,  k: 0x00000006 },
        sock_filter { code: 0x15, jt: 0,  jf: 6,  k: 0x00000006 },
        sock_filter { code: 0x28, jt: 0,  jf: 0,  k: 0x00000028 },
        sock_filter { code: 0x15, jt: 0,  jf: 4,  k: 0x000001bb },
        sock_filter { code: 0x30, jt: 0,  jf: 0,  k: 0x00000035 },
        sock_filter { code: 0x54, jt: 0,  jf: 0,  k: 0x00000012 },
        sock_filter { code: 0x15, jt: 0,  jf: 1,  k: 0x00000012 },
        sock_filter { code: 0x6,  jt: 0,  jf: 0,  k: 0x00040000 },
        sock_filter { code: 0x6,  jt: 0,  jf: 0,  k: 0x00000000 },
    ];
    const BLOCK_SIZE: u32 = 4096 * 4; // 16 KB
    const BLOCK_NR: u32 = 4;

    /// tpacket_hdr and sockaddr_ll (~80) + ipv6(40) + tcp with options(60) = ~180
    const FRAME_SIZE: u32 = 256;

    let rx = rxring::RxRing::new(
        libc::SOCK_DGRAM,
        SYNACK_443_CBPF,
        BLOCK_SIZE,
        BLOCK_NR,
        FRAME_SIZE,
    )?;
    setsockopt(rx.as_raw_fd(), SockOpt::PACKET_IGNORE_OUTGOING(true))?;
    rx.bind((libc::ETH_P_ALL as u16).to_be(), 0)?;
    info!("rxring: initialized");

    Ok(rx)
}

/// open signalfd for SIGINT and SIGTERM
fn open_signalfd() -> Result<OwnedFd> {
    use libc::*;
    use std::os::fd::FromRawFd;

    // SAFETY: sigaddset fails only when signum is invalid
    unsafe {
        let mut mask: sigset_t = std::mem::zeroed();
        sigemptyset(&mut mask);
        sigaddset(&mut mask, SIGTERM);
        sigaddset(&mut mask, SIGINT);

        syscall!(pthread_sigmask(SIG_BLOCK, &mask, core::ptr::null_mut()))?;
        let raw = syscall!(signalfd(-1, &mask, 0))?;

        Ok(OwnedFd::from_raw_fd(raw))
    }
}

pub fn run() -> Result<()> {
    use super::PACKET_SIZE_CAP;
    use crate::handle_packet;

    let _rule = if opt::no_rules() {
        // The user routes ClientHello to the queue.
        info!(
            "rules: skipped (--no-rules); queue num {}, inject mark {}",
            opt::queue_num(),
            opt::mark()
        );
        None
    } else {
        // In case the previous execution was not cleaned properly
        _ = rules::nft_cleanup();
        _ = rules::ipt6_cleanup(false);
        _ = rules::ipt6_cleanup(true);

        Some(rules::install()?)
    };

    let sfd = open_signalfd()?;
    let mut q = open_nfqueue()?;
    let mut rx = if opt::fake_autottl() {
        Some(open_rxring()?)
    } else {
        None
    };
    let mut buf = Vec::<u8>::with_capacity(PACKET_SIZE_CAP);
    let mut dq = pkt::DelayQueue::default();

    let mut fds = [
        libc::pollfd {
            fd: sfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: q.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: rx.as_ref().map_or(-1, |r| r.as_raw_fd()),
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    crate::splash!("{}", super::MESSAGE_AT_RUN);

    loop {
        // Round up, or poll would return early and spin until the
        // packet is due.
        let timeout = dq.next_at().map_or(-1, |at| {
            let d = at.saturating_duration_since(Instant::now());
            d.as_micros().div_ceil(1000).try_into().unwrap_or(i32::MAX)
        });
        libc_s::poll(&mut fds, timeout)?;

        let is_intr: bool = fds[0].revents & libc::POLLIN != 0;
        let q_ready: bool = fds[1].revents & libc::POLLIN != 0;
        let rx_ready: bool = fds[2].revents & libc::POLLIN != 0;

        if is_intr {
            break;
        }

        if rx_ready && let Some(ref mut rx) = rx {
            while let Some(pkt) = rx.current_packet() {
                match pkt.net() {
                    Ok(p) => pkt::put_hop(p),
                    Err(e) => warn!("Failed to recv from rxring: {e}"),
                };
            }
        }

        if q_ready {
            while let Ok(mut msg) = q.recv() {
                let verdict = handle_packet!(
                    &msg.get_payload(),
                    msg.get_nfmark(),
                    &mut buf,
                    &mut dq,
                    handled => nfq::Verdict::Drop,
                    rejected => nfq::Verdict::Accept,
                );

                msg.set_verdict(verdict);
                q.verdict(msg)?;
            }
        }

        let now = Instant::now();
        while let Some((pkt, dst, mark)) = dq.peek_due(now) {
            if let Err(e) = send_to_raw(pkt, dst, mark) {
                warn!("send_to_raw: {e}");
            }
            dq.pop();
        }
    }

    q.unbind(opt::queue_num())?;

    Ok(())
}

pub fn local_time() -> (i32, u8, u8, u8, u8, u8) {
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if t == -1 || libc::localtime_r(&t, &mut tm).is_null() {
            return (0, 0, 0, 0, 0, 0);
        };
        (
            tm.tm_year + 1900,
            (tm.tm_mon + 1) as u8,
            tm.tm_mday as u8,
            tm.tm_hour as u8,
            tm.tm_min as u8,
            tm.tm_sec as u8,
        )
    }
}
