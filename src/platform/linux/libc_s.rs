// SPDX-FileCopyrightText: 2026 Dilluti0n <hskim@dilluti0n.com>
// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::Error;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

use std::ffi::{c_int, c_void};
use std::mem;

macro_rules! syscall {
    ($call:expr) => {
        match $call {
            -1 => Err(::std::io::Error::last_os_error()),
            res => Ok(res),
        }
    };
}

pub fn _exit(status: c_int) -> ! {
    unsafe { libc::_exit(status) }
}

pub fn bind<T>(sockfd: RawFd, addr: &T) -> Result<(), Error> {
    syscall!(unsafe {
        libc::bind(
            sockfd,
            (addr as *const T).cast(),
            mem::size_of::<T>() as libc::socklen_t,
        )
    })
    .map(drop)
}

pub fn dup2(oldfd: RawFd, newfd: RawFd) -> Result<(), Error> {
    syscall!(unsafe { libc::dup2(oldfd, newfd) }).map(drop)
}

#[allow(non_camel_case_types)]
pub enum FcntlArg {
    F_GETFL,
    F_SETFL(c_int),
}

pub fn fcntl(fd: RawFd, op: FcntlArg) -> Result<c_int, Error> {
    use libc::fcntl;

    syscall!(match op {
        FcntlArg::F_GETFL => unsafe { fcntl(fd, libc::F_GETFL) },
        FcntlArg::F_SETFL(flags) => unsafe { fcntl(fd, libc::F_SETFL, flags) },
    })
}

pub fn flock(fd: RawFd, op: c_int) -> Result<(), Error> {
    syscall!(unsafe { libc::flock(fd, op) }).map(drop)
}

pub fn fork() -> Result<libc::pid_t, Error> {
    syscall!(unsafe { libc::fork() })
}

pub fn geteuid() -> libc::uid_t {
    unsafe { libc::geteuid() }
}

pub fn poll(fds: &mut [libc::pollfd], timeout: c_int) -> Result<(), Error> {
    syscall!(unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, timeout) }).map(drop)
}

pub fn setsid() -> Result<libc::pid_t, Error> {
    syscall!(unsafe { libc::setsid() })
}

unsafe fn setsockopt_1<T>(sockfd: RawFd, level: c_int, optname: c_int, optval: &T) -> c_int {
    unsafe {
        libc::setsockopt(
            sockfd,
            level,
            optname,
            (optval as *const T).cast(),
            mem::size_of::<T>() as libc::socklen_t,
        )
    }
}

#[allow(non_camel_case_types)]
pub enum SockOpt<'a> {
    SO_ATTACH_FILTER(&'a [libc::sock_filter]),
    PACKET_RX_RING(&'a libc::tpacket_req),
    PACKET_IGNORE_OUTGOING(bool),
}

pub fn setsockopt(sockfd: RawFd, opt: SockOpt) -> Result<(), Error> {
    syscall!(match opt {
        SockOpt::SO_ATTACH_FILTER(val) => {
            let prog = libc::sock_fprog {
                len: val.len() as u16,
                filter: val.as_ptr() as *mut libc::sock_filter,
            };

            unsafe { setsockopt_1(sockfd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &prog) }
        }
        SockOpt::PACKET_RX_RING(optval) => unsafe {
            setsockopt_1(sockfd, libc::SOL_PACKET, libc::PACKET_RX_RING, optval)
        },
        SockOpt::PACKET_IGNORE_OUTGOING(on) => {
            let v = on as libc::c_int;

            unsafe { setsockopt_1(sockfd, libc::SOL_PACKET, libc::PACKET_IGNORE_OUTGOING, &v) }
        }
    })
    .map(drop)
}

pub fn socket(domain: c_int, so_type: c_int, protocol: c_int) -> Result<OwnedFd, Error> {
    unsafe {
        let raw = syscall!(libc::socket(domain, so_type, protocol))?;
        Ok(OwnedFd::from_raw_fd(raw))
    }
}

pub fn umask(mask: libc::mode_t) -> libc::mode_t {
    unsafe { libc::umask(mask) }
}

/// Returns the wait status of the child.
pub fn waitpid(pid: libc::pid_t, options: c_int) -> Result<c_int, Error> {
    let mut status = 0;
    syscall!(unsafe { libc::waitpid(pid, &mut status, options) })?;
    Ok(status)
}

pub unsafe fn mmap(
    addr: *mut c_void,
    length: usize,
    prot: c_int,
    flags: c_int,
    fd: RawFd,
    offset: libc::off_t,
) -> Result<*mut c_void, Error> {
    match unsafe { libc::mmap(addr, length, prot, flags, fd, offset) } {
        libc::MAP_FAILED => Err(Error::last_os_error()),
        res => Ok(res),
    }
}

pub unsafe fn munmap(addr: *mut c_void, length: usize) -> Result<(), Error> {
    syscall!(unsafe { libc::munmap(addr, length) }).map(drop)
}
