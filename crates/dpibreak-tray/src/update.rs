// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Update the installed copy to the latest release.
//!
//! The signed sha256sum.txt of the latest release names the installer
//! and its hash, so one signature check covers both the version and the
//! file. This follows the updater of WireGuard for Windows.
//!
//! The tray checks for an update without elevation, and runs itself
//! elevated with `/update` to install it, which checks again.

use crate::gpg;
use anyhow::{Context, Result, bail, ensure};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::Networking::WinHttp::{
    INTERNET_DEFAULT_HTTPS_PORT, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
};
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows::core::{HSTRING, PCWSTR, w};

const HOST: &str = "github.com";
const REPO: &str = "/dilluti0n/dpibreak";
const LIST: &str = "sha256sum.txt";
const SETUP_PREFIX: &str = "dpibreak-";
const SETUP_SUFFIX: &str = "-x86_64-pc-windows-msvc-setup.exe";

/// Uninstall key that res/dpibreak.iss makes, from its AppId.
const UNINSTALL_KEY: PCWSTR = w!(
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{934D8F13-FFB0-44F5-BB7D-8C0D492B5C19}_is1"
);

const LIST_LIMIT: usize = 64 * 1024;
const SETUP_LIMIT: usize = 64 * 1024 * 1024;

pub const OURS: &str = env!("CARGO_PKG_VERSION");

/// The installer of the latest release, if it is newer than this.
pub fn check() -> Result<Option<Setup>> {
    let list = get(
        &format!("{REPO}/releases/latest/download/{LIST}"),
        LIST_LIMIT,
    )?;
    let sig = get(
        &format!("{REPO}/releases/latest/download/{LIST}.sig"),
        LIST_LIMIT,
    )?;
    gpg::verify(&list, &sig).context("cannot verify the signature of the release")?;

    let list = std::str::from_utf8(&list).context("sha256sum.txt is not UTF-8")?;
    let Some(setup) = find_setup(list)? else {
        bail!("no installer in the latest release");
    };
    Ok(newer(&setup.version, OURS).then_some(setup))
}

/// Download `setup` and start it.
pub fn install(setup: &Setup) -> Result<()> {
    ensure!(
        installed()?,
        "this copy was not installed with the installer; get the new one from \
         https://github.com{REPO}/releases/latest"
    );

    let data = get(
        &format!("{REPO}/releases/download/v{}/{}", setup.version, setup.name),
        SETUP_LIMIT,
    )?;
    ensure!(
        gpg::sha256(&data)? == setup.sha256,
        "{} has a wrong hash",
        setup.name
    );

    // Next to dpibreak.exe, where only administrators can write, so
    // that no one changes it or puts a DLL beside it before it runs.
    let dir = std::env::current_exe()?
        .parent()
        .context("dpibreak-tray.exe has no directory")?
        .join("update");
    match std::fs::remove_dir_all(&dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("cannot remove {}", dir.display()));
        }
        _ => {}
    }
    std::fs::create_dir(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let path = dir.join(&setup.name);
    std::fs::write(&path, &data).with_context(|| format!("cannot write {}", path.display()))?;
    std::process::Command::new(&path)
        .args(["/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART"])
        .spawn()
        .with_context(|| format!("cannot run {}", path.display()))?;
    Ok(())
}

pub struct Setup {
    name: String,
    pub version: String,
    sha256: Vec<u8>,
}

/// Find the installer in sha256sum.txt. Lines are `<hex>  <name>`, or
/// `<hex> *<name>` as build.ps1 writes them.
fn find_setup(list: &str) -> Result<Option<Setup>> {
    for line in list.lines() {
        let Some((hex, name)) = line.split_once(' ') else {
            continue;
        };
        let name = name.trim_start_matches([' ', '*']);
        let Some(version) = name
            .strip_prefix(SETUP_PREFIX)
            .and_then(|s| s.strip_suffix(SETUP_SUFFIX))
        else {
            continue;
        };
        ensure!(
            version.len() <= 64
                && version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'),
            "bad version in {name}"
        );
        return Ok(Some(Setup {
            name: name.to_owned(),
            version: version.to_owned(),
            sha256: decode_hex(hex).with_context(|| format!("bad hash of {name}"))?,
        }));
    }
    Ok(None)
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    ensure!(s.len() == 64 && s.is_ascii(), "not a SHA-256 hash");
    (0..s.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&s[i..i + 2], 16)?))
        .collect()
}

/// Whether `candidate` is newer than `ours`, both `X.Y.Z` with an
/// optional `-<pre>`. A prerelease is older than its release.
fn newer(candidate: &str, ours: &str) -> bool {
    fn parse(v: &str) -> (Vec<u64>, Option<&str>) {
        let (core, pre) = match v.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (v, None),
        };
        (
            core.split('.').map(|n| n.parse().unwrap_or(0)).collect(),
            pre,
        )
    }
    let (c, cpre) = parse(candidate);
    let (o, opre) = parse(ours);
    match c.cmp(&o) {
        std::cmp::Ordering::Equal => match (cpre, opre) {
            (None, Some(_)) => true,
            (Some(c), Some(o)) => c > o,
            _ => false,
        },
        ord => ord.is_gt(),
    }
}

/// Whether this is the copy the installer put.
fn installed() -> Result<bool> {
    let mut buf = [0u16; 1024];
    let mut len = std::mem::size_of_val(&buf) as u32;
    // SAFETY: len is the size of buf in bytes, as pcbData takes it.
    // RegGetValueW writes at most that much, failing with
    // ERROR_MORE_DATA if the value does not fit.
    let err = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            UNINSTALL_KEY,
            w!("InstallLocation"),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&raw mut len),
        )
    };
    if err != ERROR_SUCCESS {
        return Ok(false);
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let dir = PathBuf::from(String::from_utf16_lossy(&buf[..n]));

    let exe = std::env::current_exe()?;
    let (Ok(dir), Some(Ok(ours))) = (dir.canonicalize(), exe.parent().map(Path::canonicalize))
    else {
        return Ok(false);
    };
    Ok(dir.as_os_str().eq_ignore_ascii_case(ours.as_os_str()))
}

/// A WinHTTP handle.
struct Internet(*mut c_void);

impl Internet {
    fn new(h: *mut c_void, what: &str) -> Result<Self> {
        if h.is_null() {
            bail!("{what} failed: {}", windows::core::Error::from_thread());
        }
        Ok(Self(h))
    }
}

impl Drop for Internet {
    fn drop(&mut self) {
        unsafe {
            _ = WinHttpCloseHandle(self.0);
        }
    }
}

/// GET `path` from [`HOST`], following redirects, and return the body
/// if it is no longer than `limit`.
fn get(path: &str, limit: usize) -> Result<Vec<u8>> {
    let agent = HSTRING::from(format!("DPIBreak/{OURS}"));
    // The automatic proxy needs Windows 8.1.
    let session = Internet::new(
        unsafe {
            WinHttpOpen(
                &agent,
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            )
        },
        "WinHttpOpen",
    )
    .or_else(|_| {
        Internet::new(
            unsafe {
                WinHttpOpen(
                    &agent,
                    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    0,
                )
            },
            "WinHttpOpen",
        )
    })?;
    let connect = Internet::new(
        unsafe {
            WinHttpConnect(
                session.0,
                &HSTRING::from(HOST),
                INTERNET_DEFAULT_HTTPS_PORT,
                0,
            )
        },
        "WinHttpConnect",
    )?;
    let request = Internet::new(
        unsafe {
            WinHttpOpenRequest(
                connect.0,
                w!("GET"),
                &HSTRING::from(path),
                PCWSTR::null(),
                PCWSTR::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        },
        "WinHttpOpenRequest",
    )?;

    unsafe {
        WinHttpSendRequest(request.0, None, None, 0, 0, 0)?;
        WinHttpReceiveResponse(request.0, std::ptr::null_mut())?;
    }

    let mut status = 0u32;
    let mut len = std::mem::size_of_val(&status) as u32;
    // SAFETY: with WINHTTP_QUERY_FLAG_NUMBER the status is written as a
    // DWORD, and len is the size of status in bytes.
    unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some((&raw mut status).cast()),
            &mut len,
            std::ptr::null_mut(),
        )?;
    }
    ensure!(status == 200, "GET https://{HOST}{path}: HTTP {status}");

    let mut body = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let mut n = 0u32;
        // SAFETY: chunk.len() is the size of chunk in bytes, and
        // WinHttpReadData reads at most that many into it.
        unsafe {
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast(),
                chunk.len() as u32,
                &mut n,
            )?;
        }
        if n == 0 {
            break;
        }
        ensure!(
            body.len() + n as usize <= limit,
            "GET https://{HOST}{path}: too large"
        );
        body.extend_from_slice(&chunk[..n as usize]);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(newer("0.7.1", "0.7.0"));
        assert!(newer("0.10.0", "0.9.9"));
        assert!(newer("1.0.0", "0.99.0"));
        assert!(newer("0.7.0", "0.7.0-rc1"));
        assert!(newer("0.7.0-rc2", "0.7.0-rc1"));
        assert!(!newer("0.7.0", "0.7.0"));
        assert!(!newer("0.6.2", "0.7.0"));
        assert!(!newer("0.7.0-rc1", "0.7.0"));
    }

    #[test]
    fn finds_setup() {
        let hash = "ab".repeat(32);
        let list = format!(
            "{hash} *dpibreak-0.7.0-x86_64-pc-windows-msvc.zip\r\n\
             {hash} *dpibreak-0.7.0-x86_64-pc-windows-msvc-setup.exe\r\n\
             {hash}  dpibreak-0.7.0-x86_64-unknown-linux-musl.tar.gz\n"
        );
        let setup = find_setup(&list).unwrap().unwrap();
        assert_eq!(
            setup.name,
            "dpibreak-0.7.0-x86_64-pc-windows-msvc-setup.exe"
        );
        assert_eq!(setup.version, "0.7.0");
        assert_eq!(setup.sha256, [0xab; 32]);
    }

    #[test]
    fn no_setup() {
        let hash = "ab".repeat(32);
        let list = format!(
            "{hash} *dpibreak-0.6.2-x86_64-pc-windows-msvc.zip\r\n\
             {hash}  dpibreak-0.6.2-x86_64-unknown-linux-musl.tar.gz\n"
        );
        assert!(find_setup(&list).unwrap().is_none());
    }

    #[test]
    fn bad_list() {
        let hash = "ab".repeat(32);
        for list in [
            format!("{hash} *dpibreak-0.7.0/..-x86_64-pc-windows-msvc-setup.exe"),
            format!(
                "zz{} *dpibreak-0.7.0-x86_64-pc-windows-msvc-setup.exe",
                &hash[2..]
            ),
            "ab *dpibreak-0.7.0-x86_64-pc-windows-msvc-setup.exe".to_owned(),
        ] {
            assert!(find_setup(&list).is_err(), "{list}");
        }
    }
}
