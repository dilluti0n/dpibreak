// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the manager keeps in HKLM, where only administrators write.
//!
//! `Enabled` says whether DPIBreak is on. The values below `Options`
//! are the options of dpibreak.exe by their long names, `true` for one
//! without a value. The pipe sets only those of [`SETTABLE`]; an
//! administrator may add any other to the registry.

use anyhow::{Context, Result, bail, ensure};
use std::collections::BTreeMap;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, REG_DWORD, REG_SZ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
    RegCloseKey, RegDeleteKeyValueW, RegEnumValueW, RegGetValueW, RegOpenKeyExW, RegSetKeyValueW,
};
use windows::core::{HSTRING, PCWSTR, PWSTR, w};

const KEY: PCWSTR = w!(r"SOFTWARE\DPIBreak");
const OPTIONS_KEY: PCWSTR = w!(r"SOFTWARE\DPIBreak\Options");
const ENABLED: PCWSTR = w!("Enabled");

/// The options any user may set, and whether they are flags. These go
/// to a program that runs as SYSTEM, so do not add one that names a
/// file or a command.
const SETTABLE: &[(&str, bool)] = &[
    ("delay-ms", false),
    ("fake", true),
    ("fake-autottl", true),
    ("fake-badsum", true),
    ("fake-sni", false),
    ("fake-ttl", false),
    ("segment-order", false),
];

pub type Options = BTreeMap<String, String>;

/// Change `options` as `changes` says: `name=value` separated by
/// spaces. `false`, or nothing for one with a value, is the default.
pub fn change(options: &mut Options, changes: &str) -> Result<()> {
    ensure!(!changes.trim().is_empty(), "nothing to set");
    for change in changes.split_whitespace() {
        let (name, value) = change
            .split_once('=')
            .with_context(|| format!("{change}: not name=value"))?;
        let Some((_, flag)) = SETTABLE.iter().find(|(n, _)| *n == name) else {
            bail!("{name}: cannot be set");
        };
        ensure!(!value.contains(char::is_control), "{name}: bad value");
        match value {
            "" | "false" if *flag => options.remove(name),
            "true" if *flag => options.insert(name.into(), value.into()),
            _ if *flag => bail!("{name}: must be true or false"),
            "" => options.remove(name),
            _ => options.insert(name.into(), value.into()),
        };
    }
    Ok(())
}

/// The arguments of dpibreak.exe for `options`.
pub fn args(options: &Options) -> Vec<String> {
    let has_value = |name: &str| SETTABLE.iter().any(|(n, flag)| *n == name && !flag);
    options
        .iter()
        .filter_map(|(name, value)| match value.as_str() {
            "true" if !has_value(name) => Some(format!("--{name}")),
            "false" if !has_value(name) => None,
            _ => Some(format!("--{name}={value}")),
        })
        .collect()
}

pub fn enabled() -> bool {
    let mut value = 0u32;
    let mut size = size_of::<u32>() as u32;
    let err = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            KEY,
            ENABLED,
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut value).cast()),
            Some(&mut size),
        )
    };
    err == ERROR_SUCCESS && value != 0
}

pub fn set_enabled(on: bool) -> Result<()> {
    let value = u32::from(on);
    unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            KEY,
            ENABLED,
            REG_DWORD.0,
            Some((&raw const value).cast()),
            size_of::<u32>() as u32,
        )
    }
    .ok()
    .context("cannot save the settings")
}

pub fn load() -> Result<Options> {
    let mut key = HKEY::default();
    let err = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            OPTIONS_KEY,
            None,
            KEY_QUERY_VALUE,
            &mut key,
        )
    };
    if err == ERROR_FILE_NOT_FOUND {
        return Ok(Options::new());
    }
    err.ok().context("cannot read the options")?;
    let options = names(key).and_then(|names| {
        names
            .into_iter()
            .map(|name| Ok((name.clone(), string(&name)?)))
            .collect()
    });
    _ = unsafe { RegCloseKey(key) };
    options
}

fn names(key: HKEY) -> Result<Vec<String>> {
    let mut names = Vec::new();
    loop {
        // The longest name of a value, and a nul.
        let mut buf = vec![0u16; 16384];
        let mut len = buf.len() as u32;
        let err = unsafe {
            RegEnumValueW(
                key,
                names.len() as u32,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            )
        };
        if err == ERROR_NO_MORE_ITEMS {
            // Without the default value of the key.
            names.retain(|n: &String| !n.is_empty());
            return Ok(names);
        }
        err.ok().context("cannot read the options")?;
        names.push(String::from_utf16_lossy(&buf[..len as usize]));
    }
}

fn string(name: &str) -> Result<String> {
    let mut buf = vec![0u16; 1024];
    let mut size = (buf.len() * 2) as u32;
    unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            OPTIONS_KEY,
            &HSTRING::from(name),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
    }
    .ok()
    .with_context(|| format!("cannot read the option {name}"))?;
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Ok(String::from_utf16_lossy(&buf[..len]))
}

/// Make the options saved those of `new`, from `old`.
pub fn save(old: &Options, new: &Options) -> Result<()> {
    for name in old.keys().filter(|n| !new.contains_key(*n)) {
        let err =
            unsafe { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, OPTIONS_KEY, &HSTRING::from(name)) };
        if err != ERROR_FILE_NOT_FOUND {
            err.ok().context("cannot save the options")?;
        }
    }
    for (name, value) in new {
        let value: Vec<u16> = value.encode_utf16().chain([0]).collect();
        unsafe {
            RegSetKeyValueW(
                HKEY_LOCAL_MACHINE,
                OPTIONS_KEY,
                &HSTRING::from(name),
                REG_SZ.0,
                Some(value.as_ptr().cast()),
                (value.len() * 2) as u32,
            )
        }
        .ok()
        .context("cannot save the options")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Options, args, change};

    #[test]
    fn changes() {
        let mut o = Options::new();
        change(&mut o, "fake-autottl=true segment-order=0,1").unwrap();
        assert_eq!(args(&o), ["--fake-autottl", "--segment-order=0,1"]);
        change(&mut o, "fake-autottl=false fake-sni=true").unwrap();
        assert_eq!(args(&o), ["--fake-sni=true", "--segment-order=0,1"]);
        change(&mut o, "fake-sni= segment-order=").unwrap();
        assert!(o.is_empty());
    }

    #[test]
    fn rejects() {
        for bad in [
            "",
            "fake",
            "fake=1",
            "daemon=true",
            "log-level=debug",
            "--fake=true",
            "fake-sni=a\u{7}b",
        ] {
            assert!(change(&mut Options::new(), bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn added_by_hand() {
        let o = [
            ("log-level", "debug"),
            ("no-splash", "true"),
            ("x", "false"),
        ];
        let o = o.map(|(n, v)| (n.to_string(), v.to_string())).into();
        assert_eq!(args(&o), ["--log-level=debug", "--no-splash"]);
    }
}
