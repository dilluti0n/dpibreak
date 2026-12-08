// SPDX-FileCopyrightText: 2026 Dilluti0n <hskim@dilluti0n.com>
// SPDX-License-Identifier: GPL-3.0-or-later

use anyhow::{Context, Result, anyhow};
use log::{info, warn};
use std::io::Write;
use std::process::{Command, Stdio};

use crate::opt;

const DPIBREAK_CHAIN: &str = "DPIBREAK";
const DPIBREAK_TABLE: &str = "dpibreak";

fn exec_process(args: &[&str], input: Option<&str>) -> Result<()> {
    if args.is_empty() {
        return Err(anyhow!("command args cannot be empty"));
    }

    let program = args[0];
    let stdin_mode = if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    };

    let mut child = Command::new(program)
        .args(&args[1..])
        .stdin(stdin_mode)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn {}", program))?;

    if let Some(data) = input
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(data.as_bytes())
            .with_context(|| format!("failed to write input to {}", program))?;
    }

    let output = child
        .wait_with_output()
        .with_context(|| format!("failed to wait for {}", program))?;

    match output.status.code() {
        Some(0) => Ok(()),
        Some(code) => Err(anyhow!(
            "{} exited with status {}: {}",
            program,
            code,
            String::from_utf8_lossy(&output.stderr)
        )),
        None => Err(anyhow!("{} terminated by signal", program)),
    }
}

/// Apply nft rules with `nft_command() -f -`.
fn nft(rule: &str) -> Result<()> {
    info!("nft: {rule}");
    exec_process(&[opt::nft_command(), "-f", "-"], Some(rule))
}

fn ipt_cmd(is_ipv6: bool) -> &'static str {
    if is_ipv6 { "ip6tables" } else { "iptables" }
}

/// Apply iptables rules with `iptables-restore --noflush`.
fn ipt(is_ipv6: bool, rules: &str) -> Result<()> {
    let cmd = format!("{}-restore", ipt_cmd(is_ipv6));
    info!("{cmd}: {rules}");
    exec_process(
        &[&cmd, "--noflush"],
        Some(&format!("*mangle\n{rules}\nCOMMIT\n")),
    )
}

pub struct InstalledRules {
    is_nft_not_supported: bool,
    ipt: bool,
    ip6: bool,
}

/// Return whether the rules are installed.
fn install_ipt6(is_ipv6: bool) -> bool {
    let cmd = ipt_cmd(is_ipv6);

    if let Err(e) = ipt(is_ipv6, &ipt_rules(is_ipv6, true)) {
        warn!("{cmd}: {e}");
        warn!("{cmd}: retrying without xt_u32; every packet to port 443 will be queued");
        if let Err(e) = ipt(is_ipv6, &ipt_rules(is_ipv6, false)) {
            warn!("{cmd}: {e}");
            return false;
        }
    }
    true
}

pub fn install() -> Result<InstalledRules> {
    let mut is_nft_not_supported = false;
    let mut ipt = false;
    let mut ip6 = false;

    if let Err(e) = install_nft_rules() {
        is_nft_not_supported = true;
        warn!("nftables: {e}");
        warn!("fallback to iptables");

        ipt = install_ipt6(false);
        ip6 = install_ipt6(true);

        if !ipt && !ip6 {
            anyhow::bail!("failed to install rules");
        }
    }

    Ok(InstalledRules {
        is_nft_not_supported,
        ipt,
        ip6,
    })
}

impl Drop for InstalledRules {
    fn drop(&mut self) {
        if self.is_nft_not_supported {
            if self.ipt
                && let Err(e) = ipt6_cleanup(false)
            {
                warn!("fail to cleanup iptables rules: {e}");
            }
            if self.ip6
                && let Err(e) = ipt6_cleanup(true)
            {
                warn!("fail to cleanup ip6tables rules: {e}");
            }
        } else if let Err(e) = nft_cleanup() {
            warn!("fail to cleanup nftables rules: {e}");
        }
    }
}

pub fn ipt6_cleanup(is_ipv6: bool) -> Result<()> {
    let delete_jump = format!("-D POSTROUTING -j {DPIBREAK_CHAIN}");

    // A run that was not cleaned up leaves its jump, and the next one
    // adds another.
    while ipt(is_ipv6, &delete_jump).is_ok() {}
    ipt(
        is_ipv6,
        &format!("-F {DPIBREAK_CHAIN}\n-X {DPIBREAK_CHAIN}"),
    )
}

pub fn nft_cleanup() -> Result<()> {
    let rule = format!("delete table inet {DPIBREAK_TABLE}");
    nft(&rule)?;

    Ok(())
}

fn install_nft_rules() -> Result<()> {
    let queue_num = opt::queue_num();
    let mark = opt::mark();
    let rule = format!(
        r#"add table inet {DPIBREAK_TABLE}
add chain inet {DPIBREAK_TABLE} OUTPUT {{ type filter hook output priority 0; policy accept; }}
add rule inet {DPIBREAK_TABLE} OUTPUT meta mark & {mark} == {mark} return
add rule inet {DPIBREAK_TABLE} OUTPUT tcp dport 443 @ih,0,8 0x16 @ih,40,8 0x01 queue num {queue_num} bypass"#
    );
    nft(&rule)?;

    // Non-fatal: failing here would fall back to iptables with the
    // nft table left behind.
    let rule = format!(
        r#"add chain inet {DPIBREAK_TABLE} FORWARD {{ type filter hook forward priority 0; policy accept; }}
add rule inet {DPIBREAK_TABLE} FORWARD tcp dport 443 @ih,0,8 0x16 @ih,40,8 0x01 queue num {queue_num} bypass"#
    );
    if let Err(e) = nft(&rule) {
        warn!("nftables: forward chain: {e}; forwarded traffic will not be handled");
    }

    Ok(())
}

/// Rules for [`ipt()`]. Without `u32`, every packet to port 443 is
/// queued, and userspace tells ClientHello from the rest.
fn ipt_rules(is_ipv6: bool, u32: bool) -> String {
    // Payload byte 0 is 0x16 (handshake) and byte 5 is 0x01
    // (ClientHello); `2&0xFF` is the last byte of the word at 2.
    const U32: &str = "0>>22&0x3C @ 12>>26&0x3C @ 0>>24&0xFF=0x16 && \
                       0>>22&0x3C @ 12>>26&0x3C @ 2&0xFF=0x01";
    // The IPv6 header has a fixed length of 40 bytes.
    const U32_V6: &str = "52>>26&0x3C @ 40>>24&0xFF=0x16 && \
                          52>>26&0x3C @ 42&0xFF=0x01";

    let q_num = opt::queue_num();
    let mark = opt::mark();
    let u32 = match (u32, is_ipv6) {
        (false, _) => String::new(),
        (true, false) => format!(r#" -m u32 --u32 "{U32}""#),
        (true, true) => format!(r#" -m u32 --u32 "{U32_V6}""#),
    };

    // The mark rule prevents an infinite loop on injected packets.
    format!(
        r#":{DPIBREAK_CHAIN} - [0:0]
-A {DPIBREAK_CHAIN} -m mark --mark {mark}/{mark} -j RETURN
-A {DPIBREAK_CHAIN} -p tcp --dport 443{u32} -j NFQUEUE --queue-num {q_num} --queue-bypass
-I POSTROUTING 1 -j {DPIBREAK_CHAIN}"#
    )
}
