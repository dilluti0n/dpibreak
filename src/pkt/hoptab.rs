// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Ring buffer for ip-hop cache
//!
//! On inbound SYN/ACK (src port 443) from a server, infer the hop
//! count from the observed TTL via `crate::pkt::fake::infer_hops` and
//! store it with [`HopTab::put`]. Later, when sending a fake
//! ClientHello, look up the hop count by destination IP
//! [`HopTab::find_hop`] to automatically choose an appropriate TTL.
//!
//! One could consider keeping a global variable (like `current_hop`),
//! loading it when a SYN/ACK arrives, and reading it when needed. The
//! problem is that, before the ClientHello is sent after that SYN/ACK
//! (i.e., in between), a SYN/ACK from a different server may
//! arrive. To handle this, the (ip, hop) pair must be stored in an
//! appropriate data structure and looked up later.
//!
//! [`HopTab`] keeps the last [`CAP`] puts and is searched from the
//! newest, so the ClientHello that follows a SYN/ACK usually finds
//! its entry in the first few slots. [`HopLookupError::NotFound`]
//! occurs only if [`CAP`] or more SYN/ACKs arrive in between.

#[cfg(debug_assertions)]
use log::debug;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};

/// Size of [`HopTab`]
const CAP: usize = 1 << 7; // 128

/// IPv4 stored as ::ffff:a.b.c.d
#[inline]
fn key(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
    .to_bits()
}

#[derive(Debug, Clone)]
pub enum HopLookupError {
    NotFound { ip: IpAddr },
}

impl fmt::Display for HopLookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HopLookupError::NotFound { ip } => write!(f, "hop not found for {ip}"),
        }
    }
}

impl std::error::Error for HopLookupError {}

pub type HopResult<T> = std::result::Result<T, HopLookupError>;

struct HopTab<const CAP: usize> {
    keys: [u128; CAP],
    hops: [u8; CAP],

    /// Slot for the next put
    head: usize,

    /// Number of filled slots, up to `CAP`
    len: usize,
}

impl<const CAP: usize> HopTab<CAP> {
    fn new() -> Self {
        Self {
            keys: [0; CAP],
            hops: [0; CAP],
            head: 0,
            len: 0,
        }
    }

    fn put(&mut self, ip: IpAddr, hop: u8) {
        self.keys[self.head] = key(ip);
        self.hops[self.head] = hop;
        self.head = (self.head + 1) % CAP;
        self.len = (self.len + 1).min(CAP);
        #[cfg(debug_assertions)]
        debug!("HopTab::put: {ip} hop={hop}");
    }

    fn find_hop(&self, ip: IpAddr) -> HopResult<u8> {
        let key = key(ip);

        for i in 1..=self.len {
            let idx = (self.head + CAP - i) % CAP;
            if self.keys[idx] == key {
                let hop = self.hops[idx];
                #[cfg(debug_assertions)]
                debug!("HopTab::find_hop: {ip} hop={hop} at {i}");
                return Ok(hop);
            }
        }

        Err(HopLookupError::NotFound { ip })
    }
}

static H_TAB: OnceLock<Mutex<HopTab<CAP>>> = OnceLock::new();

#[inline]
fn htab() -> std::sync::MutexGuard<'static, HopTab<CAP>> {
    H_TAB
        .get_or_init(|| Mutex::new(HopTab::new()))
        .lock()
        .unwrap()
}

pub fn put(ip: IpAddr, hop: u8) {
    htab().put(ip, hop)
}

pub fn find(ip: IpAddr) -> HopResult<u8> {
    htab().find_hop(ip)
}

//
// below are test/bench codes
//

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_newest_wins() {
        let mut tab = HopTab::<CAP>::new();
        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        tab.put(ip, 10);
        tab.put(ip, 20);
        assert_eq!(tab.find_hop(ip).unwrap(), 20);
    }

    #[test]
    fn test_oldest_evicted() {
        let mut tab = HopTab::<CAP>::new();
        for i in 0..=CAP {
            tab.put(u32_to_ipaddr(i as u32), 1);
        }
        assert!(tab.find_hop(u32_to_ipaddr(0)).is_err());
        assert!(tab.find_hop(u32_to_ipaddr(1)).is_ok());
    }

    #[test]
    fn test_basic_flow() {
        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        put(ip, 12);

        let result = find(ip).expect("cannot find {ip}");
        assert_eq!(result, 12);
    }

    #[test]
    fn test_not_found() {
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        let result = find(ip);
        assert!(result.is_err());
    }

    fn u32_to_ipaddr(i: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(i))
    }

    #[test]
    fn test_full_table() {
        let mut tab = HopTab::<CAP>::new();
        for i in 0..CAP {
            tab.put(u32_to_ipaddr(i as u32), i as u8);
        }
        for i in 0..CAP {
            assert_eq!(tab.find_hop(u32_to_ipaddr(i as u32)).unwrap(), i as u8);
        }
    }

    /// Deterministic pseudo-random bytes (xorshift64*).
    ///
    /// Portable (no `/dev/urandom`, so the tests also run on Windows)
    /// and reproducible across runs.
    fn get_random(size: usize) -> Vec<u8> {
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut buf = Vec::with_capacity(size + 8);

        while buf.len() < size {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            buf.extend_from_slice(&state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
        }
        buf.truncate(size);

        buf
    }

    const ITERATIONS: usize = 1 << 19;

    fn get_random_bulk() -> Vec<u8> {
        get_random(ITERATIONS * 5)
    }

    fn get_iphop(raw: &[u8], idx: usize) -> (IpAddr, u8) {
        let off = idx * 5;
        let ip_num = u32::from_ne_bytes(raw[off..off + 4].try_into().unwrap());

        (u32_to_ipaddr(ip_num), raw[off + 4])
    }

    #[test]
    fn test_hoptab_stress() {
        let mut tab = HopTab::<CAP>::new();
        let rand = get_random_bulk();

        for i in 0..ITERATIONS {
            let (ip, hop) = get_iphop(&rand, i);

            tab.put(ip, hop);

            assert_eq!(tab.find_hop(ip).unwrap(), hop);
        }
    }

    #[test]
    fn test_random_cache_integrity() {
        let mut tab = HopTab::<CAP>::new();

        const SAFE_RANGE: usize = CAP;
        let rand = get_random_bulk();

        let mut recent_data = std::collections::VecDeque::with_capacity(SAFE_RANGE);

        for i in 0..ITERATIONS {
            let (ip, hop) = get_iphop(&rand, i);

            tab.put(ip, hop);

            if recent_data.len() == SAFE_RANGE {
                recent_data.pop_front();
            }
            recent_data.push_back((ip, hop));
        }

        for (ip, expected_hop) in recent_data {
            let actual_hop = tab
                .find_hop(ip)
                .expect("In-flight data should not be evicted");
            assert_eq!(actual_hop, expected_hop);
        }
    }
}

#[cfg(feature = "bench")]
#[allow(unused_imports)]
pub use bench_support::reset;

#[cfg(feature = "bench")]
#[allow(dead_code)]
mod bench_support {
    use super::*;

    impl<const CAP: usize> HopTab<CAP> {
        fn reset(&mut self) {
            self.head = 0;
            self.len = 0;
        }
    }

    #[inline]
    pub fn reset() {
        htab().reset();
    }
}
