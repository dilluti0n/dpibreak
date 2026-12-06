// SPDX-FileCopyrightText: 2026 shyo21 <79900341+shyo21@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Hold a ClientHello start too short to split
//!
//! Some clients send the first bytes of a ClientHello in a segment of
//! their own (AdGuard's DPI protection sends the first byte alone). The
//! kernel filter needs byte 5 to tell a ClientHello, so such a start is
//! never queued, and the rest follows in order, unsplit.
//!
//! The rules queue a start of fewer than [`FILTER_LEN`] bytes together
//! with the next few segments of its connection. [`on_packet`] holds the
//! start, appends the following segments to it, and once there are
//! enough bytes to cut at every offset of `--segment-order`, or the
//! whole record, hands them back to be split as one ClientHello.
//!
//! Whatever queues such a start must queue the segments after it too,
//! or the start waits for bytes that never come: the rules do, and so
//! does queueing all of port 443 (iptables without `xt_u32`). With
//! `--no-rules` it is up to the user's rules.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::tls;

use super::PktView;

/// Bytes the kernel filter reads to tell a ClientHello: 0 and 5.
const FILTER_LEN: usize = 6;

/// Flows held at once. A start waits only for the next segment of its
/// flow, so few are held at a time.
const CAP: usize = 64;

/// By then the client has resent the held bytes.
const MAX_AGE: Duration = Duration::from_secs(2);

/// (saddr, sport, daddr, dport)
type FlowKey = (IpAddr, u16, IpAddr, u16);

struct Held {
    key: FlowKey,
    seq: u32,
    /// The packet that carried the start; its headers carry the bytes
    /// out.
    pkt: Vec<u8>,
    /// Bytes held so far, from `seq` on.
    payload: Vec<u8>,
    at: Instant,
}

#[derive(Debug, PartialEq)]
pub enum Action {
    /// Handle the packet as usual.
    Pass,
    /// Drop the packet; its bytes are held.
    Hold,
    /// Drop the packet; split the ClientHello `payload` under the
    /// headers of `pkt`.
    Send { pkt: Vec<u8>, payload: Vec<u8> },
    /// Send the held `payload` unsplit under the headers of `pkt`, then
    /// handle the packet as usual.
    Release { pkt: Vec<u8>, payload: Vec<u8> },
}

fn is_short_start(payload: &[u8]) -> bool {
    (1..FILTER_LEN).contains(&payload.len()) && payload[0] == 0x16
}

#[derive(Default)]
struct HoldTab {
    held: Vec<Held>,
}

impl HoldTab {
    fn on_packet(
        &mut self,
        key: FlowKey,
        seq: u32,
        payload: &[u8],
        pkt: &[u8],
        last_offset: usize,
        now: Instant,
    ) -> Action {
        self.held.retain(|h| now.duration_since(h.at) < MAX_AGE);

        if let Some(i) = self.held.iter().position(|h| h.key == key) {
            if payload.is_empty() {
                return Action::Pass;
            }

            let mut h = self.held.swap_remove(i);
            if seq == h.seq {
                // The client resent the held bytes; let them go.
                return Action::Pass;
            }
            if seq != h.seq.wrapping_add(h.payload.len() as u32) {
                return Action::Release {
                    pkt: h.pkt,
                    payload: h.payload,
                };
            }

            let held_len = h.payload.len();
            h.payload.extend_from_slice(payload);
            if h.payload.len() >= FILTER_LEN && !tls::is_client_hello(&h.payload) {
                h.payload.truncate(held_len);
                return Action::Release {
                    pkt: h.pkt,
                    payload: h.payload,
                };
            }
            let mut need = last_offset.max(FILTER_LEN);
            if let [_, _, _, hi, lo, ..] = h.payload[..] {
                need = need.min(5 + usize::from(u16::from_be_bytes([hi, lo])));
            }
            if h.payload.len() < need {
                self.held.push(h);
                return Action::Hold;
            }
            return Action::Send {
                pkt: h.pkt,
                payload: h.payload,
            };
        }

        // A longer start can be cut at every offset alone; a piece cut
        // past it could exceed the MSS.
        if !is_short_start(payload) || payload.len() > last_offset {
            return Action::Pass;
        }

        if self.held.len() >= CAP {
            // Its client resends it.
            let oldest = (0..self.held.len())
                .min_by_key(|&i| self.held[i].at)
                .unwrap();
            self.held.swap_remove(oldest);
        }
        self.held.push(Held {
            key,
            seq,
            pkt: pkt.to_vec(),
            payload: payload.to_vec(),
            at: now,
        });

        Action::Hold
    }
}

static H_TAB: OnceLock<Mutex<HoldTab>> = OnceLock::new();

/// Flows in [`H_TAB`], so that most packets pass without the lock.
static HELD: AtomicUsize = AtomicUsize::new(0);

/// Decide what to do with `pkt`, viewed as `view`, given the largest
/// offset of `--segment-order`.
pub(super) fn on_packet(view: &PktView, pkt: &[u8], last_offset: u32) -> Action {
    // Under the default order 0,1 any start is cut already.
    if last_offset <= 1 {
        return Action::Pass;
    }

    let payload = view.tcp.payload();
    if HELD.load(Ordering::Relaxed) == 0 && !is_short_start(payload) {
        return Action::Pass;
    }

    let key = (
        view.saddr(),
        view.tcp.source_port(),
        view.daddr(),
        view.tcp.destination_port(),
    );

    let mut tab = H_TAB
        .get_or_init(|| Mutex::new(HoldTab::default()))
        .lock()
        .unwrap();
    let action = tab.on_packet(
        key,
        view.tcp.sequence_number(),
        payload,
        pkt,
        last_offset as usize,
        Instant::now(),
    );
    HELD.store(tab.held.len(), Ordering::Relaxed);

    action
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn key(sport: u16) -> FlowKey {
        (
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            sport,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            443,
        )
    }

    // record: handshake, TLS 1.0, len 43; handshake: client_hello
    const HELLO: [u8; 48] = {
        let mut h = [0u8; 48];
        h[0] = 0x16;
        h[1] = 0x03;
        h[2] = 0x01;
        h[4] = 43;
        h[5] = 0x01;
        h
    };

    #[test]
    fn short_start() {
        assert!(is_short_start(&HELLO[..1]));
        assert!(is_short_start(&HELLO[..5]));
        // the kernel filter can tell this one
        assert!(!is_short_start(&HELLO[..6]));
        assert!(!is_short_start(&[]));
        assert!(!is_short_start(&[0x17]));
    }

    #[test]
    fn waits_no_longer_than_the_record() {
        let mut t = HoldTab::default();
        let now = Instant::now();
        t.on_packet(key(1), 1000, &HELLO[..1], b"first", 700, now);
        assert_eq!(
            t.on_packet(key(1), 1001, &HELLO[1..], b"second", 700, now),
            Action::Send {
                pkt: b"first".to_vec(),
                payload: HELLO.to_vec(),
            }
        );
    }

    #[test]
    fn start_past_last_offset_passes() {
        let mut t = HoldTab::default();
        let now = Instant::now();
        assert_eq!(
            t.on_packet(key(1), 1000, &HELLO[..3], b"first", 2, now),
            Action::Pass
        );
        assert!(t.held.is_empty());
    }

    #[test]
    fn holds_until_need() {
        let mut t = HoldTab::default();
        let now = Instant::now();
        t.on_packet(key(1), 1000, &HELLO[..1], b"first", 40, now);
        assert_eq!(
            t.on_packet(key(1), 1001, &HELLO[1..3], b"second", 40, now),
            Action::Hold
        );
        assert_eq!(
            t.on_packet(key(1), 1003, &HELLO[3..20], b"third", 40, now),
            Action::Hold
        );
        assert_eq!(
            t.on_packet(key(1), 1020, &HELLO[20..], b"fourth", 40, now),
            Action::Send {
                pkt: b"first".to_vec(),
                payload: HELLO.to_vec(),
            }
        );
    }

    #[test]
    fn not_client_hello_releases_held() {
        let mut t = HoldTab::default();
        let now = Instant::now();
        t.on_packet(key(1), 1000, &[0x16], b"first", 40, now);
        // ServerHello
        assert_eq!(
            t.on_packet(
                key(1),
                1001,
                &[0x03, 0x03, 0x00, 0x10, 0x02],
                b"second",
                40,
                now
            ),
            Action::Release {
                pkt: b"first".to_vec(),
                payload: vec![0x16],
            }
        );
        assert!(t.held.is_empty());
    }

    #[test]
    fn ack_keeps_holding() {
        let mut t = HoldTab::default();
        let now = Instant::now();
        t.on_packet(key(1), 1000, &HELLO[..1], b"first", 40, now);
        assert_eq!(
            t.on_packet(key(1), 1001, &[], b"ack", 40, now),
            Action::Pass
        );
        assert_eq!(t.held.len(), 1);
    }

    #[test]
    fn resent_start_passes() {
        let mut t = HoldTab::default();
        let now = Instant::now();
        t.on_packet(key(1), 1000, &HELLO[..1], b"first", 40, now);
        assert_eq!(
            t.on_packet(key(1), 1000, &HELLO[..1], b"again", 40, now),
            Action::Pass
        );
        assert!(t.held.is_empty());
    }

    #[test]
    fn unexpected_seq_releases() {
        let mut t = HoldTab::default();
        let now = Instant::now();
        t.on_packet(key(1), 1000, &HELLO[..1], b"first", 40, now);
        assert_eq!(
            t.on_packet(key(1), 1500, &[1, 2, 3], b"far", 40, now),
            Action::Release {
                pkt: b"first".to_vec(),
                payload: HELLO[..1].to_vec(),
            }
        );
        assert!(t.held.is_empty());
    }

    #[test]
    fn other_flows_pass() {
        let mut t = HoldTab::default();
        let now = Instant::now();
        t.on_packet(key(1), 1000, &HELLO[..1], b"first", 40, now);
        assert_eq!(
            t.on_packet(key(2), 1001, &HELLO[1..], b"other", 40, now),
            Action::Pass
        );
        assert_eq!(t.held.len(), 1);
    }

    #[test]
    fn expires() {
        let mut t = HoldTab::default();
        let now = Instant::now();
        t.on_packet(key(1), 1000, &HELLO[..1], b"first", 40, now);
        assert_eq!(
            t.on_packet(key(1), 1001, &HELLO[1..], b"late", 40, now + MAX_AGE),
            Action::Pass
        );
        assert!(t.held.is_empty());
    }

    #[test]
    fn full_table_drops_oldest() {
        let mut t = HoldTab::default();
        let now = Instant::now();
        for i in 0..=CAP as u16 {
            let at = now + Duration::from_millis(u64::from(i));
            t.on_packet(key(i), 1000, &HELLO[..1], b"first", 40, at);
        }
        assert_eq!(t.held.len(), CAP);
        assert!(t.held.iter().all(|h| h.key != key(0)));
    }

    #[test]
    fn seq_wraps() {
        let mut t = HoldTab::default();
        let now = Instant::now();
        t.on_packet(key(1), u32::MAX, &HELLO[..1], b"first", 40, now);
        assert_eq!(
            t.on_packet(key(1), 0, &HELLO[1..], b"second", 40, now),
            Action::Send {
                pkt: b"first".to_vec(),
                payload: HELLO.to_vec(),
            }
        );
    }
}
