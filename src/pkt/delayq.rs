// SPDX-FileCopyrightText: 2026 Dilluti0n <hskim@dilluti0n.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Packets to be sent later, earliest first

use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;
use std::net::IpAddr;
use std::time::Instant;

use anyhow::{Result, anyhow};

use super::FlowKey;

/// Packets held at once.
const CAP: usize = 256;

struct Entry {
    at: Instant,
    /// Keeps the order of packets pushed with the same `at`.
    seq: u64,
    fk: FlowKey,
    mark: u32,
    pkt: Vec<u8>,
}

impl Ord for Entry {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.at, self.seq).cmp(&(other.at, other.seq))
    }
}

impl PartialOrd for Entry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Entry {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Entry {}

#[derive(Default)]
pub struct DelayQueue {
    heap: BinaryHeap<Reverse<Entry>>,
    seq: u64,
}

impl DelayQueue {
    /// Queue a copy of `pkt` to be sent at `at`.
    pub(super) fn push(&mut self, at: Instant, fk: FlowKey, mark: u32, pkt: &[u8]) -> Result<()> {
        if self.heap.len() >= CAP {
            return Err(anyhow!("delay queue full"));
        }
        self.heap.push(Reverse(Entry {
            at,
            seq: self.seq,
            fk,
            mark,
            pkt: pkt.to_vec(),
        }));
        // Even at 10^9 pushes per second, overflows only after 584 years.
        self.seq += 1;
        Ok(())
    }

    /// When the earliest packet is due.
    pub fn next_at(&self) -> Option<Instant> {
        self.heap.peek().map(|Reverse(e)| e.at)
    }

    /// When the last packet of the flow `fk` is due, if any is queued.
    pub(super) fn flow_tail(&self, fk: &FlowKey) -> Option<Instant> {
        self.heap
            .iter()
            .filter(|Reverse(e)| e.fk == *fk)
            .map(|Reverse(e)| e.at)
            .max()
    }

    /// Peek the earliest packet if its deadline has passed.
    pub fn peek_due(&self, now: Instant) -> Option<(&[u8], IpAddr, u32)> {
        self.heap
            .peek()
            .filter(|Reverse(e)| e.at <= now)
            .map(|Reverse(e)| (e.pkt.as_slice(), e.fk.dst.ip(), e.mark))
    }

    /// Drop the earliest packet.
    pub fn pop(&mut self) {
        self.heap.pop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Duration;

    fn fk(sport: u16) -> FlowKey {
        FlowKey {
            src: SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), sport)),
            dst: SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), 443)),
        }
    }

    fn push_flow(dq: &mut DelayQueue, at: Instant, fk: FlowKey, byte: u8) {
        dq.push(at, fk, 0, &[byte]).unwrap();
    }

    fn push(dq: &mut DelayQueue, at: Instant, byte: u8) {
        push_flow(dq, at, fk(1), byte);
    }

    fn pop_all(dq: &mut DelayQueue, now: Instant) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some((pkt, _, _)) = dq.peek_due(now) {
            out.push(pkt[0]);
            dq.pop();
        }
        out
    }

    #[test]
    fn earliest_first() {
        let mut dq = DelayQueue::default();
        let t = Instant::now();
        push(&mut dq, t + Duration::from_millis(20), 2);
        push(&mut dq, t + Duration::from_millis(10), 1);
        push(&mut dq, t + Duration::from_millis(30), 3);

        assert_eq!(dq.next_at(), Some(t + Duration::from_millis(10)));
        assert_eq!(pop_all(&mut dq, t), []);
        assert_eq!(pop_all(&mut dq, t + Duration::from_millis(20)), [1, 2]);
        assert_eq!(pop_all(&mut dq, t + Duration::from_millis(30)), [3]);
        assert_eq!(dq.next_at(), None);
    }

    #[test]
    fn same_at_in_push_order() {
        let mut dq = DelayQueue::default();
        let t = Instant::now();
        for b in 0..10 {
            push(&mut dq, t, b);
        }
        assert_eq!(pop_all(&mut dq, t), (0..10).collect::<Vec<_>>());
    }

    #[test]
    fn full() {
        let mut dq = DelayQueue::default();
        let t = Instant::now();
        for _ in 0..CAP {
            push(&mut dq, t, 0);
        }
        assert!(dq.push(t, fk(1), 0, &[1]).is_err());

        dq.pop();
        dq.push(t, fk(1), 0, &[1]).unwrap();
    }

    #[test]
    fn flow_tail() {
        let mut dq = DelayQueue::default();
        let t = Instant::now();
        let t1 = t + Duration::from_millis(10);
        let t2 = t + Duration::from_millis(20);
        push_flow(&mut dq, t2, fk(1), 0);
        push_flow(&mut dq, t1, fk(1), 0);
        push_flow(&mut dq, t + Duration::from_millis(30), fk(2), 0);

        assert_eq!(dq.flow_tail(&fk(1)), Some(t2));
        assert_eq!(dq.flow_tail(&fk(3)), None);

        pop_all(&mut dq, t2);
        assert_eq!(dq.flow_tail(&fk(1)), None);
    }
}
