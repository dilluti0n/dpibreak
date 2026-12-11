// Copyright 2025-2026 Dillution <hskimse1@gmail.com>.
//
// This file is part of DPIBreak.
//
// DPIBreak is free software: you can redistribute it and/or modify it
// under the terms of the GNU General Public License as published by the
// Free Software Foundation, either version 3 of the License, or (at your
// option) any later version.
//
// DPIBreak is distributed in the hope that it will be useful, but WITHOUT
// ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
// FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License
// for more details.
//
// You should have received a copy of the GNU General Public License
// along with DPIBreak. If not, see <https://www.gnu.org/licenses/>.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::Result;
use anyhow::anyhow;
use etherparse::{IpSlice, TcpSlice};
use log::{debug, warn};

use crate::opt::{self, Segment};
use crate::platform;
use crate::tls;

mod delayq;
pub mod fake;
mod hoptab;

pub use delayq::DelayQueue;

/// One direction of a TCP connection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct FlowKey {
    src: SocketAddr,
    dst: SocketAddr,
}

struct PktView<'a> {
    ip: IpSlice<'a>,
    tcp: TcpSlice<'a>,
}

impl<'a> PktView<'a> {
    #[inline]
    fn from_raw(raw: &'a [u8]) -> Result<Self> {
        let ip = IpSlice::from_slice(raw)?;
        let tcp = TcpSlice::from_slice(ip.payload().payload)?;

        Ok(Self { ip, tcp })
    }

    #[inline]
    fn ttl(&self) -> u8 {
        use etherparse::IpSlice;

        match &self.ip {
            IpSlice::Ipv4(v4) => v4.header().ttl(),
            IpSlice::Ipv6(v6) => v6.header().hop_limit(),
        }
    }

    #[inline]
    fn saddr(&self) -> std::net::IpAddr {
        self.ip.source_addr()
    }

    #[inline]
    fn daddr(&self) -> std::net::IpAddr {
        self.ip.destination_addr()
    }

    #[inline]
    fn flow_key(&self) -> FlowKey {
        FlowKey {
            src: SocketAddr::new(self.saddr(), self.tcp.source_port()),
            dst: SocketAddr::new(self.daddr(), self.tcp.destination_port()),
        }
    }
}

/// Write TCP/IP packet (payload = view.tcp.payload[start..Some(end)])
/// to out_buf, explicitly clearing before.
///
/// If payload, ttl or tcp_checksum is given, override view's one.
fn build_packet(
    view: &PktView,
    start: u32,
    end: Option<u32>,
    out_buf: &mut Vec<u8>,
    payload: Option<&[u8]>,
    ttl: Option<u8>,
    tcp_checksum: Option<u16>,
) -> Result<()> {
    use etherparse::*;

    let ip = &view.ip;
    let tcp = &view.tcp;
    let payload = payload.unwrap_or(tcp.payload());

    let end = end.unwrap_or(payload.len().try_into()?);

    if start > end || payload.len() < end as usize {
        return Err(anyhow!("invalid index"));
    }

    let opts = tcp.options();
    let mut tcp_hdr = tcp.to_header();
    tcp_hdr.sequence_number += start;

    let (builder, l3_len) = match ip {
        IpSlice::Ipv4(hdr) => {
            let mut ip_hdr = hdr.header().to_header();
            if let Some(t) = ttl {
                ip_hdr.time_to_live = t;
            };

            let exts = hdr.extensions().to_header();
            let l3_len = ip_hdr.header_len() + exts.header_len();

            (
                PacketBuilder::ip(IpHeaders::Ipv4(ip_hdr, hdr.extensions().to_header())),
                l3_len,
            )
        }

        IpSlice::Ipv6(hdr) => {
            let mut ip6_hdr = hdr.header().to_header();
            if let Some(t) = ttl {
                ip6_hdr.hop_limit = t;
            };

            let l3_len = Ipv6Header::LEN;

            (
                PacketBuilder::ip(IpHeaders::Ipv6(ip6_hdr, Default::default())),
                l3_len,
            )
        }
    };

    let builder = builder.tcp_header(tcp_hdr).options_raw(opts)?;

    let payload = &payload[start as usize..end as usize];

    out_buf.clear();
    builder.write(out_buf, payload)?;

    if let Some(cs) = tcp_checksum {
        let tcp_csum_off = l3_len + 16;

        if out_buf.len() < tcp_csum_off + 2 {
            return Err(anyhow!("packet too short for tcp checksum patch"));
        }
        out_buf[tcp_csum_off..tcp_csum_off + 2].copy_from_slice(&cs.to_be_bytes());
    }

    Ok(())
}

fn build_segment(view: &PktView, seg: Segment, out_buf: &mut Vec<u8>) -> Result<()> {
    build_packet(view, seg.start, seg.end, out_buf, None, None, None)
}

/// Send `buf` now, or queue a copy on `dq` to be sent at `at`.
fn send_at(
    at: Option<Instant>,
    fk: FlowKey,
    mark: u32,
    buf: &[u8],
    dq: &mut DelayQueue,
) -> Result<()> {
    let dst = fk.dst.ip();
    match at.map(|at| dq.push(at, fk, mark, buf)) {
        Some(Ok(())) => Ok(()),
        Some(Err(e)) => {
            warn!("send_at: dst={dst} pkt_len={}: {e}; sending now", buf.len());
            platform::send_to_raw(buf, dst, mark)
        }
        None => platform::send_to_raw(buf, dst, mark),
    }
}

fn send_segment(
    view: &PktView,
    seg: Segment,
    mark: u32,
    at: Option<Instant>,
    buf: &mut Vec<u8>,
    dq: &mut DelayQueue,
) -> Result<()> {
    let fk = view.flow_key();

    if opt::fake() && fake::fake_clienthello(view, seg, buf)? {
        send_at(at, fk, mark, buf, dq)?;
    }
    build_segment(view, seg, buf)?;
    send_at(at, fk, mark, buf, dq)?;

    Ok(())
}

/// Send the segments of `view` in `order`, `--delay-ms` apart. Those
/// after the first delay are queued on `dq`.
fn send_split(
    view: &PktView,
    order: &[Segment],
    mark: u32,
    buf: &mut Vec<u8>,
    dq: &mut DelayQueue,
) -> Result<()> {
    let payload_len = view.tcp.payload().len() as u32;
    let delay = Duration::from_millis(opt::delay_ms());
    let now = Instant::now();
    let mut at = None;

    for &Segment { start, end } in order {
        if start >= payload_len {
            warn!(
                "send_split: segment {} exceeds payload len {payload_len}, skipping",
                Segment { start, end }
            );
            continue;
        }
        let end = end.filter(|&end| end <= payload_len);
        at = Some(at.map_or(now, |at| at + delay));
        let seg = Segment { start, end };
        send_segment(view, seg, mark, at.filter(|&at| at > now), buf, dq)?;
    }

    debug!(
        "send_split: dst={} order={:?} tcp_payload_len={}",
        view.daddr(),
        order,
        payload_len
    );

    Ok(())
}

/// Crudely infer hop from ttl
///
/// Assume server initial TTL is one of: 64, 128, 255.
/// Pick the smallest origin that can produce the observed TTL (origin >= ttl),
/// then hops = origin - ttl.
fn infer_hops(ttl: u8) -> u8 {
    let origin = if ttl <= 64 {
        64u8
    } else if ttl <= 128 {
        128u8
    } else {
        255u8
    };

    origin - ttl
}

fn put_hop_1(pkt: &[u8]) -> Result<()> {
    let view = PktView::from_raw(pkt)?;
    let addr = view.saddr();
    let ttl = view.ttl();
    let hop = infer_hops(view.ttl());

    debug!("put_hop_1: {}: observed ttl={}, put hop={}", addr, ttl, hop);

    hoptab::put(addr, hop);

    Ok(())
}

/// Read pkt and put ip,hop to [`HopTab`]
pub fn put_hop(pkt: &[u8]) {
    if let Err(e) = put_hop_1(pkt) {
        warn!("put_hop: {}", e);
    }
}

/// Return Ok(true) if packet is handled. `mark` is the firewall mark of
/// `pkt`, kept on the packets sent in its place. Packets to be sent
/// later are queued on `dq`.
pub fn handle_packet(
    pkt: &[u8],
    mark: u32,
    buf: &mut Vec<u8>,
    dq: &mut DelayQueue,
) -> Result<bool> {
    let view = PktView::from_raw(pkt)?;
    let fk = view.flow_key();

    // Keep the order of the flow: what follows delayed segments goes
    // out after them.
    if let Some(at) = dq.flow_tail(&fk) {
        debug!("handle_packet: {fk:?}: queued after delayed segments");
        send_at(Some(at), fk, mark, pkt, dq)?;
        return Ok(true);
    }

    // Checked even when the kernel already filtered ClientHello:
    // nf_queue() segments a GSO skb after the rule matched, so the
    // rest of a large ClientHello is queued as well.
    if !tls::is_client_hello(view.tcp.payload()) {
        return Ok(false);
    }

    // TODO: if clienthello packet has been (unlikely) fragmented,
    // we should find the second part and drop, reassemble it here.

    send_split(&view, opt::segment_order().segments(), mark, buf, dq)?;

    Ok(true)
}

#[macro_export]
macro_rules! handle_packet {
    ($bytes:expr, $mark:expr, $buf:expr, $dq:expr, handled => $on_handled:expr, rejected => $on_rejected:expr $(,)?) => {{
        match $crate::pkt::handle_packet($bytes, $mark, $buf, $dq) {
            Ok(true) => $on_handled,
            Ok(false) => $on_rejected,
            Err(e) => {
                ::log::warn!("handle_packet: {e}");
                $on_rejected
            }
        }
    }};
}
