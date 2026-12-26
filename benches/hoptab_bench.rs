// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

#![cfg(feature = "bench")]

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};

#[path = "../src/pkt/hoptab.rs"]
pub mod hoptab;

use hoptab::{find, put, reset};

fn prepare_data(count: usize) -> Vec<(IpAddr, u8)> {
    (0..count as u32)
        .map(|i| (IpAddr::V4(Ipv4Addr::from(i)), (i % 255) as u8))
        .collect()
}

fn bench_hoptab_operations(c: &mut Criterion) {
    let dataset = prepare_data(1024);
    let mut group = c.benchmark_group("HopTab_Core");

    let (test_ip, test_hop) = dataset[0];
    reset();
    put(test_ip, test_hop);

    group.bench_function("find_hop_hit", |b| {
        b.iter(|| {
            _ = find(black_box(test_ip));
        })
    });
    reset();

    let mut i = 0;
    group.bench_function("put_and_evict", |b| {
        b.iter(|| {
            let (ip, hop) = dataset[i % dataset.len()];
            put(black_box(ip), black_box(hop));
            i += 1;
        })
    });

    group.finish();
}

#[inline]
fn xorshift64(s: &mut u64) -> u64 {
    let mut x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    x
}

pub fn bench_hoptab_usecase(c: &mut Criterion) {
    let dataset = prepare_data(1024);

    let mut group = c.benchmark_group("HopTab_Usecase");
    let mut seed = 0xC0FFEE_u64;

    for &noise in &[0usize, 1, 4, 16, 64, 128] {
        reset();

        // put origin
        let i = (xorshift64(&mut seed) as usize) % dataset.len();
        let (ip, hop) = dataset[i];
        put(black_box(ip), black_box(hop));

        // noise: other SYN/ACK
        for _ in 0..noise {
            let j = (xorshift64(&mut seed) as usize) % dataset.len();
            let (ip2, hop2) = dataset[j];
            put(black_box(ip2), black_box(hop2));
        }

        group.bench_function(BenchmarkId::new("find_between_noise", noise), |b| {
            b.iter(|| {
                _ = black_box(find(black_box(ip)));
            })
        });
    }

    group.finish();
}

/// The table after a while: every slot has been used. Each iteration
/// is one connection: its SYN/ACK, `noise` SYN/ACKs from other
/// servers, then the lookup for its ClientHello.
pub fn bench_hoptab_steady(c: &mut Criterion) {
    let mut group = c.benchmark_group("HopTab_Steady");
    let ip = |n: u32| IpAddr::V4(Ipv4Addr::from(n));

    for &noise in &[0u32, 4, 16, 64] {
        reset();
        let mut n = 0u32;
        for _ in 0..4096 {
            put(ip(n), 1);
            n += 1;
        }

        group.bench_function(BenchmarkId::new("put_noise_find", noise), |b| {
            b.iter(|| {
                let origin = ip(n);
                put(black_box(origin), 1);
                for k in 1..=noise {
                    put(black_box(ip(n + k)), 1);
                }
                n += noise + 1;
                _ = black_box(find(black_box(origin)));
            })
        });
    }

    reset();
    for n in 0..4096 {
        put(ip(n), 1);
    }
    group.bench_function("find_miss", |b| {
        b.iter(|| {
            _ = black_box(find(black_box(ip(u32::MAX))));
        })
    });

    group.finish();
}

/// Like [`bench_hoptab_steady`], but the connections go to a fixed set
/// of servers in random order, so an address is often in the table
/// already.
pub fn bench_hoptab_repeat(c: &mut Criterion) {
    const SEQ_LEN: usize = 1 << 14;

    let mut group = c.benchmark_group("HopTab_Repeat");

    for &servers in &[64usize, 256] {
        let mut seed = 0xC0FFEE_u64;
        let ips: Vec<IpAddr> = (0..servers)
            .map(|_| IpAddr::V4(Ipv4Addr::from(xorshift64(&mut seed) as u32)))
            .collect();
        let seq: Vec<IpAddr> = (0..SEQ_LEN)
            .map(|_| ips[(xorshift64(&mut seed) >> 20) as usize % servers])
            .collect();

        for &noise in &[0usize, 4] {
            reset();
            for n in 0..4096 {
                put(IpAddr::V4(Ipv4Addr::from(n)), 1);
            }
            for &ip in &seq {
                put(ip, 1);
            }

            let mut i = 0;
            let id = BenchmarkId::new(format!("{servers}_servers"), noise);
            group.bench_function(id, |b| {
                b.iter(|| {
                    let origin = seq[i % SEQ_LEN];
                    put(black_box(origin), 1);
                    for k in 1..=noise {
                        put(black_box(seq[(i + k) % SEQ_LEN]), 1);
                    }
                    i += noise + 1;
                    _ = black_box(find(black_box(origin)));
                })
            });
        }
    }

    group.finish();
}

criterion_group!(
    benches,
    bench_hoptab_operations,
    bench_hoptab_usecase,
    bench_hoptab_steady,
    bench_hoptab_repeat
);
criterion_main!(benches);
