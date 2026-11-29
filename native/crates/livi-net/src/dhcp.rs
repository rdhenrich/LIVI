// SPDX-FileCopyrightText: 2025-2026 Lasse Heitgres
// SPDX-License-Identifier: GPL-3.0-or-later
// Additional terms: see NOTICE

use std::io::{self, Result};
use std::net::Ipv4Addr;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::Mutex;

const DHCP_MAGIC: [u8; 4] = [99, 130, 83, 99];
const OPT_MSGTYPE: u8 = 53;
const OPT_SUBNET: u8 = 1;
const OPT_LEASE: u8 = 51;
const OPT_SERVER: u8 = 54;
const OPT_REQUESTED: u8 = 50;
const OPT_END: u8 = 255;

const MSG_DISCOVER: u8 = 1;
const MSG_OFFER: u8 = 2;
const MSG_REQUEST: u8 = 3;
const MSG_ACK: u8 = 5;

/// How long a reply's lease is (option 51), and how long an address stays held for a client that has gone quiet.
const LEASE_SECS: u32 = 86_400;

struct Lease {
    mac: [u8; 6],
    ip: u8,
    seen: u64,
}

/// One address per client, never the same address to two clients that are still within their lease. The table
/// holds at most one entry per pool address, so clients that come and go (iOS rotates its private Wi-Fi address)
/// can't grow it. When every address is held, the one quiet the longest is handed on.
struct Leases {
    entries: Vec<Lease>,
    next: u8,
    pool_start: u8,
    pool_end: u8,
}
impl Leases {
    fn new(pool_start: u8, pool_end: u8) -> Self {
        let pool_end = pool_end.max(pool_start);
        Self {
            entries: Vec::new(),
            next: pool_start,
            pool_start,
            pool_end,
        }
    }

    /// `wanted` is the address the client asks for (option 50, or the one it renews), if any. It gets it when it's
    /// in the pool and no other client holds it, so clients keep their addresses across a restart of this server.
    /// `now` is seconds on any steady clock.
    fn assign(&mut self, mac: [u8; 6], wanted: Option<u8>, now: u64) -> u8 {
        if let Some(l) = self.entries.iter_mut().find(|l| l.mac == mac) {
            l.seen = now;
            return l.ip;
        }
        self.entries
            .retain(|l| now.saturating_sub(l.seen) < u64::from(LEASE_SECS));
        let (start, end) = (self.pool_start, self.pool_end);
        if let Some(ip) = wanted.filter(|ip| (start..=end).contains(ip))
            && !self.entries.iter().any(|l| l.ip == ip)
        {
            self.entries.push(Lease { mac, ip, seen: now });
            return ip;
        }
        let size = u16::from(end - start) + 1;
        let free = (0..size)
            .map(|k| start + ((u16::from(self.next - start) + k) % size) as u8)
            .find(|ip| !self.entries.iter().any(|l| l.ip == *ip));
        let ip = match free {
            Some(ip) => ip,
            None => {
                let oldest = (0..self.entries.len())
                    .min_by_key(|&i| self.entries[i].seen)
                    .expect("a full pool has entries");
                self.entries.swap_remove(oldest).ip
            }
        };
        self.next = if ip >= end { start } else { ip + 1 };
        self.entries.push(Lease { mac, ip, seen: now });
        ip
    }
}

pub fn serve(iface: &str, server_ip: Ipv4Addr, pool_start: u8, pool_end: u8) -> Result<()> {
    // SAFETY: every pointer passed points to a live local or buffer of the size passed with it.
    unsafe {
        let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if sock < 0 {
            return Err(io::Error::last_os_error());
        }
        let _owned = OwnedFd::from_raw_fd(sock);
        let one: libc::c_int = 1;
        libc::setsockopt(
            sock,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const _ as *const _,
            size_of::<libc::c_int>() as u32,
        );
        libc::setsockopt(
            sock,
            libc::SOL_SOCKET,
            libc::SO_BROADCAST,
            &one as *const _ as *const _,
            size_of::<libc::c_int>() as u32,
        );
        let iface_bytes = iface.as_bytes();
        if libc::setsockopt(
            sock,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            iface_bytes.as_ptr() as *const _,
            iface_bytes.len() as u32,
        ) < 0
        {
            return Err(io::Error::last_os_error());
        }

        let addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as u16,
            sin_port: 67u16.to_be(),
            sin_addr: libc::in_addr { s_addr: 0 },
            sin_zero: [0; 8],
        };
        if libc::bind(
            sock,
            &addr as *const _ as *const _,
            size_of_val(&addr) as u32,
        ) < 0
        {
            return Err(io::Error::last_os_error());
        }
        eprintln!("[dhcp] bound to :67 on {iface}");

        let leases = Mutex::new(Leases::new(pool_start, pool_end));
        let started = std::time::Instant::now();
        let mut buf = [0u8; 1500];
        loop {
            let mut from: libc::sockaddr_in = std::mem::zeroed();
            let mut fromlen = size_of::<libc::sockaddr_in>() as u32;
            let n = libc::recvfrom(
                sock,
                buf.as_mut_ptr() as *mut _,
                buf.len(),
                0,
                &mut from as *mut _ as *mut _,
                &mut fromlen,
            );
            if n < 240 {
                continue;
            }
            let n = n as usize;
            let pkt = &buf[..n];
            if pkt.len() < 240 || pkt[236..240] != DHCP_MAGIC {
                continue;
            }
            let op = pkt[0];
            if op != 1 {
                continue;
            }
            let xid = &pkt[4..8];
            let flags = &pkt[10..12];
            let chaddr: [u8; 6] = pkt[28..34].try_into().unwrap();

            let mut msgtype = 0u8;
            let mut requested: Option<[u8; 4]> = None;
            let mut i = 240;
            while i < pkt.len() {
                let code = pkt[i];
                if code == 0 {
                    i += 1;
                    continue;
                }
                if code == OPT_END {
                    break;
                }
                if i + 2 > pkt.len() {
                    break;
                }
                let len = pkt[i + 1] as usize;
                if i + 2 + len > pkt.len() {
                    break;
                }
                let val = &pkt[i + 2..i + 2 + len];
                if code == OPT_MSGTYPE && !val.is_empty() {
                    msgtype = val[0];
                }
                if code == OPT_REQUESTED && val.len() == 4 {
                    requested = val.try_into().ok();
                }
                i += 2 + len;
            }
            if !(msgtype == MSG_DISCOVER || msgtype == MSG_REQUEST) {
                continue;
            }

            let last_octet = {
                let mut l = leases.lock().unwrap();
                let ciaddr: [u8; 4] = pkt[12..16].try_into().unwrap();
                let so = server_ip.octets();
                let wanted = requested
                    .or((ciaddr != [0; 4]).then_some(ciaddr))
                    .filter(|a| a[..3] == so[..3])
                    .map(|a| a[3]);
                l.assign(chaddr, wanted, started.elapsed().as_secs())
            };
            let so = server_ip.octets();
            let yiaddr = Ipv4Addr::new(so[0], so[1], so[2], last_octet);
            let reply_type = if msgtype == MSG_DISCOVER {
                MSG_OFFER
            } else {
                MSG_ACK
            };

            let out = build_reply(xid, flags, chaddr, yiaddr, server_ip, reply_type);
            let label = if reply_type == MSG_OFFER {
                "OFFER"
            } else {
                "ACK"
            };
            eprintln!("[dhcp] {label} -> {yiaddr} mac={:02x?}", chaddr);

            let dst = libc::sockaddr_in {
                sin_family: libc::AF_INET as u16,
                sin_port: 68u16.to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_be_bytes([so[0], so[1], so[2], 255]).to_be(),
                },
                sin_zero: [0; 8],
            };
            if libc::sendto(
                sock,
                out.as_ptr() as *const _,
                out.len(),
                0,
                &dst as *const _ as *const _,
                size_of_val(&dst) as u32,
            ) < 0
            {
                eprintln!(
                    "[dhcp] {label} not sent: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
    }
}

fn build_reply(
    xid: &[u8],
    flags: &[u8],
    chaddr: [u8; 6],
    yiaddr: Ipv4Addr,
    server_ip: Ipv4Addr,
    msgtype: u8,
) -> Vec<u8> {
    let mut b = vec![0u8; 240];
    b[0] = 2;
    b[1] = 1;
    b[2] = 6;
    b[3] = 0;
    b[4..8].copy_from_slice(xid);
    b[10..12].copy_from_slice(flags);
    b[16..20].copy_from_slice(&yiaddr.octets());
    b[20..24].copy_from_slice(&server_ip.octets());
    b[28..34].copy_from_slice(&chaddr);
    b[236..240].copy_from_slice(&DHCP_MAGIC);

    b.extend_from_slice(&[OPT_MSGTYPE, 1, msgtype]);
    b.extend_from_slice(&[OPT_SERVER, 4]);
    b.extend_from_slice(&server_ip.octets());
    b.extend_from_slice(&[OPT_LEASE, 4]);
    b.extend_from_slice(&LEASE_SECS.to_be_bytes());
    b.extend_from_slice(&[OPT_SUBNET, 4, 255, 255, 255, 0]);
    b.push(OPT_END);
    while b.len() < 300 {
        b.push(0);
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(n: u32) -> [u8; 6] {
        let b = n.to_be_bytes();
        [2, 0, b[0], b[1], b[2], b[3]]
    }

    #[test]
    fn same_client_same_address() {
        let mut l = Leases::new(100, 199);
        let a = l.assign(mac(1), None, 0);
        assert_eq!(l.assign(mac(2), None, 1), 101);
        assert_eq!(l.assign(mac(1), None, 5000), a);
    }

    #[test]
    fn full_pool_never_doubles_up_a_live_address() {
        let mut l = Leases::new(100, 104);
        for n in 0..5 {
            l.assign(mac(n), None, u64::from(n));
        }
        // Pool full: the newcomer takes the address of the one quiet the longest (mac 0).
        let ip = l.assign(mac(99), None, 10);
        assert_eq!(ip, 100);
        let mut held: Vec<u8> = l.entries.iter().map(|e| e.ip).collect();
        held.sort_unstable();
        held.dedup();
        assert_eq!(held.len(), l.entries.len());
        assert!(l.entries.iter().all(|e| e.mac != mac(0)));
    }

    #[test]
    fn expired_leases_free_their_address() {
        let mut l = Leases::new(100, 101);
        l.assign(mac(1), None, 0);
        l.assign(mac(2), None, 0);
        let later = u64::from(LEASE_SECS) + 1;
        l.assign(mac(3), None, later);
        assert_eq!(l.entries.len(), 1);
    }

    #[test]
    fn rotating_addresses_cannot_grow_the_table() {
        let mut l = Leases::new(100, 199);
        let mut seed = 0x2545_f491_u32;
        for t in 0..20_000u64 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let ip = l.assign(mac(seed), None, t);
            assert!((100..=199).contains(&ip));
            assert!(l.entries.len() <= 100);
        }
        let mut held: Vec<u8> = l.entries.iter().map(|e| e.ip).collect();
        held.sort_unstable();
        held.dedup();
        assert_eq!(held.len(), l.entries.len());
    }

    #[test]
    fn odd_pools_hold() {
        let mut l = Leases::new(1, 254);
        assert_eq!(l.assign(mac(1), None, 0), 1);
        let mut one = Leases::new(50, 50);
        assert_eq!(one.assign(mac(1), None, 0), 50);
        assert_eq!(one.assign(mac(2), None, 1), 50);
        assert_eq!(one.entries.len(), 1);
        let mut backwards = Leases::new(20, 10);
        assert_eq!(backwards.assign(mac(1), None, 0), 20);
    }

    #[test]
    fn a_client_keeps_the_address_it_asks_for() {
        let mut l = Leases::new(100, 199);
        // After a restart the table is empty; the Pi and the phone ask for what they had.
        assert_eq!(l.assign(mac(7), Some(150), 0), 150);
        assert_eq!(l.assign(mac(8), Some(100), 0), 100);
        // Someone else asking for a held address gets a different one.
        let other = l.assign(mac(9), Some(150), 1);
        assert_ne!(other, 150);
        // Outside the pool: ignored.
        assert!((100..=199).contains(&l.assign(mac(10), Some(20), 2)));
        // A known client keeps its address whatever it asks for.
        assert_eq!(l.assign(mac(7), Some(160), 3), 150);
    }
}
