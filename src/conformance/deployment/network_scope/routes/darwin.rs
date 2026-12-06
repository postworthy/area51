use std::io;

use super::{MAX_DUMP_BYTES, Rows, invalid};

// net/route.h and the NET_RT_DUMP2 writer in XNU. Keep parser fixtures
// runnable on Linux, and assert the pinned Darwin libc layout at build time.
const HEADER: usize = 92;
const VERSION: u8 = 5;
const GET2: u8 = 0x14;
const INET: u8 = 2;
const INET6: u8 = 30;
const LINK: u8 = 18;
const HOST: u32 = 0x4;
const LLINFO: u32 = 0x400;
const WASCLONED: u32 = 0x20000;

#[cfg(target_os = "macos")]
const _: () = {
    assert!(HEADER == std::mem::size_of::<libc::rt_msghdr2>());
    assert!(std::mem::offset_of!(libc::rt_msghdr2, rtm_index) == 4);
    assert!(std::mem::offset_of!(libc::rt_msghdr2, rtm_flags) == 8);
    assert!(std::mem::offset_of!(libc::rt_msghdr2, rtm_addrs) == 12);
    assert!(VERSION == libc::RTM_VERSION as u8);
    assert!(GET2 == libc::RTM_GET2 as u8);
    assert!(INET == libc::AF_INET as u8);
    assert!(INET6 == libc::AF_INET6 as u8);
    assert!(LINK == libc::AF_LINK as u8);
};

#[cfg(target_os = "macos")]
pub(in super::super) fn current() -> io::Result<Rows> {
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_UNSPEC,
        libc::NET_RT_DUMP2,
        0,
    ];
    // Supply a bounded output buffer up front. A growing table cannot turn a
    // size probe into a retry loop or leave us hashing a partial result.
    let mut data = vec![0; MAX_DUMP_BYTES];
    let mut length = data.len();
    // SAFETY: MIB and output pointers refer to initialized memory, and newp
    // is null, so this call can only read the kernel's route table.
    let result = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as u32,
            data.as_mut_ptr().cast(),
            &raw mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    let bytes = data
        .get(..length)
        .ok_or_else(|| invalid("Darwin default-route dump exceeds its byte limit"))?;
    parse_dump(bytes)
}

fn parse_dump(mut data: &[u8]) -> io::Result<Rows> {
    if data.len() > MAX_DUMP_BYTES {
        return Err(invalid("Darwin default-route dump exceeds its byte limit"));
    }
    let mut rows = Vec::new();
    while !data.is_empty() {
        let header = data
            .get(..HEADER)
            .ok_or_else(|| invalid("truncated Darwin route header"))?;
        let length = usize::from(u16::from_ne_bytes(header[..2].try_into().unwrap()));
        if length < HEADER || length % 4 != 0 || header[2..4] != [VERSION, GET2] {
            return Err(invalid("unsupported Darwin route header"));
        }
        let Some((message, rest)) = data.split_at_checked(length) else {
            return Err(invalid("truncated Darwin route record"));
        };
        data = rest;
        let flags = u32::from_ne_bytes(header[8..12].try_into().unwrap());
        let addresses = u32::from_ne_bytes(header[12..16].try_into().unwrap());
        if addresses > u8::MAX.into() {
            return Err(invalid("unsupported Darwin route address set"));
        }
        let mut sockaddrs = [None; 8];
        let mut trailing = &message[HEADER..];
        for (index, slot) in sockaddrs.iter_mut().enumerate() {
            if addresses & (1 << index) == 0 {
                continue;
            }
            let length = usize::from(
                *trailing
                    .first()
                    .ok_or_else(|| invalid("missing Darwin route address"))?,
            );
            if length == 1 || (length == 0 && !matches!(index, 2 | 3)) {
                return Err(invalid("invalid Darwin route address length"));
            }
            // Darwin route sockets round up to 32-bit alignment, even on
            // aarch64. An empty netmask still occupies four bytes.
            let Some((padded, rest)) = trailing.split_at_checked(length.max(1).next_multiple_of(4))
            else {
                return Err(invalid("truncated Darwin route address"));
            };
            trailing = rest;
            *slot = Some(&padded[..length]);
        }
        if !trailing.is_empty() {
            return Err(invalid("trailing Darwin route address bytes"));
        }
        let Some(destination) = sockaddrs[0] else {
            return Err(invalid("Darwin route is missing its destination"));
        };
        let family = destination[1];
        if !matches!(family, INET | INET6) || flags & (LLINFO | WASCLONED | HOST) != 0 {
            continue;
        }
        let destination = ip_address(destination, family)?;
        if destination.iter().any(|&octet| octet != 0) {
            continue;
        }
        let mask =
            sockaddrs[2].ok_or_else(|| invalid("Darwin default route is missing its netmask"))?;
        if mask
            .get(2..)
            .is_some_and(|mask| mask.iter().any(|&octet| octet != 0))
        {
            continue;
        }
        // The dump's forwarding rows have DST, GATEWAY, NETMASK and optional
        // IFA. Reject unexpected default-route forms instead of ignoring them.
        if addresses & !0b0010_0111 != 0 {
            return Err(invalid("unsupported Darwin default-route address set"));
        }
        let gateway =
            sockaddrs[1].ok_or_else(|| invalid("Darwin default route is missing its gateway"))?;
        let mut row = vec![family];
        row.extend(&header[4..6]); // interface index, including scoped routes
        row.extend(&header[8..12]); // flags, including RTF_IFSCOPE
        row.push(gateway[1]);
        if gateway[1] == LINK {
            let fields = gateway
                .get(..8)
                .ok_or_else(|| invalid("truncated Darwin default link gateway"))?;
            let significant =
                8 + usize::from(fields[5]) + usize::from(fields[6]) + usize::from(fields[7]);
            let link = gateway
                .get(2..significant)
                .ok_or_else(|| invalid("invalid Darwin default link gateway"))?;
            row.push(link.len() as u8);
            row.extend(link);
        } else {
            let ip = ip_address(gateway, family)?;
            row.push(ip.len() as u8);
            row.extend(ip);
        }
        if let Some(interface_address) = sockaddrs[5] {
            row.extend(ip_address(interface_address, family)?);
        }
        // Reference counts, route-use counters, and volatile metrics are
        // intentionally outside the observed forwarding identity.
        rows.push(row);
    }
    Ok(rows)
}

fn ip_address(sockaddr: &[u8], family: u8) -> io::Result<&[u8]> {
    match (family, sockaddr.get(1).copied(), sockaddr.len()) {
        (INET, Some(INET), 16) if sockaddr[2..4] == [0; 2] => Ok(&sockaddr[4..8]),
        // Include sin6_scope_id, but reject a nonzero port or flowinfo.
        (INET6, Some(INET6), 28) if sockaddr[2..8] == [0; 6] => Ok(&sockaddr[8..28]),
        _ => Err(invalid("unsupported Darwin route IP address")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(gateway: u8, usage: u32, scope: bool) -> Vec<u8> {
        let mut record = vec![0; HEADER];
        record[2..4].copy_from_slice(&[VERSION, GET2]);
        record[4..6].copy_from_slice(&2_u16.to_ne_bytes());
        let flags = 0x3 | if scope { 0x1000000 } else { 0 };
        record[8..12].copy_from_slice(&(flags as u32).to_ne_bytes());
        record[12..16].copy_from_slice(&7_u32.to_ne_bytes());
        record[16..20].copy_from_slice(&usage.to_ne_bytes());
        record[28..32].copy_from_slice(&usage.to_ne_bytes());
        let mut destination = [0; 16];
        destination[..2].copy_from_slice(&[16, INET]);
        record.extend(destination);
        let mut address = destination;
        address[4..8].copy_from_slice(&[192, 0, 2, gateway]);
        record.extend(address);
        record.extend([0; 4]); // A zero-length sockaddr for a default netmask.
        let length = record.len() as u16;
        record[..2].copy_from_slice(&length.to_ne_bytes());
        record
    }

    #[test]
    fn darwin_routes_bind_gateway_and_scope_without_usage_counters() -> io::Result<()> {
        let first = parse_dump(&route(1, 12, false))?;
        assert_eq!(first.len(), 1);
        assert_eq!(first, parse_dump(&route(1, 47, false))?);
        assert_ne!(first, parse_dump(&route(2, 12, false))?);
        assert_ne!(first, parse_dump(&route(1, 12, true))?);

        let mut ipv6 = route(1, 0, true);
        ipv6.truncate(HEADER);
        let mut addr = [0; 28];
        addr[..2].copy_from_slice(&[28, INET6]);
        ipv6.extend(addr);
        addr[8..10].copy_from_slice(&[0xfe, 0x80]);
        addr[24..28].copy_from_slice(&2_u32.to_ne_bytes());
        ipv6.extend(addr);
        ipv6.extend([0; 4]);
        let length = ipv6.len() as u16;
        ipv6[..2].copy_from_slice(&length.to_ne_bytes());
        let before = parse_dump(&ipv6)?;
        ipv6[HEADER + 28 + 24..HEADER + 56].copy_from_slice(&3_u32.to_ne_bytes());
        assert_ne!(before, parse_dump(&ipv6)?);
        Ok(())
    }

    #[test]
    fn darwin_routes_reject_truncation_and_unsupported_default_addresses() {
        let record = route(1, 12, false);
        assert!(parse_dump(&record[..record.len() - 1]).is_err());
        let mut invalid = record.clone();
        invalid[HEADER + 16] = 1;
        assert!(parse_dump(&invalid).is_err());
        let mut unknown = record;
        unknown[HEADER + 16 + 1] = 42;
        assert!(parse_dump(&unknown).is_err());
    }
}
