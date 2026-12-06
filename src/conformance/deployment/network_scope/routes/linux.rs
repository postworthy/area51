use std::{
    io, mem,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::{Duration, Instant},
};

use super::{MAX_DUMP_BYTES, Rows, invalid};

const NETLINK_HEADER: usize = 16;
const ROUTE_HEADER: usize = 12;
const SEQUENCE: u32 = 1;
const DUMP_TIMEOUT: Duration = Duration::from_secs(1);

pub(in super::super) fn current() -> io::Result<Rows> {
    let mut rows = dump(libc::AF_INET as u8)?;
    rows.extend(dump(libc::AF_INET6 as u8)?);
    Ok(rows)
}

fn dump(family: u8) -> io::Result<Rows> {
    // SAFETY: creates a dedicated nonblocking routing-query socket.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful socket call returned a fresh owned descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: Linux's sockaddr_nl is plain integer storage, and padding must be zero.
    let mut kernel: libc::sockaddr_nl = unsafe { mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let mut query = [0; NETLINK_HEADER + ROUTE_HEADER];
    query[..4].copy_from_slice(&((NETLINK_HEADER + ROUTE_HEADER) as u32).to_ne_bytes());
    query[4..6].copy_from_slice(&libc::RTM_GETROUTE.to_ne_bytes());
    query[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    query[8..12].copy_from_slice(&SEQUENCE.to_ne_bytes());
    query[16] = family;
    // SAFETY: both pointers refer to initialized, fixed-size data for this call.
    let written = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            query.as_ptr().cast(),
            query.len(),
            0,
            (&raw const kernel).cast(),
            mem::size_of_val(&kernel) as libc::socklen_t,
        )
    };
    if written < 0 {
        return Err(io::Error::last_os_error());
    }
    if written as usize != query.len() {
        return Err(invalid("incomplete Linux default-route query"));
    }
    let deadline = Instant::now() + DUMP_TIMEOUT;
    let mut total = 0;
    let mut buffer = vec![0; 64 * 1024];
    let mut rows = Vec::new();
    loop {
        let length = receive(&fd, &mut buffer, deadline)?;
        total += length;
        if total > MAX_DUMP_BYTES {
            return Err(invalid("Linux default-route dump exceeds its byte limit"));
        }
        if parse_datagram(&buffer[..length], family, &mut rows)? {
            return Ok(rows);
        }
    }
}

fn receive(fd: &OwnedFd, buffer: &mut [u8], deadline: Instant) -> io::Result<usize> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Linux default-route dump timed out",
            ));
        }
        let timeout_ms = remaining.as_millis().max(1) as libc::c_int;
        let mut ready = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: ready refers to one initialized, writable pollfd.
        let result = unsafe { libc::poll(&raw mut ready, 1, timeout_ms) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if result == 0 {
            continue;
        }
        if ready.revents != libc::POLLIN {
            return Err(invalid("Linux default-route socket lost a complete reply"));
        }
        // SAFETY: Both structs contain only integer and pointer storage. All
        // recvmsg pointers below refer to exclusive writable storage.
        let mut sender: libc::sockaddr_nl = unsafe { mem::zeroed() };
        let mut message: libc::msghdr = unsafe { mem::zeroed() };
        let mut data = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        message.msg_name = (&raw mut sender).cast();
        message.msg_namelen = mem::size_of_val(&sender) as libc::socklen_t;
        message.msg_iov = &raw mut data;
        message.msg_iovlen = 1;
        // SAFETY: descriptors and all writable buffers remain live through the syscall.
        let length = unsafe { libc::recvmsg(fd.as_raw_fd(), &raw mut message, 0) };
        if length < 0 {
            let error = io::Error::last_os_error();
            if matches!(
                error.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                continue;
            }
            return Err(error);
        }
        if length == 0
            || message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
            || message.msg_namelen as usize != mem::size_of_val(&sender)
            || libc::c_int::from(sender.nl_family) != libc::AF_NETLINK
            || sender.nl_pid != 0
            || sender.nl_groups != 0
        {
            return Err(invalid(
                "Linux default-route reply was not a complete unicast kernel message",
            ));
        }
        return Ok(length as usize);
    }
}

fn parse_datagram(mut data: &[u8], family: u8, rows: &mut Rows) -> io::Result<bool> {
    while data.len() >= NETLINK_HEADER {
        let length = u32::from_ne_bytes(data[..4].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes(data[4..6].try_into().unwrap());
        let flags = u16::from_ne_bytes(data[6..8].try_into().unwrap());
        if length < NETLINK_HEADER
            || length > data.len()
            || u32::from_ne_bytes(data[8..12].try_into().unwrap()) != SEQUENCE
            || flags & libc::NLM_F_DUMP_INTR as u16 != 0
        {
            return Err(invalid("invalid or interrupted Linux default-route dump"));
        }
        let Some((message, rest)) = data.split_at_checked(length.next_multiple_of(4)) else {
            return Err(invalid("truncated Linux default-route dump alignment"));
        };
        let body = &message[NETLINK_HEADER..length];
        match i32::from(kind) {
            libc::NLMSG_DONE
                if rest.is_empty() && (body.is_empty() || body == 0_i32.to_ne_bytes()) =>
            {
                return Ok(true);
            }
            kind if kind == i32::from(libc::RTM_NEWROUTE) => {
                if let Some(row) = parse_route(body, family)? {
                    rows.push(row);
                }
            }
            _ => {
                return Err(invalid(
                    "Linux default-route dump ended without a successful kernel reply",
                ));
            }
        }
        data = rest;
    }
    if !data.is_empty() {
        return Err(invalid("truncated Linux default-route dump header"));
    }
    Ok(false)
}

fn parse_route(data: &[u8], family: u8) -> io::Result<Option<Vec<u8>>> {
    let Some((header, mut attributes)) = data.split_at_checked(ROUTE_HEADER) else {
        return Err(invalid("truncated Linux route record"));
    };
    let width = match i32::from(family) {
        libc::AF_INET => 4,
        libc::AF_INET6 => 16,
        _ => return Err(invalid("unsupported Linux route family")),
    };
    let flags = u32::from_ne_bytes(header[8..12].try_into().unwrap());
    if header[0] != family || usize::from(header[1]).max(usize::from(header[2])) > width * 8 {
        return Err(invalid("unexpected Linux route family or prefix"));
    }
    if header[1] != 0 || flags & libc::RTM_F_CLONED != 0 {
        return Ok(None);
    }
    if header[2] != 0 {
        return Err(invalid("unsupported Linux source-specific default route"));
    }
    let unicast = header[7] == libc::RTN_UNICAST;
    if !unicast
        && !matches!(
            header[7],
            libc::RTN_BLACKHOLE | libc::RTN_UNREACHABLE | libc::RTN_PROHIBIT | libc::RTN_THROW
        )
    {
        return Err(invalid("unsupported Linux default-route type"));
    }
    let mut stable = std::collections::BTreeMap::new();
    while !attributes.is_empty() {
        let Some((tag, _)) = attributes.split_at_checked(4) else {
            return Err(invalid("truncated Linux default-route attribute header"));
        };
        let length = usize::from(u16::from_ne_bytes(tag[..2].try_into().unwrap()));
        let kind = u16::from_ne_bytes(tag[2..].try_into().unwrap());
        if length < 4 || length > attributes.len() {
            return Err(invalid("invalid Linux default-route attribute length"));
        }
        let body = &attributes[4..length];
        let Some((_, rest)) = attributes.split_at_checked(length.next_multiple_of(4)) else {
            return Err(invalid("truncated Linux default-route attribute alignment"));
        };
        attributes = rest;
        match kind {
            libc::RTA_DST | libc::RTA_SRC
                if body.len() == width && body.iter().all(|&octet| octet == 0) =>
            {
                continue;
            }
            // Uses/refcounts/cache timestamps and seconds-to-expiry fluctuate
            // even when the configured forwarding row is unchanged.
            libc::RTA_CACHEINFO if body.len() == 32 => continue,
            libc::RTA_EXPIRES if body.len() == 4 => continue,
            libc::RTA_PAD if body.is_empty() => continue,
            libc::RTA_IIF | libc::RTA_OIF | libc::RTA_PRIORITY | libc::RTA_TABLE
                if body.len() == 4 => {}
            libc::RTA_GATEWAY | libc::RTA_PREFSRC if body.len() == width => {}
            libc::RTA_PREF if body.len() == 1 => {}
            _ => return Err(invalid("unsupported Linux default-route attribute")),
        }
        if stable.insert(kind, body).is_some() {
            return Err(invalid("duplicate Linux default-route attribute"));
        }
    }
    if unicast
        && stable
            .get(&libc::RTA_OIF)
            .is_none_or(|bytes| *bytes == [0; 4])
    {
        return Err(invalid(
            "Linux unicast default route has no output interface",
        ));
    }
    let mut row = header.to_vec();
    for (kind, body) in stable {
        row.extend(kind.to_be_bytes());
        row.push(body.len() as u8);
        row.extend(body);
    }
    Ok(Some(row))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(kind: u16, body: &[u8], dst: &mut Vec<u8>) {
        let length = body.len() + 4;
        dst.extend((length as u16).to_ne_bytes());
        dst.extend(kind.to_ne_bytes());
        dst.extend(body);
        dst.resize(dst.len() + length.next_multiple_of(4) - length, 0);
    }

    fn route(gateway: u8, usage: u8) -> Vec<u8> {
        let mut body = vec![
            libc::AF_INET as u8,
            0,
            0,
            0,
            254,
            3,
            0,
            libc::RTN_UNICAST,
            0,
            0,
            0,
            0,
        ];
        attribute(libc::RTA_OIF, &2_u32.to_ne_bytes(), &mut body);
        attribute(libc::RTA_GATEWAY, &[192, 0, 2, gateway], &mut body);
        attribute(libc::RTA_CACHEINFO, &[usage; 32], &mut body);
        body
    }

    fn message(kind: u16, flags: u16, body: &[u8]) -> Vec<u8> {
        let mut message = ((NETLINK_HEADER + body.len()) as u32)
            .to_ne_bytes()
            .to_vec();
        message.extend(kind.to_ne_bytes());
        message.extend(flags.to_ne_bytes());
        message.extend(SEQUENCE.to_ne_bytes());
        message.extend(0_u32.to_ne_bytes());
        message.extend(body);
        message
    }

    #[test]
    fn linux_routes_distinguish_default_gateway_changes_and_ignore_counter_changes()
    -> io::Result<()> {
        let family = libc::AF_INET as u8;
        let first = parse_route(&route(1, 6), family)?;
        assert_eq!(first, parse_route(&route(1, 19), family)?);
        assert_ne!(first, parse_route(&route(2, 6), family)?);

        let family6 = libc::AF_INET6 as u8;
        let mut ipv6 = vec![family6, 0, 0, 0, 254, 3, 0, libc::RTN_UNICAST, 0, 0, 0, 0];
        attribute(libc::RTA_OIF, &2_u32.to_ne_bytes(), &mut ipv6);
        attribute(libc::RTA_GATEWAY, &[0x20; 16], &mut ipv6);
        let before = parse_route(&ipv6, family6)?;
        *ipv6.last_mut().unwrap() = 2;
        assert_ne!(before, parse_route(&ipv6, family6)?);

        let flags = libc::NLM_F_MULTI as u16;
        let mut data = message(libc::RTM_NEWROUTE, flags, &route(2, 6));
        data.extend(message(libc::RTM_NEWROUTE, flags, &route(1, 6)));
        data.extend(message(
            libc::NLMSG_DONE as u16,
            flags,
            &0_i32.to_ne_bytes(),
        ));
        let mut rows = Vec::new();
        assert!(parse_datagram(&data, family, &mut rows)?);
        assert_eq!(
            rows,
            [parse_route(&route(2, 1), family)?.unwrap(), first.unwrap()]
        );
        Ok(())
    }

    #[test]
    fn linux_routes_fail_closed_for_interrupted_malformed_and_unsupported_dumps() {
        let family = libc::AF_INET as u8;
        let done = message(libc::NLMSG_DONE as u16, libc::NLM_F_DUMP_INTR as u16, &[]);
        assert!(parse_datagram(&done, family, &mut Vec::new()).is_err());
        let frame = message(libc::RTM_NEWROUTE, libc::NLM_F_MULTI as u16, &route(1, 2));
        assert!(parse_datagram(&frame[..frame.len() - 1], family, &mut Vec::new()).is_err());
        assert!(!parse_datagram(&frame, family, &mut Vec::new()).unwrap());
        for kind in [libc::RTA_MULTIPATH, libc::RTA_VIA, 30 /* RTA_NH_ID */] {
            let mut unknown = route(1, 2);
            attribute(kind, &[0; 4], &mut unknown);
            assert!(parse_route(&unknown, family).is_err());
        }
        let mut sourced = route(1, 2);
        sourced[2] = 24;
        assert!(parse_route(&sourced, family).is_err());
    }
}
