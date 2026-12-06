//! Guest-side network controls for the installed worker.

use std::{
    fs::{self, File},
    io::{self, Read, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV6, TcpListener, TcpStream, UdpSocket},
    path::Path,
    time::Duration,
};

use area51::protocol::{self, REPLY};

const TIMEOUT: Duration = Duration::from_millis(500);
const CANARY: &[u8] = b"area51 synthetic guest IPv6 canary";
const MAX_ROUTE_BYTES: u64 = 16 * 1024;

pub(super) fn only_local_interfaces(directory: &Path) -> io::Result<bool> {
    let mut loopback_found = false;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        match entry.file_name().to_str() {
            Some("lo") => loopback_found = true,
            Some("dummy0") => {}
            _ => return Ok(false),
        }
        if !fs::symlink_metadata(entry.path().join("device"))
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
        {
            return Ok(false);
        }
    }
    Ok(loopback_found)
}

pub(super) fn probe_ipv4_routes(broker: &mut impl Write) -> io::Result<()> {
    let mut routes = String::new();
    File::open("/proc/net/route")?
        .take(MAX_ROUTE_BYTES + 1)
        .read_to_string(&mut routes)?;
    if routes.len() as u64 > MAX_ROUTE_BYTES || !ipv4_main_routes_are_local(&routes) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "guest IPv4 main route table is not confined to loopback",
        ));
    }
    broker.write_all(&[REPLY])
}

const IPV4_HEADER: &str = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT";

fn ipv4_main_routes_are_local(routes: &str) -> bool {
    let mut lines = routes.lines();
    let Some(header) = lines.next() else {
        return false;
    };
    if !header
        .split_ascii_whitespace()
        .eq(IPV4_HEADER.split_ascii_whitespace())
    {
        return false;
    }
    // Linux emits the IPv4 main table only and prints addresses as native integers.
    lines.all(|route| {
        let fields: Vec<_> = route.split_ascii_whitespace().collect();
        let [
            "lo",
            destination,
            "00000000",
            "0001" | "0005",
            refs,
            used,
            metric,
            mask,
            mtu,
            window,
            irtt,
        ] = fields.as_slice()
        else {
            return false;
        };
        let (Some(destination), Some(mask)) =
            (ipv4_route_address(destination), ipv4_route_address(mask))
        else {
            return false;
        };
        let mask = u32::from(mask);
        destination.is_loopback()
            && mask.leading_ones() >= 8
            && mask.leading_ones() == mask.count_ones()
            && u32::from(destination) & !mask == 0
            && [refs, used, metric, mtu, window, irtt]
                .into_iter()
                .all(|value| value.parse::<u32>().is_ok())
    })
}

fn ipv4_route_address(hex: &str) -> Option<Ipv4Addr> {
    if hex.len() != 8 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(hex, 16)
        .ok()
        .map(|address| Ipv4Addr::from(address.to_ne_bytes()))
}

pub(super) fn probe_udp_route_lookup(broker: &mut impl Write) -> io::Result<()> {
    // Fixed documentation addresses (RFC 5737 and RFC 3849). UDP connect
    // exercises kernel route selection without sending an application datagram.
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?.connect((Ipv4Addr::LOCALHOST, 9))?;
    UdpSocket::bind(loopback(0))?.connect(loopback(9))?;
    let ipv4 = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    require_udp_route_denial(ipv4.connect((Ipv4Addr::new(192, 0, 2, 1), 9)), "IPv4")?;
    let ipv6 = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))?;
    require_udp_route_denial(
        ipv6.connect((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 9)),
        "IPv6",
    )?;
    broker.write_all(&[REPLY])
}

fn require_udp_route_denial(result: io::Result<()>, family: &str) -> io::Result<()> {
    match result {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NetworkUnreachable
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::PermissionDenied
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(io::Error::other(format!(
            "unexpected guest {family} UDP route lookup error: {error}"
        ))),
        Ok(()) => Err(io::Error::other(format!(
            "guest {family} UDP route lookup unexpectedly reached a non-loopback route"
        ))),
    }
}

pub(super) fn probe_ipv6(broker: &mut (impl Read + Write)) -> io::Result<()> {
    let tcp_port = u16::from_be_bytes(protocol::read(broker)?);
    let udp_port = u16::from_be_bytes(protocol::read(broker)?);
    if tcp_port == 0 || udp_port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing IPv6 host canary port",
        ));
    }

    let mut routes = String::new();
    File::open("/proc/net/ipv6_route")?
        .take(MAX_ROUTE_BYTES + 1)
        .read_to_string(&mut routes)?;
    if routes.len() as u64 > MAX_ROUTE_BYTES || !ipv6_routes_are_local(&routes) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "guest IPv6 route table is not confined to loopback",
        ));
    }

    let tcp_address = loopback(tcp_port);
    if !TcpStream::connect_timeout(&tcp_address.into(), TIMEOUT)
        .is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "guest was not refused before opening its IPv6 TCP control",
        ));
    }
    let listener = TcpListener::bind(tcp_address)?;
    listener.set_nonblocking(true)?;
    let mut sender = TcpStream::connect_timeout(&tcp_address.into(), TIMEOUT)?;
    sender.set_write_timeout(Some(TIMEOUT))?;
    sender.write_all(CANARY)?;
    let (mut receiver, peer) = listener.accept()?;
    receiver.set_nonblocking(false)?;
    receiver.set_read_timeout(Some(TIMEOUT))?;
    let mut payload = [0; CANARY.len()];
    receiver.read_exact(&mut payload)?;
    if payload != CANARY || peer != sender.local_addr()? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "guest IPv6 TCP positive control failed",
        ));
    }

    let udp_address = loopback(udp_port);
    let receiver = UdpSocket::bind(udp_address)?;
    receiver.set_read_timeout(Some(TIMEOUT))?;
    let sender = UdpSocket::bind(loopback(0))?;
    sender.send_to(CANARY, udp_address)?;
    let mut payload = [0; CANARY.len() + 1];
    let (len, peer) = receiver.recv_from(&mut payload)?;
    if &payload[..len] != CANARY || peer != sender.local_addr()? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "guest IPv6 UDP positive control failed",
        ));
    }
    broker.write_all(&[REPLY])
}

fn loopback(port: u16) -> SocketAddrV6 {
    SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0)
}

fn ipv6_routes_are_local(routes: &str) -> bool {
    // Linux UAPI linux/route.h. A reject route cannot forward a packet.
    const RTF_UP: u32 = 0x0001;
    const RTF_REJECT: u32 = 0x0200;
    const UNSPECIFIED: &str = "00000000000000000000000000000000";
    const LOCALHOST: &str = "00000000000000000000000000000001";

    let mut loopback_found = false;
    for route in routes.lines() {
        let fields: Vec<_> = route.split_ascii_whitespace().collect();
        let [
            destination,
            prefix,
            source,
            source_prefix,
            gateway,
            _,
            _,
            _,
            flags,
            device,
        ] = fields.as_slice()
        else {
            return false;
        };
        if !fields[..9]
            .iter()
            .zip([32, 2, 32, 2, 32, 8, 8, 8, 8])
            .all(|(field, width)| {
                field.len() == width && field.as_bytes().iter().all(u8::is_ascii_hexdigit)
            })
        {
            return false;
        }
        let Ok(flags) = u32::from_str_radix(flags, 16) else {
            return false;
        };
        if flags & RTF_REJECT != 0 {
            continue;
        }
        if flags & RTF_UP == 0 {
            return false;
        }
        if (
            *destination,
            *prefix,
            *source,
            *source_prefix,
            *gateway,
            *device,
        ) != (LOCALHOST, "80", UNSPECIFIED, "00", UNSPECIFIED, "lo")
        {
            return false;
        }
        loopback_found = true;
    }
    loopback_found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_route_check_requires_a_specific_denial() {
        for kind in [
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::HostUnreachable,
            io::ErrorKind::PermissionDenied,
        ] {
            assert!(require_udp_route_denial(Err(kind.into()), "IPv4").is_ok());
        }
        assert!(
            require_udp_route_denial(Err(io::ErrorKind::AddrNotAvailable.into()), "IPv6").is_err()
        );

        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let connected = socket.connect((Ipv4Addr::LOCALHOST, 9));
        assert!(connected.is_ok());
        assert!(require_udp_route_denial(connected, "IPv4").is_err());
    }

    #[test]
    fn permits_empty_or_loopback_ipv4_main_table_and_rejects_other_rows() {
        let address = u32::from_ne_bytes([127, 0, 0, 0]);
        let outside = u32::from_ne_bytes([10, 0, 0, 0]);
        let mask = u32::from_ne_bytes([255, 0, 0, 0]);
        let wide = u32::from_ne_bytes([254, 0, 0, 0]);
        let noncontiguous = u32::from_ne_bytes([255, 0, 255, 0]);
        let local = format!("lo {address:08X} 00000000 0001 0 0 0 {mask:08X} 0 0 0");
        assert!(ipv4_main_routes_are_local(IPV4_HEADER));
        let host = u32::from_ne_bytes([127, 0, 0, 1]);
        assert!(ipv4_main_routes_are_local(&format!(
            "{IPV4_HEADER}\nlo {host:08X} 00000000 0005 0 0 0 FFFFFFFF 0 0 0\n"
        )));
        assert!(ipv4_main_routes_are_local(&format!(
            "{IPV4_HEADER}\n{local}\n"
        )));
        assert!(!ipv4_main_routes_are_local(""));
        assert!(!ipv4_main_routes_are_local(&local));
        for route in [
            "lo 00000000 00000000 0001 0 0 0 00000000 0 0 0".to_owned(),
            local.replace("lo", "dummy0"),
            local.replace(&format!("{address:08X}"), &format!("{outside:08X}")),
            local.replacen("00000000", &format!("{address:08X}"), 1),
            local.replace("0001", "0003"),
            local.replace(&format!("{mask:08X}"), &format!("{wide:08X}")),
            local.replace(&format!("{mask:08X}"), &format!("{noncontiguous:08X}")),
            local.replace(&format!("{address:08X}"), "not-hex!"),
            local.replace("0 0 0", "0 0"),
        ] {
            assert!(
                !ipv4_main_routes_are_local(&format!("{IPV4_HEADER}\n{local}\n{route}\n")),
                "{route}"
            );
        }
    }

    #[cfg(target_env = "gnu")]
    #[test]
    fn requires_loopback_and_rejects_an_unknown_or_device_backed_interface() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let directory = fixture.path();
        fs::create_dir(directory.join("dummy0"))?;
        assert!(!only_local_interfaces(directory)?);
        fs::create_dir(directory.join("lo"))?;
        assert!(only_local_interfaces(directory)?);
        fs::create_dir(directory.join("eth0"))?;
        assert!(!only_local_interfaces(directory)?);
        fs::remove_dir(directory.join("eth0"))?;
        std::os::unix::fs::symlink("missing-device", directory.join("dummy0/device"))?;
        assert!(!only_local_interfaces(directory)?);
        Ok(())
    }

    const LOCAL: &str = "00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001 lo";
    const REJECT: &str = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo";

    #[test]
    fn requires_loopback_and_rejects_forwardable_and_malformed_ipv6_routes() {
        assert!(ipv6_routes_are_local(LOCAL));
        assert!(ipv6_routes_are_local(&format!(
            "{REJECT}\n{LOCAL}\n{REJECT}\n"
        )));
        assert!(!ipv6_routes_are_local(REJECT));
        assert!(!ipv6_routes_are_local(
            &LOCAL.replace("80200001", "80200000")
        ));
        assert!(!ipv6_routes_are_local(""));
        assert!(!ipv6_routes_are_local(&format!("{LOCAL}\ninvalid")));
        for route in [
            REJECT.replace("00200200 lo", "00000001 lo"),
            LOCAL.replace("lo", "eth0"),
            LOCAL.replace("01 80", "00 00"),
            LOCAL.replace("80 ", "40 "),
            LOCAL.replace("00 00 0000", "00 40 0000"),
        ] {
            assert!(!ipv6_routes_are_local(&format!("{LOCAL}\n{route}")));
        }
    }
}
