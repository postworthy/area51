//! Loopback controls for the host-side managed VMM, separate from guest probes.

use std::{
    ffi::OsStr,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    thread,
    time::{Duration, Instant},
};

use crate::Result;

const LOOPBACK: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
];
const CHALLENGE: &[u8] = b"area51 synthetic helper network canary";
const IO_TIMEOUT: Duration = Duration::from_secs(1);

pub(crate) struct HostNetworkCanaries {
    internet: [LoopbackCanary; 2],
    #[cfg(target_os = "linux")]
    abstract_socket: std::os::unix::net::UnixListener,
    #[cfg(target_os = "linux")]
    abstract_name: String,
}

struct LoopbackCanary {
    tcp: TcpListener,
    udp: UdpSocket,
}

impl HostNetworkCanaries {
    pub(crate) fn new() -> Result<Self> {
        let internet = [
            LoopbackCanary::new(LOOPBACK[0])?,
            LoopbackCanary::new(LOOPBACK[1])?,
        ];
        #[cfg(target_os = "linux")]
        let (abstract_socket, abstract_name) = abstract_control()?;
        Ok(Self {
            internet,
            #[cfg(target_os = "linux")]
            abstract_socket,
            #[cfg(target_os = "linux")]
            abstract_name,
        })
    }

    pub(crate) fn argument(&self) -> io::Result<String> {
        let [ipv4, ipv6] = &self.internet;
        Ok(format!(
            "{},{},{},{}",
            ipv4.tcp.local_addr()?.port(),
            ipv4.udp.local_addr()?.port(),
            ipv6.tcp.local_addr()?.port(),
            ipv6.udp.local_addr()?.port()
        ))
    }

    pub(crate) fn ipv6_ports(&self) -> io::Result<(u16, u16)> {
        let [_, ipv6] = &self.internet;
        Ok((ipv6.tcp.local_addr()?.port(), ipv6.udp.local_addr()?.port()))
    }

    pub(crate) fn require_quiet(&self) -> Result<()> {
        for canary in &self.internet {
            require_empty(canary.tcp.accept(), "TCP listener")?;
            require_empty(canary.udp.recv(&mut [0; CHALLENGE.len()]), "UDP listener")?;
        }
        #[cfg(target_os = "linux")]
        require_empty(self.abstract_socket.accept(), "abstract Unix listener")?;
        Ok(())
    }

    pub(crate) fn abstract_name(&self) -> &str {
        #[cfg(target_os = "linux")]
        return &self.abstract_name;
        #[cfg(target_os = "macos")]
        ""
    }
}

#[cfg(target_os = "linux")]
fn abstract_control() -> Result<(std::os::unix::net::UnixListener, String)> {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixListener, UnixStream},
    };
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| "cannot generate an abstract socket canary name")?;
    let name = format!("a51-canary-{:032x}", u128::from_be_bytes(random));
    let address = SocketAddr::from_abstract_name(name.as_bytes())?;
    let listener = UnixListener::bind_addr(&address)?;
    let host = UnixStream::connect_addr(&address)?;
    let (peer, _) = listener.accept()?;
    crate::host::verify_peer(&peer, std::process::id())?;
    drop(host);
    listener.set_nonblocking(true)?;
    Ok((listener, name))
}

#[cfg(target_os = "linux")]
pub(super) fn probe_linux_unix(name: &OsStr, pathname: &std::path::Path) -> Result<()> {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixStream},
        },
    };
    let address = SocketAddr::from_abstract_name(name.as_bytes())?;
    match UnixStream::connect_addr(&address) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {}
        Err(error) => {
            return Err(
                format!("abstract Unix socket did not return a policy denial: {error}").into(),
            );
        }
        Ok(_) => return Err("managed VMM reached the unrelated abstract Unix socket".into()),
    }
    eprintln!("Managed VMM denied the unrelated abstract Unix socket.");
    match UnixStream::connect(pathname) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            eprintln!("Managed VMM denied the unrelated pathname Unix socket.");
        }
        Err(error) => return Err(format!("pathname Unix socket diagnostic failed: {error}").into()),
        Ok(_) => return Err("managed VMM reached the unrelated pathname Unix socket".into()),
    }
    Ok(())
}

impl LoopbackCanary {
    fn new(address: IpAddr) -> Result<Self> {
        let local = SocketAddr::new(address, 0);
        let tcp = TcpListener::bind(local)?;
        tcp.set_nonblocking(true)?;
        let mut tester = TcpStream::connect_timeout(&tcp.local_addr()?, IO_TIMEOUT)?;
        tester.set_write_timeout(Some(IO_TIMEOUT))?;
        tester.write_all(CHALLENGE)?;
        let deadline = Instant::now() + IO_TIMEOUT;
        let (mut peer, sender) = loop {
            match tcp.accept() {
                Ok(connection) => break connection,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) => {
                    return Err(format!(
                        "host {address} TCP positive control could not accept: {error}"
                    )
                    .into());
                }
            }
        };
        peer.set_nonblocking(false)?;
        peer.set_read_timeout(Some(IO_TIMEOUT))?;
        let mut payload = [0; CHALLENGE.len()];
        peer.read_exact(&mut payload).map_err(|error| {
            format!("host {address} TCP positive control could not read: {error}")
        })?;
        if payload != CHALLENGE || sender != tester.local_addr()? {
            return Err("host TCP positive control failed".into());
        }

        let udp = UdpSocket::bind(local)?;
        let sender = UdpSocket::bind(local)?;
        udp.set_read_timeout(Some(IO_TIMEOUT))?;
        sender.send_to(CHALLENGE, udp.local_addr()?)?;
        let mut payload = [0; CHALLENGE.len() + 1];
        let (count, peer) = udp.recv_from(&mut payload).map_err(|error| {
            format!("host {address} UDP positive control could not read: {error}")
        })?;
        if &payload[..count] != CHALLENGE || peer != sender.local_addr()? {
            return Err("host UDP positive control failed".into());
        }
        udp.set_nonblocking(true)?;
        Ok(Self { tcp, udp })
    }
}

fn require_empty<T>(result: io::Result<T>, endpoint: &str) -> Result<()> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
        Err(error) => Err(error.into()),
        Ok(_) => Err(format!("synthetic host {endpoint} received unexpected traffic").into()),
    }
}

pub(super) fn probe_denials(argument: &OsStr) -> Result<()> {
    let ports: Vec<u16> = argument
        .to_str()
        .ok_or("invalid synthetic host network endpoints")?
        .splitn(5, ',')
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()?;
    let [tcp4, udp4, tcp6, udp6]: [u16; 4] = ports
        .try_into()
        .map_err(|_| "expected four synthetic host network endpoints")?;
    for (address, tcp, udp) in [(LOOPBACK[0], tcp4, udp4), (LOOPBACK[1], tcp6, udp6)] {
        if tcp == 0 || udp == 0 {
            return Err("invalid synthetic host network port".into());
        }
        let local = SocketAddr::new(address, 0);
        require_denied(
            TcpStream::connect_timeout(&SocketAddr::new(address, tcp), IO_TIMEOUT),
            address,
            "TCP connect",
        )?;
        require_denied(TcpListener::bind(local), address, "TCP listen")?;
        let sending = UdpSocket::bind(local)
            .and_then(|socket| socket.send_to(CHALLENGE, SocketAddr::new(address, udp)));
        require_denied(sending, address, "UDP send")?;
    }
    eprintln!("Managed VMM denied IPv4 and IPv6 TCP connect/listen and UDP send.");
    Ok(())
}

fn require_denied<T>(result: io::Result<T>, address: IpAddr, operation: &str) -> Result<()> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        Err(error) => Err(format!(
            "managed VMM {operation} on {address} did not return a policy denial: {error}"
        )
        .into()),
        Ok(_) => Err(format!("managed VMM performed prohibited {operation} on {address}").into()),
    }
}
