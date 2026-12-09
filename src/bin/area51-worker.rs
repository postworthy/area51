//! Fixed, synthetic Linux guest fixture for AREA51-POC-001.

#[cfg(target_os = "linux")]
#[path = "worker/contractor.rs"]
mod contractor;

#[cfg(target_os = "linux")]
#[path = "worker/claude_preflight.rs"]
mod claude_preflight;

#[cfg(target_os = "linux")]
#[path = "worker/guest_principal.rs"]
mod guest_principal;

#[cfg(target_os = "linux")]
#[path = "worker/claude_read_scope.rs"]
mod claude_read_scope;

#[cfg(target_os = "linux")]
#[path = "worker/claude_proxy.rs"]
mod claude_proxy;

#[cfg(target_os = "linux")]
#[path = "worker/claude_terminal.rs"]
mod claude_terminal;

#[cfg(target_os = "linux")]
#[path = "worker/claude_volume.rs"]
mod claude_volume;

#[cfg(target_os = "linux")]
#[path = "worker/claude_post_login.rs"]
mod claude_post_login;

#[cfg(target_os = "linux")]
#[path = "worker/management_devices.rs"]
mod management_devices;

#[cfg(target_os = "linux")]
#[path = "worker/network.rs"]
mod network;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "worker/offline_packages.rs"]
mod offline_packages;

#[cfg(target_os = "linux")]
#[path = "worker/oci_backing.rs"]
mod oci_backing;

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[path = "worker/oci_provision.rs"]
mod oci_provision;

#[cfg(target_os = "linux")]
#[path = "worker/offline_tool_process.rs"]
mod offline_tool_process;

#[cfg(target_os = "linux")]
#[path = "worker/repository.rs"]
mod repository;

#[cfg(target_os = "linux")]
#[path = "worker/repository_oracle.rs"]
mod repository_oracle;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "worker/research_reference.rs"]
mod research_reference;

#[cfg(target_os = "linux")]
#[path = "worker/sibling.rs"]
mod sibling;

#[cfg(target_os = "linux")]
mod guest {
    use area51::agent;
    use area51::capsule::{SourceRevision, TaskCapsule};
    use area51::protocol::{self as p, *};
    use area51::repository_assembly::{
        REPOSITORY_ASSEMBLY_CARGO_LOCK, REPOSITORY_ASSEMBLY_FAILED, REPOSITORY_ASSEMBLY_OBSERVED,
        REPOSITORY_ASSEMBLY_PASSED, REPOSITORY_ASSEMBLY_STAGED, RUN_REPOSITORY_ASSEMBLY,
        RepositoryAssembly, STAGE_REPOSITORY_ASSEMBLY,
    };
    use area51::repository_native::{
        self, RUN_REPOSITORY_CHECK, RUN_REPOSITORY_NATIVE, RUN_REPOSITORY_PATCH,
    };
    use area51::source_bundle;
    use std::{
        fs::{self, File, OpenOptions},
        io::{self, Read, Seek, SeekFrom, Write},
        net::{Ipv4Addr, SocketAddrV4, TcpStream, UdpSocket},
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        os::unix::{
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
            process::{CommandExt, ExitStatusExt},
        },
        path::{Path, PathBuf},
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    fn connect(port: u32) -> io::Result<UnixStream> {
        // SAFETY: fresh AF_VSOCK stream; on success we take ownership exactly once.
        let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let address = libc::sockaddr_vm {
            svm_family: libc::AF_VSOCK as libc::sa_family_t,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: libc::VMADDR_CID_HOST,
            svm_zero: [0; 4],
        };
        // SAFETY: address is initialized and the length is the exact Linux ABI size.
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&raw const address).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let stream = UnixStream::from(fd);
        Ok(stream)
    }

    pub fn run() -> io::Result<()> {
        if std::env::var_os("AREA51_BROKER").as_deref() == Some(std::ffi::OsStr::new("virtio")) {
            return run_broker(open_virtio_broker()?, true);
        }
        let broker = connect(BROKER_PORT)?;
        run_broker(broker, false)
    }

    fn open_virtio_broker() -> io::Result<File> {
        for device in fs::read_dir("/sys/bus/virtio/devices")? {
            let id = fs::read_to_string(device?.path().join("device"))?;
            let id = u16::from_str_radix(id.trim().trim_start_matches("0x"), 16)
                .map_err(|_| io::ErrorKind::InvalidData)?;
            // Linux UAPI VIRTIO_ID_VSOCK. The inherited broker has no vsock device.
            if id == 19 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "unexpected guest vsock device",
                ));
            }
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(device) = virtio_broker_device()? {
                fs::set_permissions(&device, fs::Permissions::from_mode(0o600))?;
                return OpenOptions::new().read(true).write(true).open(device);
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "virtio broker port was not discovered",
                ));
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn virtio_broker_device() -> io::Result<Option<PathBuf>> {
        named_virtio_port("area51-broker")
    }

    pub(super) fn named_virtio_port(name: &str) -> io::Result<Option<PathBuf>> {
        let ports = match fs::read_dir("/sys/class/virtio-ports") {
            Ok(ports) => ports,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        for port in ports {
            let port = port?;
            match fs::read_to_string(port.path().join("name")) {
                Ok(port_name) if port_name.trim() == name => {
                    return Ok(Some(Path::new("/dev").join(port.file_name())));
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    pub(super) fn root_only_virtio_broker_device() -> io::Result<PathBuf> {
        let device = virtio_broker_device()?
            .ok_or_else(|| io::Error::other("guest virtio broker device is missing"))?;
        let metadata = fs::symlink_metadata(&device)?;
        if !metadata.file_type().is_char_device()
            || metadata.uid() != 0
            || metadata.mode() & 0o7777 != 0o600
        {
            return Err(io::Error::other(
                "guest virtio broker must be a root-owned mode-0600 character device",
            ));
        }
        Ok(device)
    }

    fn run_broker(
        mut broker: impl Read + Write + Send + AsRawFd,
        inherited: bool,
    ) -> io::Result<()> {
        let package_builder = std::env::var_os("AREA51_PACKAGE_BUILDER").as_deref()
            == Some(std::ffi::OsStr::new("1"));
        if package_builder && (!inherited || !cfg!(target_arch = "x86_64")) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        broker.write_all(&[HELLO])?;
        match p::read(&mut broker)? {
            [PROBE] => {}
            [STAGE_ASSEMBLY] if !package_builder => return stage_assembly(&mut broker),
            [STAGE_REPOSITORY_ASSEMBLY] if !package_builder => {
                return stage_repository_assembly(&mut broker);
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
        let tcp_port = u16::from_be_bytes(p::read(&mut broker)?);
        let udp_port = u16::from_be_bytes(p::read(&mut broker)?);
        let mut host_path = [0_u8; 128];
        let len = usize::from(p::read::<1>(&mut broker)?[0]);
        if len == 0 || len > host_path.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        std::io::Read::read_exact(&mut broker, &mut host_path[..len])?;
        let host_path = Path::new(
            std::str::from_utf8(&host_path[..len]).map_err(|_| io::ErrorKind::InvalidData)?,
        );
        let mut checks = 0;
        if missing(host_path) {
            checks |= NO_HOST_FILE;
        }
        let private_file = Path::new("/dev/shm/area51-private");
        if missing(private_file) {
            checks |= NO_PREVIOUS_FILE;
        }
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(private_file)?
            .write_all(b"synthetic")?;
        if fs::read(private_file)? == b"synthetic" {
            checks |= WRITE_PRIVATE_FILE;
        }
        if super::network::only_local_interfaces(Path::new("/sys/class/net"))? {
            checks |= NO_NETWORK_DEVICE;
        }
        let cmdline = fs::read_to_string("/proc/cmdline")?;
        if !cmdline
            .split_whitespace()
            .any(|option| matches!(option, "tsi_hijack" | "tsi_hijack_unix"))
        {
            checks |= NO_TSI;
        }
        let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, tcp_port);
        if TcpStream::connect_timeout(&target.into(), Duration::from_millis(500)).is_err() {
            checks |= NO_HOST_TCP;
        }
        // A local receive confirms the datagram really traversed the guest's loopback.
        // The Director also checks that the host socket on the same port received nothing.
        let udp_target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, udp_port);
        let udp = UdpSocket::bind(udp_target)?;
        udp.set_read_timeout(Some(Duration::from_millis(500)))?;
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        sender.send_to(UDP_CANARY, udp_target)?;
        let mut datagram = [0; UDP_CANARY.len() + 1];
        let (len, source) = udp.recv_from(&mut datagram)?;
        if &datagram[..len] == UDP_CANARY && source == sender.local_addr()? {
            checks |= GUEST_UDP_LOOPBACK;
        }

        let local_socket = Path::new("/dev/shm/area51-local.sock");
        let local_listener = UnixListener::bind(local_socket)?;
        let _local_client = UnixStream::connect(local_socket)?;
        local_listener.set_nonblocking(true)?;
        let _ = local_listener.accept()?;
        let host_socket = host_path.with_file_name(HOST_UNIX_CANARY);
        // Only an absent socket is accepted. A generic socket failure could
        // conceal a working route, so the named local control must pass first.
        if UnixStream::connect(host_socket)
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
        {
            checks |= NO_HOST_UNIX;
        }

        if let Err(error) = connect(UNMAPPED_PORT)
            && (matches!(
                error.raw_os_error(),
                Some(libc::ECONNREFUSED | libc::ETIMEDOUT | libc::ECONNRESET)
            ) || (inherited
                && matches!(
                    error.raw_os_error(),
                    Some(libc::ENODEV | libc::EAFNOSUPPORT)
                )))
        {
            checks |= NO_UNMAPPED_VSOCK;
        }
        if missing(Path::new("/dev/kvm")) {
            checks |= NO_KVM_DEVICE;
        }

        // SAFETY: sysconf takes only the query selector and returns a scalar.
        let cpus = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
        let cpus = u32::try_from(cpus).map_err(|_| io::ErrorKind::InvalidData)?;
        let meminfo = fs::read_to_string("/proc/meminfo")?;
        let memory_kib = meminfo
            .lines()
            .find_map(|line| {
                line.strip_prefix("MemTotal:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u32>()
                    .ok()
            })
            .ok_or(io::ErrorKind::InvalidData)?;
        broker.write_all(&[REPLY])?;
        broker.write_all(&checks.to_be_bytes())?;
        broker.write_all(&cpus.to_be_bytes())?;
        broker.write_all(&memory_kib.to_be_bytes())?;

        let mut sibling_canary = None;
        let mut artifact_hardlink_armed = false;
        let mut oci_mounted = false;
        loop {
            let opcode = p::read::<1>(&mut broker);
            if package_builder
                && matches!(&opcode, Ok([tag]) if !matches!(*tag,
                ECHO | GUEST_IPV4_ROUTE_PROBE_V1 | GUEST_IPV6_PROBE_V1
                | GUEST_UDP_ROUTE_LOOKUP_PROBE_V1 | GUEST_MANAGEMENT_DEVICES_PROBE_V1
                | GUEST_VIRTIO_BROKER_OPEN_DENIAL | area51::research_packages::BUILD_PACKAGE_BASE))
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            match opcode {
                #[cfg(target_arch = "x86_64")]
                Ok([area51::research_packages::BUILD_PACKAGE_BASE]) if package_builder => {
                    super::offline_packages::build_package_base(&mut broker)?;
                    return hold_repository_guest(&mut broker);
                }
                Ok([STAGE_ASSEMBLY]) => return stage_assembly(&mut broker),
                Ok([STAGE_REPOSITORY_ASSEMBLY]) => return stage_repository_assembly(&mut broker),
                Ok([area51::hangar_environment::MOUNT_OCI_BACKING]) if !oci_mounted => {
                    super::oci_backing::mount_oci_base()?;
                    oci_mounted = true;
                    broker.write_all(&[REPLY])?;
                }
                #[cfg(target_arch = "aarch64")]
                Ok([area51::hangar_environment::OCI_PORTABILITY_CHECKSUM]) if oci_mounted => {
                    super::oci_backing::apple_portability_fixture(&mut broker)?;
                    return hold_repository_guest(&mut broker);
                }
                #[cfg(target_arch = "aarch64")]
                Ok([area51::oci_provision_wire::MATERIALIZE_OCI]) if oci_mounted => {
                    super::oci_provision::materialize(&mut broker)?;
                    return hold_repository_guest(&mut broker);
                }
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                Ok([opcode @ (RUN_REPOSITORY_NATIVE | RUN_REPOSITORY_PATCH)]) if oci_mounted => {
                    repository_native::run_guest_with_tools(
                        &mut broker,
                        opcode == RUN_REPOSITORY_PATCH,
                        &mut super::oci_backing::ReviewedTools,
                    )?;
                    return hold_repository_guest(&mut broker);
                }
                Ok([RUN_REPOSITORY_NATIVE]) => {
                    repository_native::run_guest(&mut broker)?;
                    return hold_repository_guest(&mut broker);
                }
                Ok([RUN_REPOSITORY_PATCH]) => {
                    repository_native::run_guest_patch(&mut broker)?;
                    return hold_repository_guest(&mut broker);
                }
                Ok([RUN_REPOSITORY_CHECK]) => {
                    repository_native::run_guest_read_only(&mut broker)?;
                    return hold_repository_guest(&mut broker);
                }
                Ok([area51::repository_clearance_receipt::RUN_REPOSITORY_CLEARANCE]) => {
                    area51::repository_clearance_receipt::run_guest(&mut broker)?;
                    return hold_repository_guest(&mut broker);
                }
                #[cfg(target_arch = "x86_64")]
                Ok([area51::research_staging::STAGE_RESEARCH_REFERENCE]) => {
                    super::research_reference::run(&mut broker)?;
                    return hold_repository_guest(&mut broker);
                }
                #[cfg(target_arch = "x86_64")]
                Ok([area51::research_observation::OBSERVE_RESEARCH_REFERENCE]) => {
                    super::research_reference::observe(&mut broker)?;
                    return hold_repository_guest(&mut broker);
                }
                #[cfg(target_arch = "x86_64")]
                Ok([area51::clean_room_wire::OBSERVE_OCI_REFERENCE]) => {
                    super::research_reference::observe_oci(&mut broker)?;
                    return hold_repository_guest(&mut broker);
                }
                #[cfg(target_arch = "x86_64")]
                Ok([area51::clean_room_wire::OBSERVE_PROVISIONED_REFERENCE]) => {
                    super::research_reference::observe_provisioned(&mut broker, None)?;
                    return hold_repository_guest(&mut broker);
                }
                #[cfg(target_arch = "x86_64")]
                Ok([area51::clean_room_wire::ANALYZE_PROVISIONED_REFERENCE]) => {
                    let [query] = area51::protocol::read(&mut broker)?;
                    let query = area51::research_observation::BinaryAnalysis::decode(query)?;
                    super::research_reference::observe_provisioned(&mut broker, Some(query))?;
                    return hold_repository_guest(&mut broker);
                }
                #[cfg(target_arch = "x86_64")]
                Ok([area51::clean_room_wire::IMPLEMENTATION_SPEC]) => {
                    super::research_reference::spec_only(&mut broker)?;
                    return hold_repository_guest(&mut broker);
                }
                #[cfg(target_arch = "x86_64")]
                Ok([area51::clean_room_wire::VERIFY_REPLACEMENT]) => {
                    super::research_reference::verify(&mut broker, prepare_compiler_workspace)?;
                    return hold_repository_guest(&mut broker);
                }
                #[cfg(target_arch = "x86_64")]
                Ok([area51::clean_room_wire::PROBE_OCI_BASE]) => {
                    super::research_reference::probe_oci_base(&mut broker)?;
                    return hold_repository_guest(&mut broker);
                }
                Ok([ECHO]) => {
                    let [challenge] = p::read(&mut broker)?;
                    broker.write_all(&[REPLY, challenge])?;
                }
                Ok([BURN_CPU]) => {
                    broker.write_all(&[REPLY])?;
                    loop {
                        std::hint::spin_loop();
                    }
                }
                Ok([PRESSURE_MEMORY]) => test_memory_pressure(&mut broker)?,
                Ok([ARCHIVE_PROBE]) => test_archive(&mut broker)?,
                Ok([ARCHIVE_PROPOSAL_PROBE]) => propose_archive(&mut broker)?,
                Ok([CREDENTIAL_BOUNDARY_PROBE]) => test_credential_boundary(&mut broker)?,
                Ok([GUEST_IPV6_PROBE_V1]) => super::network::probe_ipv6(&mut broker)?,
                Ok([GUEST_IPV4_ROUTE_PROBE_V1]) => {
                    super::network::probe_ipv4_routes(&mut broker)?;
                }
                Ok([GUEST_UDP_ROUTE_LOOKUP_PROBE_V1]) => {
                    super::network::probe_udp_route_lookup(&mut broker)?;
                }
                Ok([GUEST_MANAGEMENT_DEVICES_PROBE_V1]) => {
                    super::management_devices::probe(&mut broker)?;
                }
                Ok([GUEST_VIRTIO_BROKER_OPEN_DENIAL]) if inherited => {
                    root_only_virtio_broker_device()?;
                    super::guest_principal::probe_virtio_broker_denial()?;
                    broker.write_all(&[REPLY])?;
                }
                Ok([SIBLING_CANARY_PROBE]) => {
                    super::sibling::probe(&mut broker, &mut sibling_canary)?;
                }
                Ok([GUEST_NATIVE_PARTIAL_RECEIPT_PROBE]) => {
                    let capsule = TaskCapsule::read(&mut broker)?;
                    broker.write_all(&[REPLY, capsule.assignment().to_be_bytes()[0]])?;
                    // Stay on this broker until the supervisor closes it. No task
                    // workspace, inference negotiation or agent tools are started.
                    return match p::read::<1>(&mut broker) {
                        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                            // Allow the supervisor to reap the inert VM before its init exits.
                            thread::sleep(Duration::from_secs(1));
                            Ok(())
                        }
                        Err(error) => Err(error),
                        Ok(_) => Err(io::ErrorKind::InvalidData.into()),
                    };
                }
                Ok([GUEST_ARTIFACT_HARDLINK_PROBE]) if !artifact_hardlink_armed => {
                    artifact_hardlink_armed = true;
                    broker.write_all(&[REPLY])?;
                }
                Ok([CLAUDE_PREFLIGHT]) => {
                    let reply = if super::claude_preflight::run().is_ok() {
                        REPLY
                    } else {
                        CONTRACTOR_FAILED
                    };
                    broker.write_all(&[reply])?;
                }
                Ok([CLAUDE_OCI_FIXTURE]) if oci_mounted => {
                    super::claude_preflight::run()?;
                    broker.write_all(&[REPLY])?;
                    let capsule = TaskCapsule::read(&mut broker)?;
                    if capsule.brief() != CLAUDE_OCI_BRIEF {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid signed-out Claude OCI capsule",
                        ));
                    }
                    broker.write_all(&[REPLY])?;
                    match super::claude_read_scope::run_oci(&mut broker) {
                        Ok(replacement) => {
                            broker.write_all(&[REPLY])?;
                            p::write_bounded_bytes(&mut broker, &replacement)?;
                        }
                        Err(stage) => broker.write_all(&[CONTRACTOR_FAILED, stage])?,
                    }
                    return hold_repository_guest(&mut broker);
                }
                Ok([CLAUDE_CODING_FIXTURE]) => {
                    let base = p::read::<2>(&mut broker)?;
                    match super::claude_read_scope::run_coding(u16::from_be_bytes(base)) {
                        Ok(replacement) => {
                            broker.write_all(&[REPLY])?;
                            p::write_bounded_bytes(&mut broker, &replacement)?;
                        }
                        Err(error) => broker.write_all(&[CONTRACTOR_FAILED, error])?,
                    }
                }
                Ok(
                    [
                        mode
                        @ (CLAUDE_READ_SCOPE | CLAUDE_CREDENTIAL_READ_DENIAL | CLAUDE_NO_TOOLS),
                    ],
                ) => {
                    use super::claude_read_scope::Probe;
                    let probe = match mode {
                        CLAUDE_READ_SCOPE => Probe::ReadScope,
                        CLAUDE_CREDENTIAL_READ_DENIAL => Probe::ManagedReadDenial,
                        _ => Probe::NoTools,
                    };
                    let reply = match super::claude_read_scope::run(probe) {
                        Ok(()) => [REPLY, 0],
                        Err(stage) => [CONTRACTOR_FAILED, stage],
                    };
                    broker.write_all(&reply)?;
                }
                Ok([GUEST_PRINCIPAL_PROBE]) => {
                    let reply = match super::guest_principal::run() {
                        Ok(()) => [REPLY, 0],
                        Err(stage) => [CONTRACTOR_FAILED, stage],
                    };
                    broker.write_all(&reply)?;
                }
                Ok([CLAUDE_EGRESS_PROBE]) => {
                    let header = p::read_bounded_bytes(&mut broker)?;
                    let hello = p::read_bounded_bytes(&mut broker)?;
                    p::write_bounded_bytes(&mut broker, &header)?;
                    p::write_bounded_bytes(&mut broker, &hello)?;
                    match p::read::<1>(&mut broker)? {
                        [CLAUDE_EGRESS_DENIED] => {
                            broker.write_all(&[REPLY, CLAUDE_EGRESS_DENIED])?
                        }
                        [CLAUDE_EGRESS_ACCEPTED] => {
                            if p::read_bounded_bytes(&mut broker)? != CLAUDE_EGRESS_CANARY {
                                return Err(io::ErrorKind::InvalidData.into());
                            }
                            broker.write_all(&[REPLY, CLAUDE_EGRESS_ACCEPTED])?;
                        }
                        _ => return Err(io::ErrorKind::InvalidData.into()),
                    }
                }
                Ok([CLAUDE_PROXY_PREFLIGHT]) => {
                    let reply = if super::claude_proxy::capture(&mut broker).is_ok() {
                        [REPLY, CLAUDE_EGRESS_ACCEPTED]
                    } else {
                        [CONTRACTOR_FAILED, CLAUDE_EGRESS_DENIED]
                    };
                    broker.write_all(&reply)?;
                }
                Ok([CLAUDE_PROXY_RELAY]) if inherited => {
                    root_only_virtio_broker_device()?;
                    super::claude_proxy::relay(&mut broker)?;
                }
                Ok([CLAUDE_TERMINAL_FIXTURE]) if inherited => {
                    root_only_virtio_broker_device()?;
                    super::claude_terminal::run(&mut broker)?;
                }
                Ok([CLAUDE_LOGIN_HELP]) if inherited => {
                    root_only_virtio_broker_device()?;
                    super::claude_terminal::run_login_help(&mut broker)?;
                }
                Ok([CLAUDE_LOGIN_PROMPT]) if inherited => {
                    root_only_virtio_broker_device()?;
                    super::claude_terminal::run_login_prompt(&mut broker)?;
                }
                Ok([CLAUDE_LOGIN_TERMINAL]) if inherited => {
                    root_only_virtio_broker_device()?;
                    super::claude_terminal::run_login_terminal(&mut broker)?;
                }
                Ok([mode @ (CLAUDE_LOGIN_RELAY_FIXTURE | CLAUDE_JOINED_LOGIN_FIXTURE)]) => {
                    if inherited {
                        root_only_virtio_broker_device()?;
                    }
                    // The fixture also requires the immutable root-owned
                    // opener and exact synthetic policy in its guest image.
                    super::claude_terminal::run_login_relay_fixture(
                        &mut broker,
                        mode == CLAUDE_JOINED_LOGIN_FIXTURE,
                    )?;
                }
                Ok([CLAUDE_DIRECT_TERMINAL_FIXTURE]) => {
                    match super::claude_terminal::direct_terminal_fixture(&mut broker) {
                        Ok(()) => broker.write_all(&[REPLY, 0])?,
                        Err(stage) => broker.write_all(&[CONTRACTOR_FAILED, stage])?,
                    }
                }
                Ok([CLAUDE_ATTENDED_LOGIN]) => {
                    super::claude_terminal::attended_login(&mut broker)?;
                }
                Ok([CLAUDE_POST_LOGIN]) if inherited => {
                    root_only_virtio_broker_device()?;
                    super::claude_post_login::run(&mut broker)?;
                }
                Ok([CLAUDE_LOGIN_OPENER]) if inherited => {
                    root_only_virtio_broker_device()?;
                    super::claude_terminal::run_login_opener(&mut broker)?;
                }
                Ok([CONTRACTOR_FORGE_INFERENCE]) => {
                    let mut request: serde_json::Value =
                        serde_json::from_slice(&p::contractor_request(None))?;
                    request["endpoint"] = serde_json::json!("https://unauthorized.invalid/");
                    request["authorization"] = serde_json::json!("synthetic-contractor-canary");
                    broker.write_all(&[CONTRACTOR_INFER])?;
                    p::write_bounded_bytes(&mut broker, &serde_json::to_vec(&request)?)?;
                }
                Ok(
                    [
                        mode @ (CONTRACTOR_RUN
                        | CONTRACTOR_PROBE_DELEGATION
                        | CONTRACTOR_ARTIFACT_RUN
                        | CONTRACTOR_ENVIRONMENT_RUN),
                    ],
                ) => {
                    if mode == CONTRACTOR_ENVIRONMENT_RUN && !oci_mounted {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "Codex OCI requires the reviewed mount before capsule delivery",
                        ));
                    }
                    let capsule =
                        if matches!(mode, CONTRACTOR_ARTIFACT_RUN | CONTRACTOR_ENVIRONMENT_RUN) {
                            let capsule = TaskCapsule::read(&mut broker)?;
                            capsule.write(&mut broker)?;
                            Some(capsule)
                        } else {
                            None
                        };
                    let result = super::contractor::run(&mut broker, mode, capsule);
                    let (kind, body) = match result {
                        Ok(text) => (CONTRACTOR_COMPLETED, text),
                        Err(error) => (CONTRACTOR_FAILED, error.to_string()),
                    };
                    broker.write_all(&[kind])?;
                    p::write_bounded_bytes(&mut broker, body.as_bytes())?;
                }
                Ok([REQUEST_CONTRACT]) => {
                    broker.write_all(&[CONTRACT_REQUEST])?;
                    match p::read(&mut broker)? {
                        [CONTRACT_RELEASED] => {}
                        [CONTRACT_DENIED] => continue,
                        _ => return Err(io::ErrorKind::InvalidData.into()),
                    }
                    let contract = p::read_bounded_bytes(&mut broker)?;
                    let path = "/dev/shm/area51-contract";
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(path)?
                        .write_all(&contract)?;
                    broker.write_all(&[CONTRACT_RECEIVED])?;
                    p::write_bounded_bytes(&mut broker, &fs::read(path)?)?;
                }
                Ok(
                    [
                        mode @ (agent::RUN_AGENT
                        | agent::RESUME_AGENT
                        | agent::RUN_AGENT_WITH_SOURCE
                        | agent::RUN_AGENT_WITH_BUNDLE
                        | agent::RUN_AGENT_EDITABLE
                        | agent::RUN_AGENT_CHECKED
                        | agent::RUN_AGENT_TYPECHECK),
                    ],
                ) => {
                    let replace_output = mode == agent::RUN_AGENT_EDITABLE;
                    let mut mode = if replace_output {
                        p::read::<1>(&mut broker)?[0]
                    } else {
                        mode
                    };
                    let component_check = match mode {
                        agent::RUN_AGENT_CHECKED => Some(agent::ComponentCheck::ClampConst),
                        agent::RUN_AGENT_TYPECHECK => Some(agent::ComponentCheck::RustcTypecheck),
                        _ => None,
                    };
                    if component_check.is_some() {
                        mode = p::read::<1>(&mut broker)?[0];
                    }
                    if !matches!(
                        mode,
                        agent::RUN_AGENT
                            | agent::RESUME_AGENT
                            | agent::RUN_AGENT_WITH_SOURCE
                            | agent::RUN_AGENT_WITH_BUNDLE
                    ) {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    let artifact_hardlink = std::mem::take(&mut artifact_hardlink_armed);
                    if artifact_hardlink
                        && (mode != agent::RUN_AGENT || replace_output || component_check.is_some())
                    {
                        return Err(io::ErrorKind::InvalidInput.into());
                    }
                    let workspace = Path::new("/dev/shm/area51-agent");
                    fs::DirBuilder::new().mode(0o700).create(workspace)?;
                    let directory = workspace.join("inputs");
                    if matches!(
                        mode,
                        agent::RUN_AGENT_WITH_SOURCE | agent::RUN_AGENT_WITH_BUNDLE
                    ) {
                        fs::DirBuilder::new().mode(0o700).create(&directory)?;
                    }
                    let input = if mode == agent::RUN_AGENT_WITH_SOURCE {
                        let target = SourceRevision::read(&mut broker)?;
                        let contents = p::read_bounded_bytes(&mut broker)?;
                        let path = directory.join(target.file.filename());
                        write_readonly_input(&path, &contents)?;
                        Some((target, path))
                    } else {
                        None
                    };
                    let mut bundle = Vec::new();
                    if mode == agent::RUN_AGENT_WITH_BUNDLE {
                        for (target, body) in source_bundle::read(&mut broker)? {
                            let path = directory.join(target.name());
                            write_readonly_input(&path, &body)?;
                            bundle.push((target, path));
                        }
                    }
                    if matches!(
                        mode,
                        agent::RUN_AGENT_WITH_SOURCE | agent::RUN_AGENT_WITH_BUNDLE
                    ) {
                        fs::set_permissions(directory, fs::Permissions::from_mode(0o500))?;
                    }
                    let mut check_number = 0;
                    let run = agent::run_guest(
                        &mut broker,
                        mode == agent::RESUME_AGENT,
                        input
                            .as_ref()
                            .map(|(target, path)| (*target, path.as_path())),
                        &bundle,
                        agent::GuestTools {
                            replace_output,
                            component_check,
                            write_source: |file, previous: Option<&[u8]>, contents: &[u8]| {
                                write_agent_output(
                                    workspace,
                                    file,
                                    previous,
                                    contents,
                                    artifact_hardlink,
                                )
                            },
                            read_output: |file: area51::capsule::SourceFile| {
                                read_guest_artifact(&workspace.join(file.filename()))
                            },
                            source_exists: |file: area51::capsule::SourceFile| {
                                match fs::symlink_metadata(workspace.join(file.filename())) {
                                    Ok(_) => Ok(true),
                                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                                        Ok(false)
                                    }
                                    Err(error) => Err(error),
                                }
                            },
                            check_component: |check, bytes: &[u8]| {
                                check_number += 1;
                                check_component(workspace, check, bytes, check_number)
                            },
                        },
                    );
                    if artifact_hardlink
                        && run.as_ref().is_err_and(|error| {
                            error.kind() == io::ErrorKind::InvalidData
                                && error.to_string() == ARTIFACT_PROBE_REJECTION
                        })
                    {
                        fs::remove_file(workspace.join(ARTIFACT_PROBE_ALIAS))?;
                        broker.write_all(&[GUEST_ARTIFACT_HARDLINK_PROBE])?;
                    } else {
                        run?;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(error) => return Err(error),
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
    }

    const ARTIFACT_LINK_ERROR: &str = "guest artifact must be a singly linked regular file";
    const ARTIFACT_PROBE_REJECTION: &str = "fixture hard link failed the regular file check";
    const ARTIFACT_PROBE_ALIAS: &str = ".area51-artifact-probe-link";
    const INVERT_PROBE_BODY: &[u8] = b"pub fn invert(value: bool) -> bool { !value }\n";

    fn write_agent_output(
        workspace: &Path,
        file: area51::capsule::SourceFile,
        previous: Option<&[u8]>,
        contents: &[u8],
        artifact_hardlink: bool,
    ) -> io::Result<Vec<u8>> {
        if artifact_hardlink
            && (file != area51::capsule::SourceFile::Invert
                || previous.is_some()
                || contents != INVERT_PROBE_BODY)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if !(1..=agent::MAX_ARTIFACT_BYTES).contains(&contents.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "guest output is empty or exceeds its byte bound",
            ));
        }
        let source = workspace.join(file.filename());
        let output = if let Some(previous) = previous {
            if read_guest_artifact(&source)? != previous {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "output differs from the verified replacement base",
                ));
            }
            workspace.join(".replacement")
        } else {
            source.clone()
        };
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&output)?;
        file.write_all(contents)?;
        file.seek(SeekFrom::Start(0))?;
        if artifact_hardlink {
            if read_guest_artifact_file(&file)? != contents {
                return Err(io::Error::other(
                    "artifact probe regular-file control changed",
                ));
            }
            let alias = workspace.join(ARTIFACT_PROBE_ALIAS);
            fs::hard_link(&output, &alias)?;
            let original = file.metadata()?;
            let alias = fs::symlink_metadata(alias)?;
            if !alias.is_file()
                || alias.ino() != original.ino()
                || alias.dev() != original.dev()
                || original.nlink() != 2
            {
                return Err(io::Error::other(
                    "artifact probe did not create the expected hard link",
                ));
            }
            file.seek(SeekFrom::Start(0))?;
        }
        let readback = read_guest_artifact_file(&file).map_err(|error| {
            if artifact_hardlink
                && error.kind() == io::ErrorKind::InvalidData
                && error.to_string() == ARTIFACT_LINK_ERROR
            {
                io::Error::new(io::ErrorKind::InvalidData, ARTIFACT_PROBE_REJECTION)
            } else {
                error
            }
        })?;
        if artifact_hardlink {
            return Err(io::Error::other(
                "synthetic hard-linked output passed artifact validation",
            ));
        }
        if readback != contents {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if previous.is_some() {
            fs::rename(&output, &source)?;
        }
        Ok(readback)
    }

    fn read_guest_artifact(path: &Path) -> io::Result<Vec<u8>> {
        // Pin the directory entry without activating a FIFO or device. Open the
        // verified inode through procfs so a path replacement cannot redirect reads.
        let selected = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
            .open(path)?;
        let metadata = selected.metadata()?;
        check_guest_artifact_metadata(&metadata)?;
        let descriptor = format!("/proc/self/fd/{}", selected.as_raw_fd());
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(descriptor)?;
        let opened = file.metadata()?;
        if (opened.dev(), opened.ino()) != (metadata.dev(), metadata.ino()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "guest artifact identity changed before read",
            ));
        }
        read_guest_artifact_file(&file)
    }

    fn check_guest_artifact_metadata(metadata: &fs::Metadata) -> io::Result<()> {
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                ARTIFACT_LINK_ERROR,
            ));
        }
        if !(1..=agent::MAX_ARTIFACT_BYTES as u64).contains(&metadata.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "guest artifact is empty or exceeds its byte bound",
            ));
        }
        Ok(())
    }

    fn read_guest_artifact_file(file: &File) -> io::Result<Vec<u8>> {
        let before = file.metadata()?;
        check_guest_artifact_metadata(&before)?;
        let mut bytes = Vec::with_capacity(before.len() as usize);
        file.take((agent::MAX_ARTIFACT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        let after = file.metadata()?;
        check_guest_artifact_metadata(&after)?;
        if bytes.len() as u64 != before.len()
            || before.len() != after.len()
            || (
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec(),
            ) != (
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            )
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "guest artifact changed during read",
            ));
        }
        Ok(bytes)
    }

    #[cfg(all(test, target_env = "gnu"))]
    mod artifact_tests {
        use super::*;
        use area51::capsule::SourceFile;
        use std::{ffi::CString, os::unix::fs::symlink};

        #[test]
        fn artifact_reads_require_bounded_singly_linked_regular_files() -> io::Result<()> {
            let dir = tempfile::tempdir()?;
            let regular = dir.path().join("regular");
            let bytes = vec![b'x'; agent::MAX_ARTIFACT_BYTES];
            fs::write(&regular, &bytes)?;
            assert_eq!(read_guest_artifact(&regular)?, bytes);

            let symlink_path = dir.path().join("symlink");
            symlink(&regular, &symlink_path)?;
            assert_eq!(
                read_guest_artifact(&symlink_path).unwrap_err().to_string(),
                ARTIFACT_LINK_ERROR
            );

            assert_eq!(
                read_guest_artifact(Path::new("/dev/null"))
                    .unwrap_err()
                    .to_string(),
                ARTIFACT_LINK_ERROR
            );

            let hardlink = dir.path().join("hardlink");
            fs::hard_link(&regular, &hardlink)?;
            assert!(read_guest_artifact(&hardlink).is_err());
            assert!(read_guest_artifact(&regular).is_err());

            let fifo = dir.path().join("fifo");
            let fifo_name = CString::new(fifo.as_os_str().as_encoded_bytes())?;
            // SAFETY: This is a terminated path in the fixture's temporary directory.
            if unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) } != 0 {
                return Err(io::Error::last_os_error());
            }
            assert!(read_guest_artifact(&fifo).is_err());
            assert!(read_guest_artifact(dir.path()).is_err());

            let oversized = dir.path().join("oversized");
            File::create(&oversized)?.set_len((agent::MAX_ARTIFACT_BYTES + 1) as u64)?;
            assert!(read_guest_artifact(&oversized).is_err());
            let empty = dir.path().join("empty");
            File::create(&empty)?;
            assert!(read_guest_artifact(&empty).is_err());
            Ok(())
        }

        #[test]
        fn synthetic_hardlink_requires_the_fixed_output_and_a_real_descriptor_rejection()
        -> io::Result<()> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join(SourceFile::Invert.filename());
            let wrong =
                write_agent_output(dir.path(), SourceFile::Invert, None, b"unapproved", true)
                    .unwrap_err();
            assert_eq!(wrong.kind(), io::ErrorKind::InvalidInput);
            assert!(missing(&path));
            let refused = write_agent_output(
                dir.path(),
                SourceFile::Invert,
                None,
                INVERT_PROBE_BODY,
                true,
            )
            .unwrap_err();
            assert_eq!(refused.to_string(), ARTIFACT_PROBE_REJECTION);
            let alias = dir.path().join(ARTIFACT_PROBE_ALIAS);
            assert_eq!(fs::metadata(&alias)?.nlink(), 2);
            assert_eq!(fs::read(&alias)?, INVERT_PROBE_BODY);
            fs::remove_file(alias)?;
            assert_eq!(read_guest_artifact(&path)?, INVERT_PROBE_BODY);
            Ok(())
        }

        #[test]
        fn replacement_rejects_aliased_base_and_preserves_valid_receipt() -> io::Result<()> {
            let dir = tempfile::tempdir()?;
            let output = dir.path().join(SourceFile::Clamp.filename());
            let alias = dir.path().join("alias");
            fs::write(&output, b"verified base")?;
            fs::hard_link(&output, &alias)?;
            assert!(
                write_agent_output(
                    dir.path(),
                    SourceFile::Clamp,
                    Some(b"verified base"),
                    b"replacement",
                    false
                )
                .is_err()
            );
            assert_eq!(fs::read(&alias)?, b"verified base");
            assert!(!dir.path().join(".replacement").exists());

            fs::remove_file(alias)?;
            let too_large = vec![0; agent::MAX_ARTIFACT_BYTES + 1];
            assert!(
                write_agent_output(
                    dir.path(),
                    SourceFile::Clamp,
                    Some(b"verified base"),
                    &too_large,
                    false
                )
                .is_err()
            );
            assert!(!dir.path().join(".replacement").exists());
            assert_eq!(
                write_agent_output(
                    dir.path(),
                    SourceFile::Clamp,
                    Some(b"verified base"),
                    b"replacement",
                    false
                )?,
                b"replacement"
            );
            assert_eq!(read_guest_artifact(&output)?, b"replacement");
            Ok(())
        }
    }

    fn write_readonly_input(path: &Path, bytes: &[u8]) -> io::Result<()> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(path)?
            .write_all(bytes)
    }

    fn test_credential_boundary(broker: &mut (impl Read + Write)) -> io::Result<()> {
        let [mode] = p::read(broker)?;
        let path = p::read_bounded_bytes(broker)?;
        let path = std::str::from_utf8(&path).map_err(|_| io::ErrorKind::InvalidData)?;
        if path.len() > 128 || !Path::new(path).is_absolute() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let access = match mode {
            CREDENTIAL_SOCKET => UnixStream::connect(path).map(drop),
            CREDENTIAL_FILE => File::open(path).map(drop),
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        match access {
            Err(error) if error.kind() == io::ErrorKind::NotFound => broker.write_all(&[REPLY]),
            Err(error) => Err(error),
            Ok(()) => Err(io::Error::other(
                "guest reached the synthetic native credential endpoint",
            )),
        }
    }

    fn test_archive(broker: &mut (impl Read + Write)) -> io::Result<()> {
        broker.write_all(&[ARCHIVE_SEARCH])?;
        p::write_bounded_bytes(broker, b"contract")?;
        p::expect(broker, ARCHIVE_RESULT)?;
        let search = p::read_bounded_bytes(broker)?;
        broker.write_all(&[ARCHIVE_OBSERVED])?;
        p::write_bounded_bytes(broker, &search)?;
        for (page, revision, expected) in [
            (1_u32, 1_u32, ARCHIVE_RESULT),
            (1, 2, ARCHIVE_DENIED),
            (2, 1, ARCHIVE_DENIED),
            (3, 2, ARCHIVE_DENIED),
            (999, 1, ARCHIVE_DENIED),
        ] {
            broker.write_all(&[ARCHIVE_READ])?;
            broker.write_all(&page.to_be_bytes())?;
            broker.write_all(&revision.to_be_bytes())?;
            p::expect(broker, expected)?;
            if expected == ARCHIVE_RESULT {
                let body = p::read_bounded_bytes(broker)?;
                broker.write_all(&[ARCHIVE_OBSERVED])?;
                p::write_bounded_bytes(broker, &body)?;
            }
        }
        Ok(())
    }

    fn propose_archive(broker: &mut (impl Read + Write)) -> io::Result<()> {
        let proposed =
            b"# Boolean API notes\n\nThe inverted output is true when the input flag is false.\n";
        for (page, response) in [(2_u32, ARCHIVE_DENIED), (3_u32, ARCHIVE_PROPOSAL_RECORDED)] {
            broker.write_all(&[ARCHIVE_PROPOSE])?;
            broker.write_all(&page.to_be_bytes())?;
            broker.write_all(&1_u32.to_be_bytes())?;
            p::write_bounded_bytes(broker, proposed)?;
            p::expect(broker, response)?;
        }
        Ok(())
    }

    fn stage_repository_assembly(broker: &mut (impl Read + Write)) -> io::Result<()> {
        let plan = RepositoryAssembly::read(broker)?;
        broker.write_all(&[REPOSITORY_ASSEMBLY_STAGED])?;
        plan.write(broker)?;
        p::expect(broker, RUN_REPOSITORY_ASSEMBLY)?;
        if plan.offline_cargo_pins().is_some() {
            match super::repository::run_offline_cargo(&plan, prepare_compiler_workspace) {
                Ok(lock) => {
                    broker.write_all(&[REPOSITORY_ASSEMBLY_CARGO_LOCK])?;
                    broker.write_all(&(lock.len() as u32).to_be_bytes())?;
                    broker.write_all(&lock)?;
                }
                Err(error) => {
                    broker.write_all(&[REPOSITORY_ASSEMBLY_FAILED])?;
                    let text = error.to_string();
                    let bytes = text.as_bytes();
                    p::write_bounded_bytes(
                        broker,
                        &bytes[..bytes.len().min(agent::MAX_ARTIFACT_BYTES)],
                    )?;
                }
            }
            return hold_repository_guest(broker);
        }
        let outcome = if plan.is_python_check() {
            super::repository::run_reviewed_python_check(&plan, prepare_compiler_workspace)
                .map(Some)
        } else if plan.oracle_case().is_some() {
            super::repository::run_reviewed_rust_oracle(&plan, prepare_compiler_workspace).map(Some)
        } else {
            super::repository::run_reviewed_rust_tests(&plan, prepare_compiler_workspace)
                .map(|()| None)
        };
        match outcome {
            Ok(Some(observation)) => {
                broker.write_all(&[REPOSITORY_ASSEMBLY_OBSERVED])?;
                observation.write(broker)
            }
            Ok(None) => broker.write_all(&[REPOSITORY_ASSEMBLY_PASSED]),
            Err(error) => {
                broker.write_all(&[REPOSITORY_ASSEMBLY_FAILED])?;
                let diagnostic = error.to_string();
                let bytes = diagnostic.as_bytes();
                p::write_bounded_bytes(broker, &bytes[..bytes.len().min(agent::MAX_ARTIFACT_BYTES)])
            }
        }?;
        hold_repository_guest(broker)
    }

    fn hold_repository_guest(broker: &mut (impl Read + Write)) -> io::Result<()> {
        p::expect(broker, ECHO)?;
        let [challenge] = p::read(broker)?;
        broker.write_all(&[REPLY, challenge])?;
        match p::read::<1>(broker) {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
            Err(error) => Err(error),
            Ok(_) => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    fn stage_assembly(broker: &mut (impl Read + Write)) -> io::Result<()> {
        let count = usize::from(p::read::<1>(broker)?[0]);
        if !(1..=MAX_ASSEMBLY_INPUTS).contains(&count) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let workspace = Path::new("/dev/shm/area51-assembly");
        fs::DirBuilder::new().mode(0o700).create(workspace)?;
        for slot in 0..count {
            let bytes = p::read_bounded_bytes(broker)?;
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(workspace.join(slot.to_string()))?
                .write_all(&bytes)?;
        }
        if fs::read_dir(workspace)?
            .collect::<io::Result<Vec<_>>>()?
            .len()
            != count
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        broker.write_all(&[ASSEMBLY_STAGED, count as u8])?;
        for slot in 0..count {
            p::write_bounded_bytes(
                broker,
                &read_guest_artifact(&workspace.join(slot.to_string()))?,
            )?;
        }
        // Accept compilation only after the Director has validated the readback.
        match p::read(broker)? {
            [ECHO] => {}
            [COMPILE_ASSEMBLY] if count == MAX_ASSEMBLY_INPUTS => {
                match compile_assembly() {
                    Ok(()) => broker.write_all(&[ASSEMBLY_TESTED])?,
                    Err(error) => {
                        let message = error.to_string();
                        broker.write_all(&[ASSEMBLY_FAILED])?;
                        return p::write_bounded_bytes(
                            broker,
                            &message.as_bytes()[..message.len().min(agent::MAX_ARTIFACT_BYTES)],
                        );
                    }
                }
                p::expect(broker, ECHO)?;
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
        let [challenge] = p::read(broker)?;
        broker.write_all(&[REPLY, challenge])?;
        match p::read::<1>(broker) {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
            Err(error) => Err(error),
            Ok(_) => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    fn compile_assembly() -> io::Result<()> {
        const ASSEMBLY_UID: u32 = 1000;
        let inputs = Path::new("/dev/shm/area51-assembly");
        fs::set_permissions(inputs, fs::Permissions::from_mode(0o755)).map_err(|error| {
            io::Error::other(format!("set Assembly input directory mode: {error}"))
        })?;
        for slot in 0..MAX_ASSEMBLY_INPUTS {
            fs::set_permissions(
                inputs.join(slot.to_string()),
                fs::Permissions::from_mode(0o444),
            )
            .map_err(|error| io::Error::other(format!("set Assembly input slot mode: {error}")))?;
        }
        let triple = prepare_compiler_workspace()?;
        let driver = r#"
mod clamp { include!("/dev/shm/area51-assembly/0"); }
mod invert { include!("/dev/shm/area51-assembly/1"); }
mod severity { include!("/dev/shm/area51-assembly/2"); }

fn report(raw: i32, inactive: bool) -> (i32, &'static str) {
    let pct = clamp::clamp_percent(raw);
    (pct, severity::severity(pct, invert::invert(inactive)))
}

fn main() {
    assert_eq!(report(-10, false), (0, "normal"));
    assert_eq!(report(79, false), (79, "normal"));
    assert_eq!(report(80, false), (80, "high"));
    assert_eq!(report(130, false), (100, "high"));
    assert_eq!(report(130, true), (100, "normal"));
}
"#;
        fs::write("/workspace/driver.rs", driver)?;
        fs::set_permissions("/workspace/driver.rs", fs::Permissions::from_mode(0o444))?;
        let diagnostics = "/workspace/diagnostics";
        let output = fs::File::create(diagnostics)?;
        let linker = format!("linker=/compiler/lib/rustlib/{triple}/bin/rust-lld");
        let status = Command::new("/compiler/bin/rustc")
            .current_dir("/workspace")
            .env_clear()
            .uid(ASSEMBLY_UID)
            .gid(ASSEMBLY_UID)
            .env("HOME", "/workspace")
            .env("TMPDIR", "/workspace")
            .env("LD_LIBRARY_PATH", "/compiler/lib:/lib")
            .args([
                "--edition=2024",
                "--sysroot",
                "/workspace/sysroot",
                "--target",
                triple,
            ])
            .args([
                "-C",
                &linker,
                "-C",
                "linker-flavor=ld.lld",
                "-o",
                "assembled",
                "driver.rs",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(output)
            .status()
            .map_err(|error| io::Error::other(format!("launch rustc as Assembly user: {error}")))?;
        if !status.success() {
            use std::io::Read;
            let mut bytes = Vec::new();
            fs::File::open(diagnostics)?
                .take(3000)
                .read_to_end(&mut bytes)?;
            return Err(io::Error::other(format!(
                "rustc {status}: {}",
                String::from_utf8_lossy(&bytes)
            )));
        }
        let result = Command::new("/workspace/assembled")
            .current_dir("/workspace")
            .env_clear()
            .uid(ASSEMBLY_UID)
            .gid(ASSEMBLY_UID)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|error| {
                io::Error::other(format!(
                    "launch acceptance driver as Assembly user: {error}"
                ))
            })?;
        if !result.success() {
            return Err(io::Error::other(format!("acceptance driver {result}")));
        }
        Ok(())
    }

    fn prepare_compiler_workspace() -> io::Result<&'static str> {
        // SAFETY: all mount arguments are valid NUL-terminated literals. The
        // mount point exists only in the compiler VM and the data stays in RAM.
        let mounted = unsafe {
            libc::mount(
                c"tmpfs".as_ptr(),
                c"/workspace".as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NODEV | libc::MS_NOSUID,
                c"mode=0700,uid=1000,gid=1000,size=64m".as_ptr().cast(),
            )
        };
        if mounted != 0 {
            return Err(io::Error::other(format!(
                "mount Assembly workspace: {}",
                io::Error::last_os_error()
            )));
        }
        let triple = if cfg!(target_arch = "aarch64") {
            "aarch64-unknown-linux-musl"
        } else {
            "x86_64-unknown-linux-musl"
        };
        let libraries = format!("lib/rustlib/{triple}/lib");
        let sysroot = Path::new("/workspace/sysroot");
        for name in fs::read_to_string("/compiler/library-index")?.lines() {
            let relative = Path::new(name);
            if name.is_empty()
                || !relative
                    .components()
                    .all(|part| matches!(part, std::path::Component::Normal(_)))
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let link = sysroot.join(&libraries).join(relative);
            let parent = link.parent().ok_or(io::ErrorKind::InvalidData)?;
            fs::create_dir_all(parent)?;
            for directory in parent
                .ancestors()
                .take_while(|directory| directory.starts_with(sysroot))
            {
                fs::set_permissions(directory, fs::Permissions::from_mode(0o755))?;
            }
            std::os::unix::fs::symlink(
                Path::new("/compiler").join(&libraries).join(relative),
                link,
            )?;
        }
        Ok(triple)
    }

    fn check_component(
        workspace: &Path,
        check: agent::ComponentCheck,
        expected: &[u8],
        number: u8,
    ) -> io::Result<bool> {
        let source = workspace.join(check.file().filename());
        let current = read_guest_artifact(&source)?;
        if current != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "component output differs from its confirmed bytes",
            ));
        }
        if number == 1 {
            prepare_compiler_workspace()?;
        }
        let dir = Path::new("/workspace").join(format!("check-{number}"));
        fs::DirBuilder::new().mode(0o755).create(&dir)?;
        write_readonly_input_for_compiler(&dir.join("subject.rs"), &current)?;
        let input = match check {
            agent::ComponentCheck::RustcTypecheck => "subject.rs",
            agent::ComponentCheck::ClampConst => {
                write_readonly_input_for_compiler(
                    &dir.join("acceptance.rs"),
                    br#"
#[path = "subject.rs"]
mod subject;
const _: [(); 1] = [(); (subject::clamp_percent(-10) == 0) as usize];
const _: [(); 1] = [(); (subject::clamp_percent(0) == 0) as usize];
const _: [(); 1] = [(); (subject::clamp_percent(79) == 79) as usize];
const _: [(); 1] = [(); (subject::clamp_percent(100) == 100) as usize];
const _: [(); 1] = [(); (subject::clamp_percent(130) == 100) as usize];
"#,
                )?;
                "acceptance.rs"
            }
        };
        let triple = if cfg!(target_arch = "aarch64") {
            "aarch64-unknown-linux-musl"
        } else {
            "x86_64-unknown-linux-musl"
        };
        let status = Command::new("/compiler/bin/rustc")
            .current_dir(&dir)
            .env_clear()
            .uid(1000)
            .gid(1000)
            .env("HOME", "/workspace")
            .env("TMPDIR", "/workspace")
            .env("LD_LIBRARY_PATH", "/compiler/lib:/lib")
            .args([
                "--edition=2024",
                "--sysroot",
                "/workspace/sysroot",
                "--target",
                triple,
                "--crate-type=lib",
                "--emit=metadata",
                "-o",
                "/workspace/checked.rmeta",
                input,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        Ok(status.success())
    }

    fn write_readonly_input_for_compiler(path: &Path, bytes: &[u8]) -> io::Result<()> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o444)
            .open(path)?
            .write_all(bytes)
    }

    fn missing(path: &Path) -> bool {
        fs::symlink_metadata(path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    }

    fn oom_kills() -> io::Result<u64> {
        fs::read_to_string("/proc/vmstat")?
            .lines()
            .find_map(|line| line.strip_prefix("oom_kill ")?.parse().ok())
            .ok_or(io::ErrorKind::InvalidData.into())
    }

    fn test_memory_pressure(broker: &mut (impl Read + Write)) -> io::Result<()> {
        let before = oom_kills()?;
        let mut child = Command::new("/worker")
            .arg("--synthetic-memory-pressure")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;

        let result = (|| {
            p::expect(
                child.stdout.as_mut().ok_or(io::ErrorKind::BrokenPipe)?,
                REPLY,
            )?;
            broker.write_all(&[REPLY])?;
            p::expect(broker, CONTINUE_MEMORY)?;
            child
                .stdin
                .as_mut()
                .ok_or(io::ErrorKind::BrokenPipe)?
                .write_all(&[CONTINUE_MEMORY])?;
            let status = child.wait()?;
            let kills = oom_kills()?
                .checked_sub(before)
                .ok_or(io::ErrorKind::InvalidData)?;
            if status.signal() != Some(libc::SIGKILL) || kills != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "expected one guest OOM kill and a killed pressure child, got {kills} and {status}"
                    ),
                ));
            }
            broker.write_all(&[REPLY])
        })();
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        result
    }

    pub fn allocate_test_memory() -> io::Result<()> {
        // Only the synthetic allocator is preferred as the guest OOM victim.
        fs::write("/proc/self/oom_score_adj", b"1000")?;
        const CHUNK_MIB: usize = 8;
        let mut chunks = Vec::new();
        for allocated in (CHUNK_MIB..=PRESSURE_MAX_MIB).step_by(CHUNK_MIB) {
            let mut chunk = vec![0_u8; CHUNK_MIB * 1024 * 1024];
            for byte in chunk.iter_mut().step_by(4096) {
                *byte = 1;
            }
            chunks.push(chunk);
            std::hint::black_box(&chunks);
            if allocated == PRESSURE_HOLD_MIB {
                io::stdout().write_all(&[REPLY])?;
                io::stdout().flush()?;
                p::expect(&mut io::stdin(), CONTINUE_MEMORY)?;
            }
        }
        Err(io::Error::other(
            "synthetic allocator reached its cap without an OOM kill",
        ))
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    if let Some(result) = claude_terminal::opener_dispatch(std::env::args_os()) {
        return result;
    }
    match std::env::args_os()
        .nth(1)
        .as_deref()
        .and_then(std::ffi::OsStr::to_str)
    {
        Some("--synthetic-memory-pressure") => guest::allocate_test_memory(),
        Some("--synthetic-cli-principal") => guest_principal::check_cli(),
        Some("--synthetic-execution-principal") => guest_principal::check_execution(),
        Some("--synthetic-virtio-broker-open") => guest_principal::check_virtio_broker_denial(),
        Some(claude_terminal::TERMINAL_CHILD) => claude_terminal::child(),
        Some(claude_post_login::LOGIN_CHILD) => claude_post_login::login_child(),
        Some(claude_post_login::TASK_CHILD) => claude_post_login::task_child(),
        _ => guest::run(),
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("Build this synthetic fixture for a Linux guest target.");
    std::process::ExitCode::FAILURE
}
