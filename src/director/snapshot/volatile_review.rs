//! One-shot local review of a synthetic SQLite capture.

use std::{
    ffi::{OsStr, OsString},
    fs,
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        io::{AsRawFd, OwnedFd},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use socket2::{Domain, SockAddr, Socket, Type};

use super::{
    COPY_TIMEOUT, Ledger, MAX_DATABASE_BYTES, MAX_MANIFEST_BYTES, Manifest, VERSION,
    check_database_fingerprint, database_len, fingerprint, hex, package_release, parse_manifest,
    sealed::{self, BackupDestinations},
    signature_payload, verify_reviewer, with_verified_state,
};
use crate::Result;

const MAGIC: &[u8; 8] = b"A51SRV01";
const PROOF_MAGIC: &[u8; 8] = b"A51SRP01";
const PROOF_CONTEXT: &[u8] = b"AREA51 synthetic volatile snapshot reviewer proof v1\0";
const NONCE_BYTES: usize = 32;
const DIRECTOR_BYTES: usize = 16;
const CHALLENGE_BYTES: usize = PROOF_MAGIC.len() + DIRECTOR_BYTES + NONCE_BYTES;
const SIGNATURE_BYTES: usize = 64;

struct Roles {
    capture: u32,
    reviewer: u32,
}

impl Roles {
    fn parse(capture: &OsStr, reviewer: &OsStr) -> Result<Self> {
        let capture = parse_uid(capture)?;
        let reviewer = parse_uid(reviewer)?;
        if capture == reviewer {
            return Err("volatile snapshot review requires distinct service UIDs".into());
        }
        Ok(Self { capture, reviewer })
    }

    fn require_self(&self, expected: u32) -> Result<()> {
        if crate::director::effective_uid() != expected {
            return Err("volatile snapshot process is not its configured service UID".into());
        }
        Ok(())
    }
}

fn parse_uid(argument: &OsStr) -> Result<u32> {
    let text = argument
        .to_str()
        .ok_or("service UID requires decimal digits")?;
    let uid = text.parse::<u32>()?;
    if uid == 0 || uid == u32::MAX || text != uid.to_string() {
        return Err("use a canonical nonroot service UID".into());
    }
    #[cfg(target_os = "linux")]
    if uid
        == fs::read_to_string("/proc/sys/kernel/overflowuid")?
            .trim()
            .parse::<u32>()?
    {
        return Err("service UID must differ from the kernel unmapped UID".into());
    }
    Ok(uid)
}

pub(super) fn command(command: &OsStr, args: &[OsString]) -> Result<()> {
    match (command.to_str(), args) {
        (
            Some("capture-volatile-synthetic"),
            [
                state,
                socket,
                capture,
                reviewer,
                public,
                new_key,
                new_backup,
            ],
        ) => {
            let roles = Roles::parse(capture, reviewer)?;
            roles.require_self(roles.capture)?;
            let public = package_release::trusted_public(Path::new(public))?;
            let socket = socket_path(Path::new(socket), roles.reviewer)?;
            let (director, destinations) =
                with_verified_state(Path::new(state), false, |source, director| {
                    let destinations =
                        BackupDestinations::new(source, Path::new(new_key), Path::new(new_backup))?;
                    Ok((director, destinations))
                })?;
            let deadline = Instant::now() + COPY_TIMEOUT;
            let transport = connect(&socket, roles.reviewer, deadline)?;
            capture_and_seal(transport, director, &public, destinations, || {
                with_verified_state(Path::new(state), false, |source, current| {
                    if current != director {
                        return Err("source Director changed after reviewer proof".into());
                    }
                    let ledger = Ledger::open_director_read_only(source)?;
                    ledger.capture_volatile_snapshot(director, MAX_DATABASE_BYTES, deadline)
                })
            })?;
            Ok(())
        }
        (
            Some("review-volatile-synthetic"),
            [socket, capture, reviewer, director, public, private],
        ) => {
            let roles = Roles::parse(capture, reviewer)?;
            roles.require_self(roles.reviewer)?;
            let source = director_pin(director)?;
            let socket = socket_path(Path::new(socket), roles.reviewer)?;
            let public = package_release::trusted_public(Path::new(public))?;
            let pin = hex(&Sha256::digest(public));
            let listener = UnixListener::bind(&socket)?;
            let owned = SocketPath::new(socket)?;
            fs::set_permissions(&owned.path, fs::Permissions::from_mode(0o666))?;
            listener.set_nonblocking(true)?;
            let transport = accept(&listener, roles.capture, Instant::now() + COPY_TIMEOUT)?;
            review(transport, source, Path::new(private), &pin)?;
            println!("Signed one exact independently verified volatile synthetic snapshot.");
            Ok(())
        }
        _ => Err("invalid volatile snapshot review command or arguments".into()),
    }
}

fn director_pin(argument: &OsStr) -> Result<[u8; 16]> {
    let text = argument.to_str().ok_or("invalid source Director pin")?;
    if text.len() != 32
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("source Director pin requires 32 lowercase hexadecimal characters".into());
    }
    let mut director = [0; 16];
    for (index, byte) in director.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)?;
    }
    Ok(director)
}

fn socket_path(requested: &Path, owner: u32) -> Result<PathBuf> {
    let parent = requested
        .parent()
        .filter(|parent| parent.is_absolute())
        .ok_or("reviewer socket requires an explicit absolute private directory")?;
    let canonical = parent.canonicalize()?;
    let meta = fs::symlink_metadata(&canonical)?;
    if canonical != parent || !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o777 != 0o750
    {
        return Err("reviewer socket directory requires canonical reviewer-owned mode 0750".into());
    }
    Ok(canonical.join(
        requested
            .file_name()
            .ok_or("reviewer socket requires a filename")?,
    ))
}

struct SocketPath {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl SocketPath {
    fn new(path: PathBuf) -> Result<Self> {
        let meta = fs::symlink_metadata(&path)?;
        if !meta.file_type().is_socket() {
            return Err("volatile reviewer path is not a socket".into());
        }
        Ok(Self {
            path,
            device: meta.dev(),
            inode: meta.ino(),
        })
    }
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|meta| {
            meta.file_type().is_socket() && meta.dev() == self.device && meta.ino() == self.inode
        }) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn connect(path: &Path, expected_uid: u32, deadline: Instant) -> Result<Transport> {
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    socket.connect_timeout(&SockAddr::unix(path)?, remaining(deadline)?)?;
    authenticate(
        UnixStream::from(OwnedFd::from(socket)),
        expected_uid,
        deadline,
    )
}

fn accept(listener: &UnixListener, expected_uid: u32, deadline: Instant) -> Result<Transport> {
    loop {
        let wait = remaining(deadline)?;
        match listener.accept() {
            Ok((stream, _)) => return authenticate(stream, expected_uid, deadline),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10).min(wait));
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn authenticate(stream: UnixStream, expected_uid: u32, deadline: Instant) -> Result<Transport> {
    let observed = peer_uid(&stream)?;
    if observed == crate::director::effective_uid() || observed != expected_uid {
        return Err(
            "volatile snapshot peer is not the independently configured service UID".into(),
        );
    }
    stream.set_nonblocking(false)?;
    Ok(Transport { stream, deadline })
}

#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut peer = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the writable buffer and size match the connected SO_PEERCRED ABI.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut peer as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != size_of::<libc::ucred>() || peer.pid <= 0 {
        return Err(io::Error::other(
            "invalid connected socket peer credentials",
        ));
    }
    Ok(peer.uid)
}

#[cfg(target_os = "macos")]
fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut uid = 0;
    let mut gid = 0;
    // SAFETY: the connected stream is live and both writable outputs match the ABI.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

struct Transport {
    stream: UnixStream,
    deadline: Instant,
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| *time >= Duration::from_millis(1))
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "volatile review deadline expired"))
}

impl Read for Transport {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self
            .stream
            .set_read_timeout(Some(remaining(self.deadline)?))
        {
            Ok(()) => self.stream.read(bytes),
            #[cfg(target_os = "macos")]
            Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {
                // Darwin can reject the timeout update after the peer closes,
                // even while queued bytes or EOF remain readable. Keep the
                // fallback nonblocking and let recv report the actual result.
                // SAFETY: the stream owns a live descriptor and the mutable
                // slice permits writing exactly bytes.len() bytes.
                let received = unsafe {
                    libc::recv(
                        self.stream.as_raw_fd(),
                        bytes.as_mut_ptr().cast(),
                        bytes.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if received < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(received as usize)
                }
            }
            Err(error) => Err(error),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn challenge(director: [u8; DIRECTOR_BYTES]) -> Result<[u8; CHALLENGE_BYTES]> {
    let mut bytes = [0; CHALLENGE_BYTES];
    bytes[..PROOF_MAGIC.len()].copy_from_slice(PROOF_MAGIC);
    bytes[PROOF_MAGIC.len()..PROOF_MAGIC.len() + DIRECTOR_BYTES].copy_from_slice(&director);
    getrandom::fill(&mut bytes[PROOF_MAGIC.len() + DIRECTOR_BYTES..])
        .map_err(|_| "OS randomness unavailable for volatile reviewer proof")?;
    Ok(bytes)
}

fn proof_payload(challenge: &[u8; CHALLENGE_BYTES]) -> Vec<u8> {
    [PROOF_CONTEXT, challenge.as_slice()].concat()
}

fn verify_peer_proof(
    channel: &mut Transport,
    director: [u8; DIRECTOR_BYTES],
    public: &[u8],
) -> Result<()> {
    let challenge = challenge(director)?;
    channel.write_all(&challenge)?;
    let mut proof = [0; SIGNATURE_BYTES];
    channel.read_exact(&mut proof)?;
    package_release::verify_detached(public, &proof_payload(&challenge), &proof)
        .map_err(|_| "invalid volatile snapshot reviewer key proof")?;
    Ok(())
}

fn prove_reviewer_key(
    channel: &mut Transport,
    director: [u8; DIRECTOR_BYTES],
    private: &Path,
    key_pin: &str,
) -> Result<()> {
    let mut challenge = [0; CHALLENGE_BYTES];
    channel.read_exact(&mut challenge)?;
    if !challenge.starts_with(PROOF_MAGIC)
        || challenge[PROOF_MAGIC.len()..PROOF_MAGIC.len() + DIRECTOR_BYTES] != director
    {
        return Err("volatile reviewer proof challenge differs from the selected source".into());
    }
    let proof =
        package_release::sign_detached_bytes(private, &proof_payload(&challenge), Some(key_pin))?;
    channel.write_all(&proof)?;
    Ok(())
}

fn capture_and_seal<T: AsRef<[u8]>>(
    mut channel: Transport,
    director: [u8; DIRECTOR_BYTES],
    public: &[u8],
    destinations: BackupDestinations,
    read_image: impl FnOnce() -> Result<T>,
) -> Result<()> {
    verify_peer_proof(&mut channel, director, public)?;
    remaining(channel.deadline)?;
    let captured = read_image()?;
    let body = captured.as_ref();
    let manifest = manifest_bytes(&Manifest {
        version: VERSION,
        source_director: director,
        database_bytes: body.len() as u64,
        database_sha256: hex(&Sha256::digest(body)),
    })?;
    channel.write_all(MAGIC)?;
    channel.write_all(&u32::try_from(manifest.len())?.to_be_bytes())?;
    channel.write_all(&manifest)?;
    channel.write_all(body)?;
    channel.stream.shutdown(Shutdown::Write)?;

    let mut signature = [0; SIGNATURE_BYTES];
    channel.read_exact(&mut signature)?;
    require_eof(&mut channel)?;
    verify_reviewer(public, &manifest, &signature)?;
    remaining(channel.deadline)?;
    let (mut payload, start) = sealed::prepare_payload(&manifest, &signature, body.len())?;
    payload[start..].copy_from_slice(body);
    // The v1 AEAD requires contiguous metadata and image bytes. Release and
    // zero the independent SQLite serialization before encryption/publication.
    drop(captured);
    sealed::publish_backup(destinations, payload)
}

fn review(mut channel: Transport, director: [u8; 16], private: &Path, key_pin: &str) -> Result<()> {
    prove_reviewer_key(&mut channel, director, private, key_pin)?;
    let mut header = [0; 12];
    channel.read_exact(&mut header)?;
    if &header[..8] != MAGIC {
        return Err("invalid volatile review protocol".into());
    }
    let len = u32::from_be_bytes(header[8..].try_into()?) as u64;
    if !(1..=MAX_MANIFEST_BYTES).contains(&len) {
        return Err("invalid volatile review manifest length".into());
    }
    let mut bytes = vec![0; usize::try_from(len)?];
    channel.read_exact(&mut bytes)?;
    let manifest = parse_manifest(&bytes)?;
    if manifest.source_director != director || manifest_bytes(&manifest)? != bytes {
        return Err("volatile review manifest differs from the selected source".into());
    }
    let len = database_len(manifest.database_bytes)?;
    let deadline = channel.deadline;
    let image = Ledger::open_snapshot_image(len, |image| {
        let (size, digest) = fingerprint(
            (&mut channel).take(manifest.database_bytes),
            image,
            (manifest.database_bytes, deadline),
        )?;
        check_database_fingerprint(&manifest, size, &digest)?;
        require_eof(&mut channel)
    })?;
    image.verify_snapshot_origin(director)?;
    remaining(deadline)?;
    let signature =
        package_release::sign_detached_bytes(private, &signature_payload(&bytes), Some(key_pin))?;
    channel.write_all(&signature)?;
    channel.stream.shutdown(Shutdown::Write)?;
    Ok(())
}

fn require_eof(reader: &mut impl Read) -> Result<()> {
    if reader.read(&mut [0; 1])? != 0 {
        return Err("volatile review frame has trailing bytes".into());
    }
    Ok(())
}

fn manifest_bytes(manifest: &Manifest) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(manifest)?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use crate::ledger::{ArchiveRevision, Scope};

    const MISSION: &str = "Synthetic volatile capture mission canary\n";
    const ARCHIVE: &str = "Synthetic volatile capture Archive canary\n";

    struct Fixture {
        root: tempfile::TempDir,
        director: [u8; 16],
        state: PathBuf,
        private: PathBuf,
        public_path: PathBuf,
        public: [u8; 32],
        key: PathBuf,
        backup: PathBuf,
        pin: String,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let root = tempfile::tempdir()?;
            let path = root.path().canonicalize()?;
            let state = path.join("state");
            crate::director::report(Some(&state), true)?;
            let director = with_verified_state(&state, false, |_, director| Ok(director))?;
            let mut ledger = Ledger::create_or_open(&state)?;
            ledger.create_program("Synthetic")?;
            ledger.create_cell("Synthetic", "Review")?;
            ledger.record_mission("Synthetic", 0, MISSION)?;
            ledger.publish_archive(&ArchiveRevision {
                page: 1,
                revision: 1,
                scope: Scope {
                    program: "Synthetic",
                    cell: "Review",
                },
                director_only: true,
                title: "Volatile synthetic fixture",
                body: ARCHIVE,
            })?;
            let private = path.join("reviewer.key");
            let public_path = path.join("reviewer.pub");
            fs::create_dir(path.join("keys"))?;
            fs::create_dir(path.join("backups"))?;
            let key = path.join("keys/recovery");
            let backup = path.join("backups/ciphertext");
            package_release::command(&[
                "keygen-synthetic".into(),
                private.as_os_str().into(),
                public_path.as_os_str().into(),
            ])?;
            let public = package_release::trusted_public(&public_path)?;
            let pin = hex(&Sha256::digest(public));
            Ok(Self {
                root,
                director,
                state,
                private,
                public_path,
                public,
                pin,
                key,
                backup,
            })
        }

        fn destinations(&self) -> Result<BackupDestinations> {
            BackupDestinations::new(&self.state, &self.key, &self.backup)
        }

        fn assert_nothing_published(&self) {
            assert!(!self.key.exists());
            assert!(!self.backup.exists());
        }
    }

    fn channels(deadline: Instant) -> Result<(Transport, Transport)> {
        let (first, second) = UnixStream::pair()?;
        Ok((
            Transport {
                stream: first,
                deadline,
            },
            Transport {
                stream: second,
                deadline,
            },
        ))
    }

    #[test]
    fn closed_reviewer_stream_delivers_queued_bytes_before_eof() -> Result<()> {
        let (mut producer, mut reviewer) = channels(Instant::now() + Duration::from_secs(3))?;
        reviewer.write_all(b"synthetic")?;
        drop(reviewer);
        let mut bytes = [0; 9];
        producer.read_exact(&mut bytes)?;
        assert_eq!(&bytes, b"synthetic");
        require_eof(&mut producer)
    }

    #[test]
    fn kernel_peer_rejects_same_and_wrong_uid_before_frame() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("review.sock");
        let listener = UnixListener::bind(&socket)?;
        listener.set_nonblocking(true)?;
        let current = crate::director::effective_uid();
        let wrong = if current == 42 { 43 } else { 42 };
        let deadline = Instant::now() + Duration::from_secs(3);
        for configured in [current, wrong] {
            let rejected = connect(&socket, configured, deadline);
            assert!(rejected.is_err());
            let (accepted, _) = listener.accept()?;
            assert_eq!(peer_uid(&accepted)?, current);
            let mut accepted = Transport {
                stream: accepted,
                deadline,
            };
            assert_eq!(accepted.read(&mut [0; 1])?, 0);

            let connected = UnixStream::connect(&socket)?;
            let rejected = accept(&listener, configured, deadline);
            assert!(rejected.is_err());
            let mut connected = Transport {
                stream: connected,
                deadline,
            };
            assert_eq!(connected.read(&mut [0; 1])?, 0);
        }
        assert!(Roles::parse(OsStr::new("42"), OsStr::new("42")).is_err());
        Ok(())
    }

    #[test]
    fn volatile_backup_requires_independent_new_destinations() -> Result<()> {
        let fixture = Fixture::new()?;
        let colocated = fixture.key.with_extension("backup");
        let overlap = BackupDestinations::new(&fixture.state, &fixture.key, &colocated)
            .err()
            .ok_or("co-located backup destinations unexpectedly accepted")?;
        assert_eq!(
            overlap.to_string(),
            "backup and recovery key require separate directories"
        );
        assert!(!colocated.exists());
        fixture.assert_nothing_published();

        fs::write(&fixture.backup, b"previous synthetic backup")?;
        assert!(fixture.destinations().is_err());
        assert!(!fixture.key.exists());
        assert_eq!(fs::read(&fixture.backup)?, b"previous synthetic backup");
        Ok(())
    }

    #[test]
    fn signed_volatile_capture_round_trip_uses_the_existing_sealed_recovery() -> Result<()> {
        let fixture = Fixture::new()?;
        let deadline = Instant::now() + Duration::from_secs(4);
        let (sender, receiver) = channels(deadline)?;
        // The same-UID test pair deliberately exercises framing only. Kernel
        // peer authentication is covered separately before any frame is sent.
        thread::scope(|scope| -> Result<()> {
            let reviewer = scope.spawn(|| {
                review(receiver, fixture.director, &fixture.private, &fixture.pin)
                    .map_err(|error| error.to_string())
            });
            capture_and_seal(
                sender,
                fixture.director,
                &fixture.public,
                fixture.destinations()?,
                || {
                    Ledger::open_director_read_only(&fixture.state)?.capture_volatile_snapshot(
                        fixture.director,
                        MAX_DATABASE_BYTES,
                        deadline,
                    )
                },
            )?;
            reviewer.join().expect("reviewer thread exits")?;
            Ok(())
        })?;
        assert_eq!(fs::read_dir(fixture.root.path())?.count(), 5);
        assert_eq!(
            fs::metadata(&fixture.key)?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&fixture.backup)?.permissions().mode() & 0o777,
            0o600
        );
        let ciphertext = fs::read(&fixture.backup)?;
        for canary in [MISSION.as_bytes(), ARCHIVE.as_bytes(), b"SQLite format 3"] {
            assert!(
                !ciphertext
                    .windows(canary.len())
                    .any(|window| window == canary)
            );
        }
        let proof = hex(&Sha256::digest(&ciphertext));
        let recovered = fixture.root.path().canonicalize()?.join("recovered");
        let recover = |key: &Path| {
            super::super::review(&[
                "verify-sealed".into(),
                fixture.backup.as_os_str().into(),
                fixture.public_path.as_os_str().into(),
                key.as_os_str().into(),
                proof.as_str().into(),
                "recover-knowledge".into(),
                "Synthetic".into(),
                "1".into(),
                "1".into(),
                "1".into(),
                recovered.as_os_str().into(),
            ])
        };
        assert!(recover(&fixture.key.with_extension("missing")).is_err());
        assert!(!recovered.exists());
        recover(&fixture.key)?;
        assert_eq!(fs::read(recovered.join("mission.md"))?, MISSION.as_bytes());
        assert_eq!(fs::read(recovered.join("archive.md"))?, ARCHIVE.as_bytes());
        assert_eq!(fs::read_dir(&recovered)?.count(), 3);
        assert!(Ledger::open_for_launch(&recovered).is_err());
        assert!(crate::director::report(Some(&recovered), true).is_err());
        Ok(())
    }

    #[test]
    fn reviewer_rejects_trailing_and_mismatched_bytes_and_times_out() -> Result<()> {
        let fixture = Fixture::new()?;
        let deadline = Instant::now() + Duration::from_secs(4);
        let image = Ledger::open_director_read_only(&fixture.state)?.capture_volatile_snapshot(
            fixture.director,
            MAX_DATABASE_BYTES,
            deadline,
        )?;
        let body = image.as_ref();
        for (trailing, wrong_digest, wrong_director, expected_error) in [
            (
                true,
                false,
                false,
                "volatile review frame has trailing bytes",
            ),
            (
                false,
                true,
                false,
                "snapshot database differs from its manifest",
            ),
            (
                false,
                false,
                true,
                "volatile review manifest differs from the selected source",
            ),
        ] {
            let (mut sender, receiver) = channels(deadline)?;
            let mut source = fixture.director;
            if wrong_director {
                source[0] ^= 1;
            }
            let manifest = manifest_bytes(&Manifest {
                version: VERSION,
                source_director: source,
                database_bytes: body.len() as u64,
                database_sha256: if wrong_digest {
                    "0".repeat(64)
                } else {
                    hex(&Sha256::digest(body))
                },
            })?;
            thread::scope(|scope| -> Result<()> {
                let reviewer = scope.spawn(|| {
                    review(receiver, fixture.director, &fixture.private, &fixture.pin)
                        .map_err(|error| error.to_string())
                });
                verify_peer_proof(&mut sender, fixture.director, &fixture.public)?;
                sender.write_all(MAGIC)?;
                sender.write_all(&u32::try_from(manifest.len())?.to_be_bytes())?;
                sender.write_all(&manifest)?;
                if !wrong_director {
                    sender.write_all(body)?;
                    if trailing {
                        sender.write_all(b"trailing")?;
                    }
                    sender.stream.shutdown(Shutdown::Write)?;
                }
                let observed = reviewer.join().expect("reviewer thread exits").unwrap_err();
                assert_eq!(observed, expected_error);
                match sender.read(&mut [0; 1]) {
                    Ok(0) => (),
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => (),
                    other => panic!("denied request received a response: {other:?}"),
                }
                Ok(())
            })?;
        }
        let (_blocked, receiver) = channels(Instant::now() + Duration::from_millis(100))?;
        assert!(review(receiver, fixture.director, &fixture.private, &fixture.pin).is_err());
        Ok(())
    }

    #[test]
    fn final_signature_forgery_or_crossed_key_publishes_nothing() -> Result<()> {
        let fixture = Fixture::new()?;
        let crossed = Fixture::new()?;
        for forged in [true, false] {
            let deadline = Instant::now() + Duration::from_secs(3);
            let (sender, mut responder) = channels(deadline)?;
            thread::scope(|scope| -> Result<()> {
                let pretend = scope.spawn(|| -> std::result::Result<(), String> {
                    prove_reviewer_key(
                        &mut responder,
                        fixture.director,
                        &fixture.private,
                        &fixture.pin,
                    )
                    .map_err(|error| error.to_string())?;
                    let mut header = [0; 12];
                    responder
                        .read_exact(&mut header)
                        .map_err(|error| error.to_string())?;
                    let len =
                        u32::from_be_bytes(header[8..].try_into().expect("fixed length")) as usize;
                    assert!((1..=MAX_MANIFEST_BYTES as usize).contains(&len));
                    let mut manifest = vec![0; len];
                    responder
                        .read_exact(&mut manifest)
                        .map_err(|error| error.to_string())?;
                    io::copy(&mut responder, &mut io::sink()).map_err(|error| error.to_string())?;
                    let signature = if forged {
                        [0; SIGNATURE_BYTES]
                    } else {
                        package_release::sign_detached_bytes(
                            &crossed.private,
                            &signature_payload(&manifest),
                            Some(&crossed.pin),
                        )
                        .map_err(|error| error.to_string())?
                    };
                    responder
                        .write_all(&signature)
                        .map_err(|error| error.to_string())?;
                    responder
                        .stream
                        .shutdown(Shutdown::Write)
                        .map_err(|error| error.to_string())
                });
                let error = capture_and_seal(
                    sender,
                    fixture.director,
                    &fixture.public,
                    fixture.destinations()?,
                    || Ok(b"synthetic"),
                )
                .unwrap_err();
                assert_eq!(
                    error.to_string(),
                    "invalid synthetic snapshot reviewer signature"
                );
                pretend.join().expect("reviewer thread exits")?;
                fixture.assert_nothing_published();
                Ok(())
            })?;
        }
        Ok(())
    }

    enum InvalidProof {
        WrongKey,
        Forged,
        CrossedDirector,
        Replay,
        SnapshotSignatureDomain,
    }

    #[test]
    fn denied_reviewer_key_proof_transmits_zero_capture_bytes_and_never_reads_image() -> Result<()>
    {
        let reviewer = Fixture::new()?;
        let other_reviewer = Fixture::new()?;
        let read_image = AtomicBool::new(false);
        let earlier = challenge(reviewer.director)?;
        let earlier_proof = package_release::sign_detached_bytes(
            &reviewer.private,
            &proof_payload(&earlier),
            Some(&reviewer.pin),
        )?;
        for invalid in [
            InvalidProof::WrongKey,
            InvalidProof::Forged,
            InvalidProof::CrossedDirector,
            InvalidProof::Replay,
            InvalidProof::SnapshotSignatureDomain,
        ] {
            let (sender, mut recipient) = channels(Instant::now() + Duration::from_secs(4))?;
            thread::scope(|scope| -> Result<()> {
                let pretend = scope.spawn(|| -> std::result::Result<usize, String> {
                    let mut received = [0; CHALLENGE_BYTES];
                    recipient
                        .read_exact(&mut received)
                        .map_err(|error| error.to_string())?;
                    assert!(received.starts_with(PROOF_MAGIC));
                    assert_eq!(
                        received[PROOF_MAGIC.len()..PROOF_MAGIC.len() + DIRECTOR_BYTES],
                        reviewer.director,
                    );
                    assert_ne!(received, earlier);
                    let sign = |fixture: &Fixture, payload: &[u8]| {
                        package_release::sign_detached_bytes(
                            &fixture.private,
                            payload,
                            Some(&fixture.pin),
                        )
                        .map_err(|error| error.to_string())
                    };
                    let proof = match invalid {
                        InvalidProof::WrongKey => sign(&other_reviewer, &proof_payload(&received))?,
                        InvalidProof::Forged => {
                            let mut proof = sign(&reviewer, &proof_payload(&received))?;
                            proof[0] ^= 1;
                            proof
                        }
                        InvalidProof::CrossedDirector => {
                            let mut crossed = received;
                            crossed[PROOF_MAGIC.len()] ^= 1;
                            sign(&reviewer, &proof_payload(&crossed))?
                        }
                        InvalidProof::Replay => earlier_proof,
                        InvalidProof::SnapshotSignatureDomain => {
                            sign(&reviewer, &signature_payload(&received))?
                        }
                    };
                    recipient
                        .write_all(&proof)
                        .map_err(|error| error.to_string())?;
                    recipient
                        .read(&mut [0; 1])
                        .map_err(|error| error.to_string())
                });
                let error = capture_and_seal(
                    sender,
                    reviewer.director,
                    &reviewer.public,
                    reviewer.destinations()?,
                    || {
                        read_image.store(true, Ordering::Relaxed);
                        Ok(b"synthetic image must never be requested")
                    },
                )
                .unwrap_err();
                assert_eq!(
                    error.to_string(),
                    "invalid volatile snapshot reviewer key proof"
                );
                assert_eq!(pretend.join().expect("recipient thread exits")?, 0);
                assert!(!read_image.load(Ordering::Relaxed));
                reviewer.assert_nothing_published();
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn volatile_reviewer_rejects_wrong_source_before_loading_private_key() -> Result<()> {
        let (mut sender, receiver) = channels(Instant::now() + Duration::from_secs(3))?;
        let unselected = challenge([1; DIRECTOR_BYTES])?;
        sender.write_all(&unselected)?;
        let error = review(
            receiver,
            [2; DIRECTOR_BYTES],
            Path::new("no-reviewer-key"),
            "",
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "volatile reviewer proof challenge differs from the selected source"
        );
        assert_eq!(sender.read(&mut [0; 1])?, 0);
        Ok(())
    }
}
