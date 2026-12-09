//! Director-owned synthetic run directories retained across a Director crash.

use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use crate::{
    Result, director,
    ledger::{Ledger, ProgramResourceAccounting},
    responses::SubscriptionApproval,
};

const LEASE: &str = "lease";
const ROOT: &str = "worker-runs";
const PREFIX: &str = "a51-";
const MAX_MARKER_BYTES: u64 = 512;
pub(crate) const PROGRAM_CAPACITY: &str = "Program worker capacity exhausted";
const PROGRAM_MEMORY_CAPACITY: &str = "Program guest memory capacity exhausted";
const INFERENCE_LEASE: &str = "exact inference approval already has a worker scratch lease";

pub(crate) enum Reservation {
    Acquired(RunDirectory),
    Denied(&'static str),
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct ProgramLeaseReservations {
    pub(crate) workers: u32,
    pub(crate) reserved_guest_memory_mib: u64,
    pub(crate) held: u32,
    pub(crate) recoverable: u32,
    pub(crate) retained: u32,
    pub(crate) unplaced_legacy: u32,
}

pub(crate) struct ScratchRoot {
    path: PathBuf,
    director: [u8; 16],
}

pub(crate) struct RunDirectory {
    // The Director holds the lease until teardown and terminal ledger settlement.
    directory: Option<TempDir>,
    lease: Option<File>,
    registered: bool,
    preserve_on_drop: bool,
    memory_mib: Option<u32>,
}

struct ProgramReservation<'a> {
    program: &'a str,
    memory_mib: u32,
    inference_approval: Option<i64>,
}

pub(crate) struct AssemblyLeaseBinding<'a> {
    pub(crate) scratch: &'a str,
    pub(crate) directory_identity: [u8; 16],
    pub(crate) file_identity: [u8; 16],
}

fn file_identity(metadata: &Metadata) -> [u8; 16] {
    let mut identity = [0; 16];
    identity[..8].copy_from_slice(&metadata.dev().to_be_bytes());
    identity[8..].copy_from_slice(&metadata.ino().to_be_bytes());
    identity
}

impl RunDirectory {
    pub(crate) fn path(&self) -> &Path {
        self.directory.as_ref().expect("owned run directory").path()
    }

    pub(crate) fn lease_fd(&self) -> Option<RawFd> {
        self.lease.as_ref().map(AsRawFd::as_raw_fd)
    }

    pub(crate) fn require_program_lease(
        &self,
        state: &Path,
        director: [u8; 16],
        program: &str,
    ) -> Result<&str> {
        let root = ScratchRoot {
            path: state.join(ROOT),
            director,
        };
        let path = self.path();
        if path.parent() != Some(root.path()) {
            return Err("worker scratch lease belongs to a different Director state".into());
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| valid_run_name(name))
            .ok_or("invalid managed scratch identity")?;
        let lease = self
            .lease
            .as_ref()
            .ok_or("managed scratch lease is not held")?;
        check_directory(&fs::symlink_metadata(root.path())?)?;
        let directory = fs::symlink_metadata(path)?;
        check_directory(&directory)?;
        // Reopen independently. The held descriptor's cursor is shared with the helper.
        let marker = director::open_record(&path.join(LEASE))?
            .ok_or("managed scratch lease marker is missing")?;
        if file_identity(&marker.metadata()?) != file_identity(&lease.metadata()?)
            || root.read_marker(&marker, &directory)?.program.as_deref() != Some(program)
            || try_lock(&marker)?
        {
            return Err("worker scratch has no exact held Program lease".into());
        }
        Ok(name)
    }

    pub(crate) fn check_memory(&self, expanded: bool) -> Result<()> {
        if self
            .memory_mib
            .is_some_and(|memory| memory != crate::krun::guest_memory_mib(expanded))
        {
            return Err("worker profile differs from its guest memory reservation".into());
        }
        Ok(())
    }

    pub(crate) fn release_director_lease_for_probe(&mut self) {
        self.lease = None;
    }

    pub(crate) fn assembly_binding(&self) -> Result<AssemblyLeaseBinding<'_>> {
        if self.memory_mib != Some(crate::krun::guest_memory_mib(true)) {
            return Err("Assembly requires an expanded Program scratch lease".into());
        }
        let scratch = self
            .path()
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| valid_run_name(name))
            .ok_or("invalid Assembly scratch name")?;
        let lease = self
            .lease
            .as_ref()
            .ok_or("missing Assembly scratch lease")?;
        Ok(AssemblyLeaseBinding {
            scratch,
            directory_identity: file_identity(&fs::symlink_metadata(self.path())?),
            file_identity: file_identity(&lease.metadata()?),
        })
    }

    pub(crate) fn preserve_for_recovery(&mut self) {
        debug_assert!(self.registered);
        self.preserve_on_drop = true;
    }

    pub(crate) fn close(mut self) -> io::Result<()> {
        self.cleanup()
    }

    fn cleanup(&mut self) -> io::Result<()> {
        let Some(directory) = self.directory.take() else {
            return Ok(());
        };
        if !self.registered {
            return directory.close();
        }
        let root = directory.path().parent().expect("registered scratch root");
        let access = (|| {
            let guard = lock_root(root, libc::LOCK_EX)
                .map_err(|error| io::Error::other(error.to_string()))?;
            let probe = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(directory.path().join(LEASE))?;
            drop(self.lease.take());
            if !try_lock(&probe)? {
                return Err(io::Error::other("worker scratch still has a live lease"));
            }
            Ok((guard, probe))
        })();
        match access {
            Ok((_guard, _lease)) => directory.close(),
            Err(error) => {
                let _ = directory.keep();
                Err(error)
            }
        }
    }
}

impl Drop for RunDirectory {
    fn drop(&mut self) {
        if self.preserve_on_drop {
            if let Some(directory) = self.directory.take() {
                // The lease is released when this object is dropped. Recovery
                // verifies it before reconciling the run identified by this marker.
                let _ = directory.keep();
            }
        } else {
            let _ = self.cleanup();
        }
    }
}

impl From<TempDir> for RunDirectory {
    fn from(directory: TempDir) -> Self {
        Self {
            directory: Some(directory),
            lease: None,
            registered: false,
            preserve_on_drop: false,
            memory_mib: None,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    version: u32,
    director: [u8; 16],
    device: u64,
    inode: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    program: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    memory_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inference_approval: Option<i64>,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct Recovery {
    pub(crate) removed: usize,
    pub(crate) active: usize,
    pub(crate) unrecognized: usize,
    reconciled: Vec<i64>,
    reconciled_assemblies: Vec<i64>,
    reconciled_repository_assemblies: Vec<i64>,
    reconciled_patch_verifiers: Vec<i64>,
}

impl ScratchRoot {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
    pub(crate) fn open(state: &Path) -> Result<Self> {
        Self::open_checked(state, None)
    }

    pub(crate) fn open_checked(state: &Path, expected_director: Option<[u8; 16]>) -> Result<Self> {
        director::with_verified_state(state, true, |directory, director| {
            if expected_director.is_some_and(|expected| expected != director) {
                return Err("Director identity changed before worker provisioning".into());
            }
            let path = directory.join(ROOT);
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => File::open(directory)?.sync_all()?,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
            check_directory(&fs::symlink_metadata(&path)?)?;
            Ok(Self { path, director })
        })
    }

    // The Director state lock is already held by the reader. Acquire the scratch
    // lock before starting the SQLite snapshot, matching recovery's lock order.
    pub(crate) fn inspect_program(
        state: &Path,
        director: [u8; 16],
        ledger: &Ledger,
        program: &str,
    ) -> Result<(ProgramLeaseReservations, ProgramResourceAccounting)> {
        let scratch = Self {
            path: state.join(ROOT),
            director,
        };
        let guard = match fs::symlink_metadata(&scratch.path) {
            Ok(_) => Some(lock_root(&scratch.path, libc::LOCK_SH)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let reservations = if guard.is_some() {
            scratch.program_reservations(program, ledger, true, None)?
        } else {
            ProgramLeaseReservations::default()
        };
        // The scan and nonblocking lease probes finish before this transaction.
        let accounting = ledger.program_resource_accounting(program)?;
        Ok((reservations, accounting))
    }

    pub(crate) fn create(&self) -> Result<RunDirectory> {
        let _lock = lock_root(&self.path, libc::LOCK_EX)?;
        self.create_locked(None)
    }

    pub(crate) fn reserve_program(&self, program: &str, expanded: bool) -> Result<Reservation> {
        self.reserve(program, expanded, None)
    }

    pub(crate) fn reserve_inference(
        &self,
        program: &str,
        expanded: bool,
        approval: &SubscriptionApproval,
    ) -> Result<RunDirectory> {
        match self.reserve(program, expanded, Some(approval))? {
            Reservation::Acquired(directory) => Ok(directory),
            Reservation::Denied(reason) => Err(reason.into()),
        }
    }

    fn reserve(
        &self,
        program: &str,
        expanded: bool,
        approval: Option<&SubscriptionApproval>,
    ) -> Result<Reservation> {
        self.with_state(true, |path| {
            let ledger = Ledger::open_read_only(path)?;
            let workers = ledger.program_worker_limit(program)?;
            let memory = ledger.program_memory_limit(program)?;
            let charge = crate::krun::guest_memory_mib(expanded);
            let _lock = lock_root(&self.path, libc::LOCK_EX)?;
            // Read consumption only after taking the same lock that serializes
            // scratch creation and removal. An unbound claim survives a Director
            // crash as long as its worker keeps the existing inherited lease.
            let inference_approval = approval
                .map(|approval| ledger.unused_inference_approval_id(approval))
                .transpose()?;
            if workers.is_some() || memory.is_some() || inference_approval.is_some() {
                let reservations =
                    self.program_reservations(program, &ledger, false, inference_approval)?;
                if workers.is_some_and(|limit| reservations.workers >= limit) {
                    return Ok(Reservation::Denied(PROGRAM_CAPACITY));
                }
                if memory.is_some_and(|limit| {
                    reservations
                        .reserved_guest_memory_mib
                        .saturating_add(u64::from(charge))
                        > u64::from(limit)
                }) {
                    return Ok(Reservation::Denied(PROGRAM_MEMORY_CAPACITY));
                }
            }
            Ok(Reservation::Acquired(self.create_locked(Some(
                ProgramReservation {
                    program,
                    memory_mib: charge,
                    inference_approval,
                },
            ))?))
        })
    }

    fn with_state<T>(&self, exclusive: bool, action: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
        let state = self
            .path
            .parent()
            .ok_or("worker scratch has no Director state")?;
        director::with_verified_state(state, exclusive, |path, identity| {
            if identity != self.director || path.join(ROOT) != self.path {
                return Err("worker scratch requires the current Director state".into());
            }
            action(path)
        })
    }

    pub(crate) fn create_for_program(&self, program: &str, expanded: bool) -> Result<RunDirectory> {
        match self.reserve_program(program, expanded)? {
            Reservation::Acquired(directory) => Ok(directory),
            Reservation::Denied(reason) => Err(reason.into()),
        }
    }

    fn program_reservations(
        &self,
        program: &str,
        ledger: &Ledger,
        inspect_lifecycle: bool,
        requested_approval: Option<i64>,
    ) -> Result<ProgramLeaseReservations> {
        let mut reservations = ProgramLeaseReservations::default();
        for entry in fs::read_dir(&self.path)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|name| valid_run_name(name)) else {
                continue;
            };
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            check_directory(&metadata)?;
            let lease = director::open_record(&path.join(LEASE))?
                .ok_or("worker capacity cannot verify a registered scratch lease")?;
            let marker = self.read_marker(&lease, &metadata)?;
            if requested_approval.is_some() && marker.inference_approval == requested_approval {
                return Err(INFERENCE_LEASE.into());
            }
            let legacy_owner = if marker.version == 1 {
                // Older helpers could start a VMM before its Program was recorded.
                ledger.managed_scratch_program(name)?
            } else {
                None
            };
            let unplaced_legacy = marker.version == 1 && legacy_owner.is_none();
            let owner = legacy_owner.as_deref().or(marker.program.as_deref());
            if !unplaced_legacy && owner != Some(program) {
                continue;
            }
            reservations.workers = reservations.workers.saturating_add(1);
            let charge = marker
                .memory_mib
                .unwrap_or(crate::krun::COMPILER_MEMORY_MIB);
            reservations.reserved_guest_memory_mib = reservations
                .reserved_guest_memory_mib
                .saturating_add(u64::from(charge));
            if inspect_lifecycle {
                if unplaced_legacy {
                    reservations.unplaced_legacy = reservations.unplaced_legacy.saturating_add(1);
                }
                let lifecycle = if !try_lock(&lease)? {
                    &mut reservations.held
                } else if recognized_contents(&path)? {
                    &mut reservations.recoverable
                } else {
                    &mut reservations.retained
                };
                *lifecycle = lifecycle.saturating_add(1);
            }
        }
        Ok(reservations)
    }

    fn create_locked(&self, reservation: Option<ProgramReservation<'_>>) -> Result<RunDirectory> {
        let directory = tempfile::Builder::new()
            .prefix(PREFIX)
            .rand_bytes(8)
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&self.path)?;
        let metadata = fs::symlink_metadata(directory.path())?;
        check_directory(&metadata)?;
        let mut lease = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(directory.path().join(LEASE))?;
        if !try_lock(&lease)? {
            return Err("worker scratch lease was unexpectedly busy".into());
        }
        let inference_approval = reservation
            .as_ref()
            .and_then(|entry| entry.inference_approval);
        let version = match (&reservation, inference_approval) {
            (_, Some(_)) => 5,
            (Some(_), None) => 4,
            (None, None) => 3,
        };
        serde_json::to_writer(
            &mut lease,
            &Marker {
                version,
                director: self.director,
                device: metadata.dev(),
                inode: metadata.ino(),
                program: reservation.as_ref().map(|entry| entry.program.to_owned()),
                memory_mib: reservation.as_ref().map(|entry| entry.memory_mib),
                inference_approval,
            },
        )?;
        lease.sync_all()?;
        File::open(directory.path())?.sync_all()?;
        File::open(&self.path)?.sync_all()?;
        Ok(RunDirectory {
            directory: Some(directory),
            lease: Some(lease),
            registered: true,
            preserve_on_drop: false,
            memory_mib: reservation.map(|entry| entry.memory_mib),
        })
    }

    fn read_marker(&self, lease: &File, directory: &Metadata) -> Result<Marker> {
        let mut bytes = Vec::new();
        lease.take(MAX_MARKER_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_MARKER_BYTES {
            return Err("managed scratch lease marker exceeds its limit".into());
        }
        let marker: Marker = serde_json::from_slice(&bytes)?;
        let known = match (
            marker.version,
            marker.program.as_deref(),
            marker.memory_mib,
            marker.inference_approval,
        ) {
            (1 | 3, None, None, None) => true,
            (2, Some(program), None, None)
            | (4, Some(program), Some(1..), None)
            | (5, Some(program), Some(1..), Some(1..)) => {
                director::organization_name(std::ffi::OsStr::new(program)).is_ok()
            }
            _ => false,
        };
        if !known
            || marker.director != self.director
            || (marker.device, marker.inode) != (directory.dev(), directory.ino())
        {
            return Err("managed scratch lease identity differs".into());
        }
        Ok(marker)
    }

    pub(crate) fn lease_held(state: &Path, director: [u8; 16], name: &str) -> Result<bool> {
        if !valid_run_name(name) {
            return Err("invalid managed scratch identity".into());
        }
        let root = Self {
            path: state.join(ROOT),
            director,
        };
        let directory = root.path.join(name);
        let metadata = match fs::symlink_metadata(&directory) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        check_directory(&fs::symlink_metadata(&root.path)?)?;
        check_directory(&metadata)?;
        let Some(lease) = director::open_record(&directory.join(LEASE))? else {
            return Ok(false);
        };
        root.read_marker(&lease, &metadata)?;
        Ok(!try_lock(&lease)?)
    }

    pub(crate) fn recover(&self) -> Result<Recovery> {
        self.with_state(false, |path| {
            let ledger = Ledger::director_catalog_exists(path)?
                .then(|| Ledger::open_for_launch(path))
                .transpose()?;
            self.recover_locked(ledger.as_ref())
        })
    }

    fn recover_locked(&self, ledger: Option<&Ledger>) -> Result<Recovery> {
        let _lock = lock_root(&self.path, libc::LOCK_EX)?;
        let mut outcome = Recovery::default();
        for entry in fs::read_dir(&self.path)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|name| valid_run_name(name)) else {
                outcome.unrecognized += 1;
                continue;
            };
            let path = entry.path();
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            if check_directory(&metadata).is_err() {
                outcome.unrecognized += 1;
                continue;
            }
            let lease = match director::open_record(&path.join(LEASE)) {
                Ok(Some(lease)) => lease,
                Ok(None) => {
                    // If a previous cleanup unlinked the lease before its final
                    // rmdir, only the exact already-terminal empty directory is disposable.
                    if let Some(ledger) = ledger
                        && (ledger.is_terminal_assembly_scratch(name, file_identity(&metadata))?
                            || ledger.is_terminal_repository_assembly_scratch(
                                name,
                                file_identity(&metadata),
                            )?
                            || ledger.is_terminal_patch_verifier_scratch(
                                name,
                                file_identity(&metadata),
                            )?)
                        && fs::read_dir(&path)?.next().is_none()
                    {
                        fs::remove_dir(&path)?;
                        outcome.removed += 1;
                    } else {
                        outcome.unrecognized += 1;
                    }
                    continue;
                }
                Err(_) => {
                    outcome.unrecognized += 1;
                    continue;
                }
            };
            if !try_lock(&lease)? {
                outcome.active += 1;
                continue;
            }
            let current = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            if (current.dev(), current.ino()) != (metadata.dev(), metadata.ino()) {
                outcome.unrecognized += 1;
                continue;
            }
            let Ok(marker) = self.read_marker(&lease, &metadata) else {
                outcome.unrecognized += 1;
                continue;
            };
            if !recognized_contents(&path)? {
                outcome.unrecognized += 1;
                continue;
            }
            if let Some(ledger) = ledger {
                if let Some(execution) =
                    ledger.reconcile_abandoned_execution(name, marker.program.as_deref())?
                {
                    outcome.reconciled.push(execution);
                }
                let binding = AssemblyLeaseBinding {
                    scratch: name,
                    directory_identity: file_identity(&current),
                    file_identity: file_identity(&lease.metadata()?),
                };
                let expanded_program = marker
                    .program
                    .as_deref()
                    .filter(|_| marker.memory_mib == Some(crate::krun::guest_memory_mib(true)));
                if let Some(run) =
                    ledger.reconcile_abandoned_repository_assembly(&binding, expanded_program)?
                {
                    outcome.reconciled_repository_assemblies.push(run);
                }
                if let Some(run) =
                    ledger.reconcile_abandoned_patch_verifier(&binding, expanded_program)?
                {
                    outcome.reconciled_patch_verifiers.push(run);
                }
                if let Some(run) = ledger.reconcile_abandoned_assembly(binding, expanded_program)? {
                    outcome.reconciled_assemblies.push(run);
                }
            }
            for name in [
                "b",
                area51::protocol::HOST_UNIX_CANARY,
                "host-canary",
                LEASE,
            ] {
                match fs::remove_file(path.join(name)) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
            fs::remove_dir(&path)?;
            outcome.removed += 1;
        }
        Ok(outcome)
    }
}

fn lock_root(path: &Path, operation: libc::c_int) -> Result<File> {
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)?;
    check_directory(&root.metadata()?)?;
    // SAFETY: the descriptor remains owned until the caller completes the scratch operation.
    if unsafe { libc::flock(root.as_raw_fd(), operation) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(root)
}

fn valid_run_name(name: &str) -> bool {
    name.strip_prefix(PREFIX).is_some_and(|tail| {
        tail.len() == 8 && tail.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

fn try_lock(file: &File) -> io::Result<bool> {
    // SAFETY: a live file descriptor is supplied and remains owned by the caller.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.kind() {
        io::ErrorKind::WouldBlock => Ok(false),
        _ => Err(error),
    }
}

fn check_directory(metadata: &Metadata) -> Result<()> {
    // SAFETY: geteuid returns the current process UID and takes no arguments.
    if !metadata.is_dir()
        || metadata.mode() & 0o7777 != 0o700
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err("worker scratch requires an owner-only directory".into());
    }
    Ok(())
}

fn recognized_contents(path: &Path) -> Result<bool> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let name = entry.file_name();
        let allowed = match name.to_str() {
            Some(LEASE | "host-canary") => kind.is_file(),
            Some("b" | area51::protocol::HOST_UNIX_CANARY) => kind.is_socket(),
            _ => false,
        };
        if !allowed {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn inherited_lease(fd: RawFd, socket: &Path) -> Result<File> {
    if fd <= libc::STDERR_FILENO {
        return Err("invalid inherited worker lease descriptor".into());
    }
    // SAFETY: query and set flags on the inherited descriptor before taking ownership.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } != 0
        || unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0
    {
        return Err("worker lease descriptor was not inherited".into());
    }
    // SAFETY: the single-threaded helper owns the explicitly supplied inherited descriptor.
    let lease = unsafe { File::from_raw_fd(fd) };
    let directory = socket.parent().ok_or("worker broker has no directory")?;
    let marker = directory.join(LEASE);
    let (actual, metadata) = (lease.metadata()?, fs::symlink_metadata(&marker)?);
    if (actual.dev(), actual.ino()) != (metadata.dev(), metadata.ino()) {
        return Err("worker lease descriptor does not identify the registered marker".into());
    }
    #[cfg(target_os = "linux")]
    {
        let expected = director::open_record(&marker)?.ok_or("worker lease marker is missing")?;
        if try_lock(&expected)? {
            return Err("worker lease was not locked before launch".into());
        }
    }
    // App Sandbox denies reopening Director storage. Keep the exclusive lock
    // on the inherited open file description, without reading or rewriting it.
    #[cfg(target_os = "macos")]
    if !metadata.is_file() || metadata.mode() & 0o7777 != 0o600 || !try_lock(&lease)? {
        return Err("worker lease is not a private lockable marker".into());
    }
    Ok(lease)
}

pub fn recover(state: &Path) -> Result<()> {
    let outcome = ScratchRoot::open(state)?.recover()?;
    println!(
        "Worker scratch: removed {}, active {}, unrecognized {}.",
        outcome.removed, outcome.active, outcome.unrecognized
    );
    for execution in outcome.reconciled {
        println!("Reconciled abandoned managed execution {execution}.");
    }
    for run in outcome.reconciled_assemblies {
        println!("Reconciled abandoned Director Assembly run {run}.");
    }
    for run in outcome.reconciled_repository_assemblies {
        println!("Reconciled abandoned Director Repository Assembly run {run}.");
    }
    for execution in outcome.reconciled_patch_verifiers {
        println!("Reconciled abandoned patch verifier for execution {execution}.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use area51::capsule::{SourceFile, SourceRevision, TaskCapsule};
    use std::ffi::OsStr;

    fn inspect_resources(
        state: &Path,
        program: &str,
    ) -> Result<(ProgramLeaseReservations, ProgramResourceAccounting)> {
        director::with_verified_state(state, false, |path, director| {
            let ledger = Ledger::open_read_only(path)?;
            ScratchRoot::inspect_program(path, director, &ledger, program)
        })
    }

    #[test]
    fn resources_without_scratch_are_read_only_and_include_durable_inference() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let state = temporary.path().join("state");
        director::report(Some(&state), true)?;
        let scope = crate::ledger::Scope {
            program: "Example",
            cell: "Cell",
        };
        let mut ledger = Ledger::create_or_open(&state)?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        ledger.set_program_inference_request_limit(scope.program, 4)?;
        ledger.set_program_inference_token_limit(scope.program, 64)?;
        let capsule = TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 1,
            },
            "synthetic resource accounting fixture",
        )?;
        ledger.approve_all(&[(&capsule, scope)], None)?;
        let approval = crate::responses::SubscriptionApproval::new(
            &capsule,
            "synthetic account",
            "fixture",
            "https://127.0.0.1:1234/v1/responses",
            2,
            42,
        )?;
        ledger.approve_inference(&capsule, &approval, approval.review()?.as_bytes())?;
        let execution = ledger.begin_disclosure(&capsule, scope, 1, None)?;
        ledger.acknowledge(execution)?;
        let mut journal = ledger.bind_inference(execution, approval)?;
        let receipt = journal.begin_request(b"synthetic recorded inference")?;
        journal.confirm(receipt, 6, 4)?;
        journal.begin_request(b"synthetic pending inference")?;
        drop(journal);

        let database = state.join("disclosures.sqlite3");
        let before = fs::read(&database)?;
        let (leases, accounting) = inspect_resources(&state, scope.program)?;
        assert_eq!(leases, ProgramLeaseReservations::default());
        assert_eq!(accounting.worker_limit, None);
        assert_eq!(accounting.guest_memory_limit_mib, None);
        assert_eq!(accounting.request_limit, Some(4));
        assert_eq!(accounting.requests_reserved, 2);
        assert_eq!(
            accounting.tokens,
            crate::ledger::ProgramInferenceTokenUsage {
                limit: Some(64),
                confirmed: 10,
                held: 32,
                unpriced_requests: 0,
            }
        );
        director::program_resources(&state, OsStr::new(scope.program))?;
        assert_eq!(fs::read(database)?, before);
        assert!(!state.join(ROOT).exists());
        assert!(inspect_resources(&state, "Unrelated").is_err());
        assert!(!state.join(ROOT).exists());
        Ok(())
    }

    #[test]
    fn contractor_crash_recovery_waits_for_inherited_lease_and_preserves_usage() -> Result<()> {
        use crate::ledger::{AssignmentGrants, Scope};
        use crate::responses::{ManagedInferenceReview, SubscriptionApproval, Usage};
        use std::{
            os::unix::process::ExitStatusExt,
            process::{Child, Command, Stdio},
        };

        struct LeaseHolder(Child);
        impl Drop for LeaseHolder {
            fn drop(&mut self) {
                if matches!(self.0.try_wait(), Ok(None)) {
                    let _ = self.0.kill();
                }
                let _ = self.0.wait();
            }
        }

        let temporary = tempfile::tempdir()?;
        let state = temporary.path().join("state");
        director::report(Some(&state), true)?;
        let identity = director::with_verified_state(&state, false, |_, identity| Ok(identity))?;
        let scope = Scope {
            program: "Expanded recovery",
            cell: "Synthetic",
        };
        let mut ledger = Ledger::create_or_open(&state)?;
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let expanded_mib = crate::krun::guest_memory_mib(true);
        ledger.set_program_worker_limit(scope.program, 3)?;
        ledger.set_program_memory_limit(scope.program, 2 * expanded_mib)?;
        ledger.set_program_inference_token_limit(scope.program, 64)?;
        let capsule = TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 1,
            },
            "Synthetic Contractor crash recovery",
        )?;
        let assignment_review = [1; 32];
        let contractor_review = [2; 32];
        ledger.approve_director_assignment(
            &capsule,
            scope,
            &assignment_review,
            AssignmentGrants::default(),
        )?;
        ledger.approve_director_contractor(capsule.assignment(), &contractor_review)?;
        let scratch = ScratchRoot::open(&state)?;
        let mut codex = scratch.create_for_program(scope.program, true)?;
        let assembly = scratch.create_for_program(scope.program, true)?;
        let abandoned = codex.path().to_owned();
        // The inert process owns the same locked open description via stdin.
        let mut helper = LeaseHolder(
            Command::new("/bin/sleep")
                .arg("30")
                .stdin(Stdio::from(
                    codex
                        .lease
                        .as_ref()
                        .expect("registered lease")
                        .try_clone()?,
                ))
                .spawn()?,
        );
        codex.preserve_for_recovery();
        let scratch_name = abandoned.file_name().unwrap().to_str().unwrap();
        let execution =
            ledger.begin_director_execution(&capsule, scope, helper.0.id(), scratch_name, None)?;
        ledger.bind_director_contractor(execution, &contractor_review)?;
        ledger.acknowledge(execution)?;
        let approval = SubscriptionApproval::new(
            &capsule,
            "synthetic account",
            "fixture",
            "https://127.0.0.1:1234/v1/responses",
            1,
            42,
        )?
        .with_managed_review(ManagedInferenceReview {
            director: identity,
            assignment_review,
            package_manifest: [3; 32],
            policy: crate::conformance::POLICY,
            replace_output: false,
            component_check: None,
            archive: None,
            named_sources: Vec::new(),
            search_named_source: false,
        })
        .with_contractor(contractor_review, [4; 32], &capsule)?;
        ledger.approve_inference(&capsule, &approval, approval.review()?.as_bytes())?;
        let mut journal =
            Ledger::open_for_launch(&state)?.bind_inference(execution, approval.clone())?;
        let request = approval
            .contractor_request()
            .expect("reviewed Contractor request");
        let receipt = journal.begin_request(request)?;
        let usage = Usage {
            unconfirmed_requests: 1,
            ..Default::default()
        };
        assert_eq!(journal.usage()?, usage);

        drop(ledger);
        drop(codex);
        assert_eq!(
            scratch.recover()?,
            Recovery {
                active: 2,
                ..Default::default()
            }
        );
        let (held, accounting) = inspect_resources(&state, scope.program)?;
        assert_eq!(
            (held.held, held.reserved_guest_memory_mib),
            (2, u64::from(2 * expanded_mib))
        );
        assert_eq!(
            (accounting.requests_reserved, accounting.tokens.held),
            (1, 42)
        );
        assert!(matches!(
            scratch.reserve_program(scope.program, false)?,
            Reservation::Denied(PROGRAM_MEMORY_CAPACITY)
        ));
        journal.require_current()?;

        helper.0.kill()?;
        assert_eq!(helper.0.wait()?.signal(), Some(libc::SIGKILL));
        assert_eq!(
            scratch.recover()?,
            Recovery {
                removed: 1,
                active: 1,
                reconciled: vec![execution],
                ..Default::default()
            }
        );
        assert!(!abandoned.exists());
        assert!(assembly.path().exists());
        let (remaining, accounted) = inspect_resources(&state, scope.program)?;
        assert_eq!(
            (remaining.held, remaining.reserved_guest_memory_mib),
            (1, u64::from(expanded_mib))
        );
        assert_eq!(
            (accounted.requests_reserved, accounted.tokens.held),
            (1, 42)
        );
        assert_eq!(
            journal.require_current().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(journal.begin_request(request).is_err_and(
            |error| error.to_string() == "inference execution is not acknowledged and active"
        ));
        assert_eq!(journal.usage()?, usage);
        drop(journal);

        let mut reopened = Ledger::open_for_launch(&state)?;
        assert_eq!(
            reopened.director_execution(execution)?.outcome.as_deref(),
            Some("abandoned")
        );
        assert!(reopened.require_unused_inference(&approval).is_err());
        assert!(
            reopened
                .finish_director_execution(execution, &capsule, Some(b"late output"), None)
                .is_err()
        );
        assert!(reopened.artifacts()?.is_empty());
        let mut audit = Vec::new();
        reopened.write_operations_log(Some(execution), &mut audit)?;
        let audit = String::from_utf8(audit)?;
        assert!(audit.contains(&format!("\"id\":\"contractor:{execution}:bound\"")));
        assert!(audit.contains(&format!("\"id\":\"inference-request:{receipt}:reserved\"")));
        assert_eq!(
            audit
                .matches(&format!(
                    "\"id\":\"managed-recovery:{execution}:abandoned\""
                ))
                .count(),
            1
        );
        assert_eq!(
            scratch.recover()?,
            Recovery {
                active: 1,
                ..Default::default()
            }
        );
        assembly.close()?;
        assert_eq!(scratch.recover()?, Recovery::default());
        Ok(())
    }

    #[test]
    fn resource_projection_keeps_recoverable_and_unplaced_legacy_leases_charged() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let state = temporary.path().join("state");
        director::report(Some(&state), true)?;
        let ledger = Ledger::create_or_open(&state)?;
        let program = "Capacity";
        let independent = "Independent";
        let standard = crate::krun::MEMORY_MIB;
        let expanded = crate::krun::COMPILER_MEMORY_MIB;
        for program in [program, independent] {
            ledger.create_program(program)?;
            ledger.set_program_worker_limit(program, 3)?;
            ledger.set_program_memory_limit(program, standard + expanded)?;
        }

        let scratch = ScratchRoot::open(&state)?;
        let held = scratch.create_for_program(program, false)?;
        let mut recoverable = scratch.create_for_program(program, true)?;
        let recoverable_path = recoverable.path().to_owned();
        recoverable.preserve_for_recovery();
        drop(recoverable);
        let (leases, accounting) = inspect_resources(&state, program)?;
        assert_eq!(
            leases,
            ProgramLeaseReservations {
                workers: 2,
                reserved_guest_memory_mib: u64::from(standard + expanded),
                held: 1,
                recoverable: 1,
                retained: 0,
                unplaced_legacy: 0,
            }
        );
        assert_eq!(accounting.worker_limit, Some(3));
        assert_eq!(accounting.guest_memory_limit_mib, Some(standard + expanded));
        assert!(matches!(
            scratch.reserve_program(program, false)?,
            Reservation::Denied(PROGRAM_MEMORY_CAPACITY)
        ));
        assert!(recoverable_path.join(LEASE).exists());

        let extra = recoverable_path.join("synthetic-unrecognized");
        fs::write(&extra, b"preserved")?;
        let (retained, _) = inspect_resources(&state, program)?;
        assert_eq!(retained.held, 1);
        assert_eq!(retained.recoverable, 0);
        assert_eq!(retained.retained, 1);
        assert_eq!(
            retained.reserved_guest_memory_mib,
            leases.reserved_guest_memory_mib
        );
        assert_eq!(fs::read(&extra)?, b"preserved");
        fs::remove_file(extra)?;
        assert_eq!(scratch.recover()?.removed, 1);

        let legacy = scratch.create()?;
        let lease_path = legacy.path().join(LEASE);
        let mut marker: Marker = serde_json::from_slice(&fs::read(&lease_path)?)?;
        marker.version = 1;
        let lease_bytes = serde_json::to_vec(&marker)?;
        fs::write(&lease_path, &lease_bytes)?;
        for program in [program, independent] {
            let (leases, _) = inspect_resources(&state, program)?;
            assert_eq!(leases.unplaced_legacy, 1);
            assert_eq!(leases.held, if program == independent { 1 } else { 2 });
            assert!(leases.reserved_guest_memory_mib >= u64::from(expanded));
        }
        fs::write(&lease_path, b"damaged marker")?;
        assert!(inspect_resources(&state, program).is_err());
        assert!(scratch.reserve_program(program, false).is_err());
        assert_eq!(fs::read(&lease_path)?, b"damaged marker");
        fs::write(&lease_path, lease_bytes)?;
        legacy.close()?;
        held.close()?;
        assert_eq!(
            inspect_resources(&state, program)?.0,
            ProgramLeaseReservations::default()
        );
        Ok(())
    }

    #[test]
    fn stale_review_cannot_reserve_after_director_replacement() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let state = temporary.path().join("state");
        director::report(Some(&state), true)?;
        let original = director::with_verified_state(&state, false, |_, director| Ok(director))?;
        let scratch = ScratchRoot::open_checked(&state, Some(original))?;

        fs::rename(&state, temporary.path().join("retired"))?;
        director::report(Some(&state), true)?;
        let replacement = director::with_verified_state(&state, false, |_, director| Ok(director))?;
        assert_ne!(original, replacement);

        assert!(
            ScratchRoot::open_checked(&state, Some(original))
                .err()
                .is_some_and(|error| error.to_string().contains("Director identity changed"))
        );
        assert!(
            scratch
                .reserve_program("Synthetic", false)
                .err()
                .is_some_and(|error| error.to_string().contains("current Director state"))
        );
        assert!(!state.join(ROOT).exists());
        assert!(ScratchRoot::open_checked(&state, Some(replacement)).is_ok());
        Ok(())
    }

    #[test]
    fn native_inference_approval_has_one_inherited_prelaunch_lease_until_bound() -> Result<()> {
        use crate::ledger::{AssignmentGrants, Scope};
        use crate::responses::ManagedInferenceReview;
        use std::{sync::Barrier, thread};

        let temporary = tempfile::tempdir()?;
        let state = temporary.path().join("state");
        director::report(Some(&state), true)?;
        let scratch = ScratchRoot::open(&state)?;
        let mut ledger = Ledger::create_or_open(&state)?;
        let scope = Scope {
            program: "Synthetic",
            cell: "Clamp",
        };
        ledger.create_program(scope.program)?;
        ledger.create_cell(scope.program, scope.cell)?;
        let capsule = TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 1,
            },
            "Synthetic exact inference lease fixture",
        )?;
        let assignment_review = [1; 32];
        ledger.approve_director_assignment(
            &capsule,
            scope,
            &assignment_review,
            AssignmentGrants::default(),
        )?;
        let review = ManagedInferenceReview {
            director: scratch.director,
            assignment_review,
            package_manifest: [2; 32],
            policy: crate::conformance::POLICY,
            replace_output: false,
            component_check: None,
            archive: None,
            named_sources: Vec::new(),
            search_named_source: false,
        };
        let approval = |account| {
            Ok::<_, io::Error>(
                SubscriptionApproval::new(
                    &capsule,
                    account,
                    "fixture",
                    "https://127.0.0.1:1234/v1/responses",
                    2,
                    42,
                )?
                .with_managed_review(review.clone()),
            )
        };
        let selected = approval("fixture-selected")?;
        let independent = approval("fixture-independent")?;
        let selected_id =
            ledger.approve_inference(&capsule, &selected, selected.review()?.as_bytes())?;
        ledger.approve_inference(&capsule, &independent, independent.review()?.as_bytes())?;
        let reserve = |approval| scratch.reserve_inference(scope.program, false, approval);
        let both_ready = Barrier::new(2);
        let (left, right) = thread::scope(|threads| {
            let contend = || -> std::result::Result<RunDirectory, String> {
                both_ready.wait();
                reserve(&selected).map_err(|error| error.to_string())
            };
            let left = threads.spawn(contend);
            let right = contend();
            (left.join().expect("inference lease contender"), right)
        });
        let (first, denial) = match (left, right) {
            (Ok(first), Err(denial)) | (Err(denial), Ok(first)) => (first, denial),
            _ => panic!("expected one exact approval lease and one rejection"),
        };
        assert_eq!(denial, INFERENCE_LEASE);
        assert_eq!(fs::read_dir(scratch.path())?.count(), 1);
        let metadata = fs::symlink_metadata(first.path())?;
        let marker = File::open(first.path().join(LEASE))?;
        assert_eq!(
            scratch.read_marker(&marker, &metadata)?.inference_approval,
            Some(selected_id)
        );
        reserve(&independent)?.close()?;

        // The helper inherits this open file description. Closing the Director's
        // copy cannot release the reservation while a helper still owns it.
        let inherited = first
            .lease
            .as_ref()
            .expect("registered lease")
            .try_clone()?;
        let abandoned = first.path().to_path_buf();
        assert!(first.close().is_err());
        assert_eq!(scratch.recover()?.active, 1);
        assert!(
            reserve(&selected)
                .err()
                .is_some_and(|error| error.to_string() == INFERENCE_LEASE)
        );
        drop(inherited);
        assert_eq!(scratch.recover()?.removed, 1);
        assert!(!abandoned.exists());

        let replacement = reserve(&selected)?;
        let execution = ledger.begin_director_execution(
            &capsule,
            scope,
            1,
            replacement.path().file_name().unwrap().to_str().unwrap(),
            None,
        )?;
        let journal =
            Ledger::open_for_launch(&state)?.bind_inference(execution, selected.clone())?;
        drop(journal);
        ledger.finish_director_execution(execution, &capsule, None, None)?;
        replacement.close()?;
        assert_eq!(ledger.inference_execution(selected_id)?, execution);
        assert!(reserve(&selected).err().is_some_and(
            |error| error.to_string() == "exact inference approval is absent or already used"
        ));
        assert_eq!(fs::read_dir(scratch.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn cleanup_preserves_a_slot_while_an_inherited_lease_is_held() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let state = temporary.path().join("state");
        director::report(Some(&state), true)?;
        director::create_program(&state, OsStr::new("Synthetic"))?;
        director::program_worker_limit(&state, OsStr::new("Synthetic"), Some(OsStr::new("1")))?;
        let scratch = ScratchRoot::open(&state)?;
        let first = scratch.create_for_program("Synthetic", false)?;
        let path = first.path().to_path_buf();
        let inherited = first
            .lease
            .as_ref()
            .expect("registered lease")
            .try_clone()?;
        assert!(first.close().is_err());
        assert!(path.is_dir());
        assert!(matches!(
            scratch.reserve_program("Synthetic", false)?,
            Reservation::Denied(PROGRAM_CAPACITY)
        ));
        assert_eq!(scratch.recover()?.active, 1);

        drop(inherited);
        assert_eq!(scratch.recover()?.removed, 1);
        assert!(matches!(
            scratch.reserve_program("Synthetic", false)?,
            Reservation::Acquired(_)
        ));
        Ok(())
    }

    #[test]
    fn legacy_guest_memory_charge_survives_until_lease_recovery() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let state = temporary.path().join("state");
        director::report(Some(&state), true)?;
        let ledger = Ledger::create_or_open(&state)?;
        for program in ["Main", "Independent"] {
            ledger.create_program(program)?;
            ledger.set_program_memory_limit(program, crate::krun::COMPILER_MEMORY_MIB)?;
        }
        let scratch = ScratchRoot::open(&state)?;
        let standard = scratch.create_for_program("Main", false)?;
        standard.check_memory(false)?;
        assert!(standard.check_memory(true).is_err());

        let marker_path = standard.path().join(LEASE);
        let mut older: Marker = serde_json::from_slice(&fs::read(&marker_path)?)?;
        older.version = 2;
        older.memory_mib = None;
        fs::write(marker_path, serde_json::to_vec(&older)?)?;
        let inherited = standard
            .lease
            .as_ref()
            .expect("registered lease")
            .try_clone()?;
        assert!(standard.close().is_err());
        assert!(matches!(
            scratch.reserve_program("Main", false)?,
            Reservation::Denied(PROGRAM_MEMORY_CAPACITY)
        ));
        let independent = scratch.create_for_program("Independent", true)?;
        independent.check_memory(true)?;
        independent.close()?;
        assert_eq!(scratch.recover()?.active, 1);

        drop(inherited);
        assert_eq!(scratch.recover()?.removed, 1);
        let expanded = scratch.create_for_program("Main", true)?;
        expanded.check_memory(true)?;
        expanded.close()?;
        Ok(())
    }

    #[test]
    fn legacy_accounting_and_reconciliation_preserve_active_workers() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let state = temporary.path().join("state");
        director::report(Some(&state), true)?;
        let mut ledger = Ledger::create_or_open(&state)?;
        for program in ["Previous", "Independent"] {
            ledger.create_program(program)?;
            ledger.create_cell(program, "Cell")?;
            ledger.set_program_worker_limit(program, 1)?;
        }
        let scope = crate::ledger::Scope {
            program: "Previous",
            cell: "Cell",
        };
        let capsule = TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 1,
            },
            "fixture",
        )?;
        ledger.approve_director_assignment(
            &capsule,
            scope,
            &[1; 32],
            crate::ledger::AssignmentGrants::default(),
        )?;

        let scratch = ScratchRoot::open(&state)?;
        let legacy = scratch.create()?;
        let lease_path = legacy.path().join(LEASE);
        let mut marker: Marker = serde_json::from_slice(&fs::read(&lease_path)?)?;
        marker.version = 1;
        fs::write(lease_path, serde_json::to_vec(&marker)?)?;
        assert!(matches!(
            scratch.reserve_program("Previous", false)?,
            Reservation::Denied(PROGRAM_CAPACITY)
        ));
        assert!(matches!(
            scratch.reserve_program("Independent", false)?,
            Reservation::Denied(PROGRAM_CAPACITY)
        ));
        let name = legacy.path().file_name().unwrap().to_str().unwrap();
        let abandoned = ledger.begin_director_execution(&capsule, scope, 1, name, None)?;
        ledger.acknowledge(abandoned)?;
        let independent = scratch.create_for_program("Independent", false)?;
        let independent_scope = crate::ledger::Scope {
            program: "Independent",
            cell: "Cell",
        };
        let independent_capsule = TaskCapsule::new(2, capsule.grant(), "independent fixture")?;
        ledger.approve_director_assignment(
            &independent_capsule,
            independent_scope,
            &[1; 32],
            crate::ledger::AssignmentGrants::default(),
        )?;
        let independent_name = independent.path().file_name().unwrap().to_str().unwrap();
        let independent_execution = ledger.begin_director_execution(
            &independent_capsule,
            independent_scope,
            2,
            independent_name,
            None,
        )?;
        ledger.acknowledge(independent_execution)?;
        assert!(matches!(
            scratch.reserve_program("Previous", false)?,
            Reservation::Denied(PROGRAM_CAPACITY)
        ));
        let child_lease = legacy.lease.as_ref().unwrap().try_clone()?;
        assert!(legacy.close().is_err());
        let ongoing = scratch.recover()?;
        assert_eq!(ongoing.active, 2);
        assert!(ongoing.reconciled.is_empty());
        ledger.require_active_execution(abandoned)?;
        drop(child_lease);
        let recovered = scratch.recover()?;
        assert_eq!(recovered.active, 1);
        assert_eq!(recovered.removed, 1);
        assert_eq!(recovered.reconciled, [abandoned]);
        assert_eq!(
            ledger.director_execution(abandoned)?.outcome.as_deref(),
            Some("abandoned")
        );
        assert!(ledger.require_active_execution(abandoned).is_err());
        assert!(
            ledger
                .finish_director_execution(abandoned, &capsule, Some(b"late output"), None)
                .is_err()
        );
        assert!(ledger.artifact(abandoned).is_err());
        assert!(independent.path().exists());
        assert!(
            ledger
                .director_execution(independent_execution)?
                .outcome
                .is_none()
        );
        ledger.require_active_execution(independent_execution)?;
        assert!(scratch.recover()?.reconciled.is_empty());
        assert!(matches!(
            scratch.reserve_program("Previous", false)?,
            Reservation::Acquired(_)
        ));
        Ok(())
    }
}
