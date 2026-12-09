//! Local Director identity for the synthetic installation.

mod assistant;
mod assistant_commands;
mod assistant_preference;
mod assistant_store;
mod console;
mod help_tool;
mod hud;
mod local_chat;
mod local_sessions;
mod operator;
mod operator_chat;
pub(crate) use operator::run_job as run_operator_job;
pub(crate) mod snapshot;
mod terminal_text;

pub(crate) fn public_command_help() -> &'static str {
    console::HELP
}
pub(crate) use console::{
    commission_supervisor, interactive_terminal, open_console, open_plain_console,
};

use std::{
    env,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    ledger::{self, Ledger},
};

const RECORD: &str = "director.json";
const PENDING: &str = ".director.pending";
const SCHEMA: u32 = 1;
const MAX_RECORD_BYTES: u64 = 1024;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Director {
    schema: u32,
    owner_uid: u32,
    device: u64,
    inode: u64,
    id: [u8; 16],
    fingerprint: [u8; 32],
}

impl Director {
    fn fingerprint(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"AREA51 local synthetic Director identity v1");
        digest.update(self.schema.to_be_bytes());
        digest.update(self.owner_uid.to_be_bytes());
        digest.update(self.device.to_be_bytes());
        digest.update(self.inode.to_be_bytes());
        digest.update(self.id);
        digest.finalize().into()
    }
}

pub fn report(directory: Option<&Path>, initialize: bool) -> Result<()> {
    let directory = resolve_directory(directory)?;
    let (path, identity) = load(&directory, initialize)?;
    print!("Director ");
    for byte in identity.id {
        print!("{byte:02x}");
    }
    println!(" | local UID {} | synthetic", identity.owner_uid);
    println!("State directory {}", path.display());
    println!("Protected operation disabled.");
    Ok(())
}

fn resolve_directory(directory: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = directory {
        return Ok(path.to_path_buf());
    }
    let home = env::var_os("HOME").ok_or("HOME is unset. Provide a Director state directory.")?;
    let home = Path::new(&home);
    if !home.is_absolute() {
        return Err("HOME must be absolute. Provide a Director state directory.".into());
    }
    Ok(home.join(".area51"))
}

fn state_path(requested: &Path) -> Result<PathBuf> {
    let leaf = requested
        .file_name()
        .ok_or("provide a dedicated Director state directory")?;
    let parent = requested
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent.canonicalize()?;
    let path = parent.join(leaf);
    let executable = env::current_exe()?.canonicalize()?;
    let installation = executable
        .parent()
        .ok_or("cannot locate AREA51 installation")?;
    if path.starts_with(installation)
        || installation.starts_with(&path)
        || installation.ancestors().any(|ancestor| {
            path.starts_with(ancestor)
                && ancestor.join("Cargo.toml").is_file()
                && ancestor.join("build.sh").is_file()
                && ancestor.join("src/main.rs").is_file()
        })
    {
        return Err("Director state must be outside the installation and checkout".into());
    }
    let uid = effective_uid();
    let root_owner = fs::metadata("/")?.uid();
    for ancestor in parent.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        if !metadata.is_dir()
            || (metadata.uid() != uid && metadata.uid() != root_owner)
            || (metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0)
        {
            return Err("Director state has an untrusted parent directory".into());
        }
    }
    Ok(path)
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments and returns the process effective UID.
    unsafe { libc::geteuid() }
}

fn load(requested: &Path, initialize: bool) -> Result<(PathBuf, Director)> {
    let (path, directory) = lock_state(requested, initialize, initialize)?;
    let metadata = directory.metadata()?;
    if let Some(record) = read_record(&path.join(RECORD), &metadata)? {
        if initialize && Ledger::director_catalog_exists(&path)? {
            Ledger::create_or_open(&path)?;
        }
        return Ok((path, record));
    }
    if !initialize {
        return Err("Director has not been initialized in this state directory".into());
    }
    let record = initialize_record(&path, &directory, &metadata)?;
    Ok((path, record))
}

/// Check an optional Director origin for raw ledger entry points. Managed callers
/// may already hold the state lock, so this does not take a second flock.
pub(crate) fn ledger_origin(directory: &Path, metadata: &Metadata) -> Result<Option<[u8; 16]>> {
    if let Some(director) = read_record(&directory.join(RECORD), metadata)? {
        return Ok(Some(director.id));
    }
    match fs::symlink_metadata(directory.join(PENDING)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
        Ok(_) => Err("Director initialization is incomplete".into()),
    }
}

pub(crate) fn with_verified_state<T>(
    requested: &Path,
    exclusive: bool,
    action: impl FnOnce(&Path, [u8; 16]) -> Result<T>,
) -> Result<T> {
    let lease = VerifiedStateLease::acquire(requested, exclusive)?;
    action(&lease.path, lease.identity)
}

pub(crate) struct VerifiedStateLease {
    pub(crate) path: PathBuf,
    pub(crate) identity: [u8; 16],
    directory: File,
}

impl VerifiedStateLease {
    pub(crate) fn acquire(requested: &Path, exclusive: bool) -> Result<Self> {
        let (path, directory) = lock_state(requested, false, exclusive)?;
        let record = read_record(&path.join(RECORD), &directory.metadata()?)?
            .ok_or("Director has not been initialized in this state directory")?;
        let lease = Self {
            path,
            directory,
            identity: record.id,
        };
        lease.require_current()?;
        Ok(lease)
    }

    pub(crate) fn require_current(&self) -> Result<()> {
        let pinned = self.directory.metadata()?;
        let current = fs::symlink_metadata(&self.path)?;
        if !current.is_dir()
            || current.mode() & 0o7777 != 0o700
            || current.uid() != effective_uid()
            || (current.dev(), current.ino()) != (pinned.dev(), pinned.ino())
            || read_record(&self.path.join(RECORD), &current)?
                .is_none_or(|record| record.id != self.identity)
        {
            return Err("Director state changed while holding its verified lease".into());
        }
        Ok(())
    }
}

pub fn create_program(state: &Path, name: &std::ffi::OsStr) -> Result<()> {
    let name = organization_name(name)?;
    with_verified_state(state, true, |path, _| {
        Ledger::create_or_open(path)?.create_program(name)
    })?;
    println!("Created synthetic Program {name}");
    Ok(())
}

pub(crate) fn program_worker_limit(
    state: &Path,
    program: &std::ffi::OsStr,
    limit: Option<&std::ffi::OsStr>,
) -> Result<()> {
    let program = organization_name(program)?;
    let limit = limit
        .map(|value| {
            value
                .to_str()
                .and_then(|text| text.parse::<u32>().ok())
                .filter(|limit| *limit > 0)
                .ok_or("Program worker limit must be a positive integer")
        })
        .transpose()?;
    with_verified_state(state, limit.is_some(), |path, _| {
        let current = if let Some(limit) = limit {
            let ledger = Ledger::open_for_launch(path)?;
            ledger.set_program_worker_limit(program, limit)?;
            Some(limit)
        } else {
            Ledger::open_read_only(path)?.program_worker_limit(program)?
        };
        match current {
            Some(limit) => println!("Program {program} | worker limit {limit}"),
            None => println!("Program {program} | worker limit unconfigured"),
        }
        Ok(())
    })
}

pub(crate) fn program_memory_limit(
    state: &Path,
    program: &std::ffi::OsStr,
    limit: Option<&std::ffi::OsStr>,
) -> Result<()> {
    let program = organization_name(program)?;
    let limit = limit
        .map(|value| {
            value
                .to_str()
                .and_then(|text| text.parse::<u32>().ok())
                .filter(|limit| *limit > 0)
                .ok_or("Program guest memory limit must be a positive integer in MiB")
        })
        .transpose()?;
    with_verified_state(state, limit.is_some(), |path, _| {
        let current = if let Some(limit) = limit {
            Ledger::open_for_launch(path)?.set_program_memory_limit(program, limit)?;
            Some(limit)
        } else {
            Ledger::open_read_only(path)?.program_memory_limit(program)?
        };
        match current {
            Some(limit) => println!("Program {program} | guest memory limit {limit} MiB"),
            None => println!("Program {program} | guest memory limit unconfigured"),
        }
        Ok(())
    })
}

pub(crate) fn program_inference_request_limit(
    state: &Path,
    program: &std::ffi::OsStr,
    limit: Option<&std::ffi::OsStr>,
) -> Result<()> {
    let program = organization_name(program)?;
    let limit = limit
        .map(|value| {
            value
                .to_str()
                .and_then(|text| text.parse::<u32>().ok())
                .ok_or("Program inference request limit must be a nonnegative integer")
        })
        .transpose()?;
    with_verified_state(state, limit.is_some(), |path, _| {
        if let Some(limit) = limit {
            let ledger = Ledger::create_or_open(path)?;
            ledger.set_program_inference_request_limit(program, limit)?;
        }
        let (limit, reserved) =
            Ledger::open_read_only(path)?.program_inference_request_budget(program)?;
        match limit {
            Some(limit) => println!(
                "Program {program} | lifetime inference request limit {limit} | reserved {reserved}"
            ),
            None => println!(
                "Program {program} | lifetime inference request limit unconfigured | reserved {reserved}"
            ),
        }
        Ok(())
    })
}

pub(crate) fn program_inference_token_limit(
    state: &Path,
    program: &std::ffi::OsStr,
    limit: Option<&std::ffi::OsStr>,
) -> Result<()> {
    let program = organization_name(program)?;
    let limit = limit
        .map(|value| {
            value.to_str().and_then(|text| text.parse::<u64>().ok())
                .filter(|count| i64::try_from(*count).is_ok())
                .ok_or("Program inference token admission limit must be a nonnegative token count fitting a 64-bit signed integer")
        })
        .transpose()?;
    with_verified_state(state, limit.is_some(), |path, _| {
        if let Some(limit) = limit {
            Ledger::create_or_open(path)?.set_program_inference_token_limit(program, limit)?;
        }
        let crate::ledger::ProgramInferenceTokenUsage {
            limit,
            confirmed,
            held,
            unpriced_requests,
        } = Ledger::open_read_only(path)?.program_inference_token_usage(program)?;
        let limit = limit.map_or_else(|| "unconfigured".to_owned(), |count| count.to_string());
        println!(
            "Program {program} | lifetime inference token admission limit {limit} | confirmed tokens {confirmed} | held allowance tokens {held} | pending requests without recorded allowance {unpriced_requests}"
        );
        Ok(())
    })
}

pub(crate) fn program_inference_cost_limit(
    state: &Path,
    program: &std::ffi::OsStr,
    limit: Option<&std::ffi::OsStr>,
) -> Result<()> {
    let program = organization_name(program)?;
    let limit = limit.map(cost_budget_value).transpose()?;
    with_verified_state(state, limit.is_some(), |path, _| {
        if let Some(limit) = limit {
            Ledger::create_or_open(path)?.set_program_inference_cost_limit(program, limit)?;
        }
        let usage = Ledger::open_read_only(path)?.program_inference_cost_usage(program)?;
        write_cost_usage(program, &usage, &mut io::stdout().lock())
    })
}

pub(crate) fn program_inference_cost_rate(
    state: &Path,
    program: &std::ffi::OsStr,
    arguments: &[std::ffi::OsString],
) -> Result<()> {
    let program = organization_name(program)?;
    let [account, model, endpoint, revision, input, output] = arguments else {
        return Err("estimated inference rate requires account, model, endpoint, revision, and input/output micro-USD per million tokens".into());
    };
    let rate = crate::ledger::InferenceCostRate {
        account: account.to_str().ok_or("invalid cost rate account")?,
        model: model.to_str().ok_or("invalid cost rate model")?,
        endpoint: endpoint.to_str().ok_or("invalid cost rate endpoint")?,
        revision: revision
            .to_str()
            .and_then(|value| value.parse().ok())
            .ok_or("invalid cost rate revision")?,
        input: cost_budget_value(input)?,
        output: cost_budget_value(output)?,
    };
    let revision = rate.revision;
    let model = rate.model;
    with_verified_state(state, true, |path, _| {
        Ledger::create_or_open(path)?.add_program_inference_cost_rate(program, rate)
    })?;
    println!(
        "Program {program} | saved Director-defined estimated inference cost rate for {model} at revision {revision}"
    );
    Ok(())
}

fn cost_budget_value(value: &std::ffi::OsStr) -> Result<u64> {
    value.to_str().and_then(|value| value.parse::<u64>().ok())
        .filter(|number| i64::try_from(*number).is_ok())
        .ok_or_else(|| "estimated inference cost policy requires a nonnegative integer micro-USD amount fitting a signed 64-bit integer".into())
}

fn write_cost_usage(
    program: &str,
    usage: &crate::ledger::ProgramInferenceCostUsage,
    output: &mut impl Write,
) -> Result<()> {
    let limit = usage.limit.map_or_else(
        || "unconfigured".to_owned(),
        |value| format!("{value} micro-USD"),
    );
    writeln!(
        output,
        "Program {program} | lifetime estimated inference cost admission | confirmed estimate {} micro-USD | held estimate {} micro-USD | unpriced requests {} | limit {limit}",
        usage.confirmed_estimate, usage.held_estimate, usage.unpriced_requests
    )?;
    Ok(())
}

pub(crate) fn program_resources(state: &Path, program: &std::ffi::OsStr) -> Result<()> {
    let program = organization_name(program)?;
    with_verified_state(state, false, |path, director| {
        write_program_resources_locked(path, director, program, &mut io::stdout().lock())
    })
}

// Callers hold the verified Director state lock for the path and identity.
pub(crate) fn write_program_resources_locked(
    path: &Path,
    director: [u8; 16],
    program: &str,
    output: &mut impl Write,
) -> Result<()> {
    let ledger = Ledger::open_read_only(path)?;
    let (reservations, accounting) =
        crate::scratch::ScratchRoot::inspect_program(path, director, &ledger, program)?;
    let limit = |number: Option<u64>, unit: &str| {
        number.map_or_else(
            || "unconfigured".to_owned(),
            |value| format!("{value}{unit}"),
        )
    };
    writeln!(output, "Program {program}")?;
    writeln!(
        output,
        "Worker reservations {} | held leases {} | recoverable {} | retained {} | unplaced legacy {} | limit {}",
        reservations.workers,
        reservations.held,
        reservations.recoverable,
        reservations.retained,
        reservations.unplaced_legacy,
        limit(accounting.worker_limit.map(u64::from), "")
    )?;
    writeln!(
        output,
        "Configured guest RAM reserved {} MiB | limit {}",
        reservations.reserved_guest_memory_mib,
        limit(accounting.guest_memory_limit_mib.map(u64::from), " MiB")
    )?;
    writeln!(
        output,
        "Lifetime inference requests reserved {} | limit {}",
        accounting.requests_reserved,
        limit(accounting.request_limit.map(u64::from), "")
    )?;
    writeln!(
        output,
        "Lifetime inference token admission | confirmed {} tokens | held allowance {} tokens | pending without recorded allowance {} | limit {}",
        accounting.tokens.confirmed,
        accounting.tokens.held,
        accounting.tokens.unpriced_requests,
        limit(accounting.tokens.limit, " tokens")
    )?;
    write_cost_usage(program, &accounting.cost, output)
}

pub fn create_cell(state: &Path, program: &std::ffi::OsStr, name: &std::ffi::OsStr) -> Result<()> {
    let program = organization_name(program)?;
    let name = organization_name(name)?;
    with_verified_state(state, true, |path, _| {
        if !Ledger::director_catalog_exists(path)? {
            return Err("synthetic Program does not exist".into());
        }
        Ledger::create_or_open(path)?.create_cell(program, name)
    })?;
    println!("Created synthetic Cell {name} in Program {program}");
    Ok(())
}

pub fn show_programs(state: &Path) -> Result<()> {
    with_verified_state(state, false, |path, _| {
        if Ledger::director_catalog_exists(path)? {
            Ledger::open_read_only(path)?.show_organization()?;
        }
        Ok(())
    })
}

pub fn operations_log(state: &Path, execution: Option<&std::ffi::OsStr>) -> Result<()> {
    let execution = execution
        .map(crate::director_assignment::execution_id)
        .transpose()?;
    with_verified_state(state, false, |path, _| {
        if execution.is_none() && !Ledger::director_catalog_exists(path)? {
            return Ok(());
        }
        Ledger::open_read_only(path)?.write_operations_log(execution, &mut io::stdout().lock())
    })
}

pub fn record_mission(
    state: &Path,
    program: &std::ffi::OsStr,
    base: &std::ffi::OsStr,
) -> Result<()> {
    let program = organization_name(program)?;
    let base = mission_revision(base)?;
    let input = io::stdin();
    if input.is_terminal() {
        return Err(
            "provide the synthetic mission note on standard input from a private file or pipe"
                .into(),
        );
    }
    let mut body = String::new();
    input
        .lock()
        .take(ledger::MAX_NOTE_BYTES as u64 + 1)
        .read_to_string(&mut body)?;
    let revision = with_verified_state(state, true, |path, _| {
        if !Ledger::director_catalog_exists(path)? {
            return Err("synthetic Program does not exist".into());
        }
        Ledger::create_or_open(path)?.record_mission(program, base, &body)
    })?;
    println!("Recorded synthetic Director mission revision {revision} for {program}");
    Ok(())
}

pub fn show_mission(
    state: &Path,
    program: &std::ffi::OsStr,
    revision: Option<&std::ffi::OsStr>,
) -> Result<()> {
    let program = organization_name(program)?;
    let revision = revision.map(mission_revision).transpose()?;
    let body = with_verified_state(state, false, |path, _| {
        Ledger::open_read_only(path)?.read_mission(program, revision)
    })?;
    let mut output = io::stdout().lock();
    if output.is_terminal() {
        console::write_inert_text(&mut output, &body)?;
    } else {
        output.write_all(body.as_bytes())?;
    }
    Ok(())
}

fn mission_revision(value: &std::ffi::OsStr) -> Result<u32> {
    value
        .to_str()
        .and_then(|revision| revision.parse().ok())
        .ok_or_else(|| "invalid Director mission revision".into())
}

pub(crate) fn organization_name(value: &std::ffi::OsStr) -> Result<&str> {
    let name = value.to_str().unwrap_or_default();
    if !(1..=64).contains(&name.len())
        || !name.as_bytes()[0].is_ascii_alphanumeric()
        || name.ends_with(' ')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b" -_.".contains(&byte))
    {
        return Err("invalid synthetic Program or Cell name".into());
    }
    Ok(name)
}

fn lock_state(requested: &Path, create: bool, exclusive: bool) -> Result<(PathBuf, File)> {
    let path = state_path(requested)?;
    if create {
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => {
                let parent = path
                    .parent()
                    .ok_or("Director state has no parent directory")?;
                File::open(parent)?.sync_all()?;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    // Open the final component without following a state-directory symlink.
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(&path)
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot open Director state directory: {error}"),
            )
        })?;
    let metadata = directory.metadata()?;
    if metadata.uid() != effective_uid() || metadata.mode() & 0o7777 != 0o700 {
        return Err("Director state requires an owner-only directory with mode 0700".into());
    }
    let mode = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    // SAFETY: directory keeps the descriptor open for the full read or write.
    if unsafe { libc::flock(directory.as_raw_fd(), mode) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok((path, directory))
}

fn require_uninitialized_directory(path: &Path) -> Result<()> {
    for entry in fs::read_dir(path)? {
        if entry?.file_name() != PENDING {
            return Err("existing Director state has no identity record".into());
        }
    }
    Ok(())
}

fn initialize_record(path: &Path, directory: &File, metadata: &Metadata) -> Result<Director> {
    // A crash may leave only this private staging file. A directory with
    // other state must never silently receive a new identity.
    require_uninitialized_directory(path)?;
    let pending = path.join(PENDING);
    if let Some(file) = open_record(&pending)? {
        drop(file);
        fs::remove_file(&pending)?;
    }
    let mut id = [0; 16];
    getrandom::fill(&mut id)
        .map_err(|_| "OS randomness unavailable for Director initialization")?;
    let mut record = Director {
        schema: SCHEMA,
        owner_uid: metadata.uid(),
        device: metadata.dev(),
        inode: metadata.ino(),
        id,
        fingerprint: [0; 32],
    };
    record.fingerprint = record.fingerprint();
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&pending)?;
    // Raw ledger creation checks the staging marker before initialization.
    // Recheck emptiness now so a concurrent detached catalog cannot be adopted.
    require_uninitialized_directory(path)?;
    serde_json::to_writer(&mut file, &record)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    fs::rename(&pending, path.join(RECORD))?;
    directory.sync_all()?;
    Ok(record)
}

pub(crate) fn open_record(path: &Path) -> Result<Option<File>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(io::Error::new(
                error.kind(),
                format!("cannot open private Director record: {error}"),
            )
            .into());
        }
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != effective_uid()
        || metadata.nlink() != 1
        || metadata.mode() & 0o7777 != 0o600
    {
        return Err("Director record requires a private, singly linked file with mode 0600".into());
    }
    Ok(Some(file))
}

fn read_record(path: &Path, directory: &Metadata) -> Result<Option<Director>> {
    let Some(file) = open_record(path)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err("Director identity record exceeds its size limit".into());
    }
    let record: Director =
        serde_json::from_slice(&bytes).map_err(|_| "malformed Director identity record")?;
    if record.schema != SCHEMA
        || record.owner_uid != directory.uid()
        || (record.device, record.inode) != (directory.dev(), directory.ino())
        || record.fingerprint != record.fingerprint()
    {
        return Err(
            "Director identity does not match the local account, state directory, or fingerprint"
                .into(),
        );
    }
    Ok(Some(record))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn verified_state_lease_blocks_exclusive_writers_and_detects_replacement() -> Result<()> {
        let test = tempfile::tempdir()?;
        let state = test.path().join("state");
        let (_, record) = load(&state, true)?;
        let lease = VerifiedStateLease::acquire(&state, false)?;
        assert_eq!(lease.identity, record.id);
        let writer = File::open(&state)?;
        // SAFETY: the candidate descriptor is open and independent of the lease.
        assert_eq!(
            unsafe { libc::flock(writer.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            -1
        );
        assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
        fs::rename(&state, test.path().join("replaced"))?;
        load(&state, true)?;
        assert!(lease.require_current().is_err());
        Ok(())
    }

    #[test]
    fn existing_identity_survives_reinitialization_and_detects_changed_bytes() -> Result<()> {
        let test = tempfile::tempdir()?;
        let state = test.path().join("state");
        let (_, first) = load(&state, true)?;
        assert_eq!(load(&state, false)?.1, first);
        assert_eq!(load(&state, true)?.1, first);
        let mut changed = first;
        changed.id[0] ^= 1;
        fs::write(state.join(RECORD), serde_json::to_vec(&changed)?)?;
        assert!(load(&state, true).is_err());
        Ok(())
    }

    #[test]
    fn recovers_private_pending_file_but_rejects_links_and_foreign_state() -> Result<()> {
        let test = tempfile::tempdir()?;
        let state = test.path().join("state");
        fs::DirBuilder::new().mode(0o700).create(&state)?;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(state.join(PENDING))?
            .write_all(b"partial")?;
        load(&state, true)?;
        let copied = test.path().join("copied");
        fs::DirBuilder::new().mode(0o700).create(&copied)?;
        fs::copy(state.join(RECORD), copied.join(RECORD))?;
        assert!(load(&copied, false).is_err());
        fs::remove_file(copied.join(RECORD))?;
        symlink(state.join(RECORD), copied.join(RECORD))?;
        assert!(load(&copied, true).is_err());
        let alias = test.path().join("alias");
        symlink(&state, &alias)?;
        assert!(load(&alias, false).is_err());
        Ok(())
    }
}
