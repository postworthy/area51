//! Operator-selected OpenAI enrollment. Profile files contain account metadata
//! only. The verified token set goes directly to the native credential store.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use uuid::{Builder, Uuid, Variant, Version};

use super::{
    Authorization,
    credentials::{self, Account, Record, Store},
    oidc::HttpsClient,
};
use crate::Result;

pub(super) struct Profiles {
    root: PathBuf,
    _lock: File,
}

impl Profiles {
    pub(super) fn open(root: &Path) -> Result<Self> {
        let root = checked_profile_root(root)?;
        let lock = profile_lock(&root, true)?.ok_or("could not open the Director account lock")?;
        Ok(Self { root, _lock: lock })
    }

    pub(super) fn with_status_profile<T>(
        root: &Path,
        name: &str,
        read: impl FnOnce(Option<Account>) -> Result<T>,
    ) -> Result<T> {
        let root = checked_profile_root(root)?;
        let path = profile_path(&root, name)?;
        let Some(lock) = profile_lock(&root, false)? else {
            return match fs::symlink_metadata(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => read(None),
                Err(error) => Err(error.into()),
                Ok(_) => Err("selected account profile has no initialized lock".into()),
            };
        };
        let profiles = Self { root, _lock: lock };
        read(profiles.account(name)?)
    }

    pub(super) fn account(&self, name: &str) -> Result<Option<Account>> {
        read_private(&self.path(name)?, 4096)?
            .map(|bytes| {
                let account: Account =
                    serde_json::from_slice(&bytes).map_err(|_| "invalid saved Director profile")?;
                account.locator()?;
                Ok(account)
            })
            .transpose()
    }

    fn path(&self, name: &str) -> Result<PathBuf> {
        profile_path(&self.root, name)
    }

    fn host_id(&self) -> Result<String> {
        let path = self.root.join("host-id");
        if let Some(bytes) = read_private(&path, 128)? {
            let id =
                String::from_utf8(bytes).map_err(|_| "invalid saved OpenAI host identifier")?;
            if let Ok(uuid) = Uuid::parse_str(&id)
                && uuid.get_version() == Some(Version::Random)
                && uuid.get_variant() == Variant::RFC4122
                && id == uuid.urn().to_string()
            {
                return Ok(id);
            }
            // Earlier builds saved base64url randomness with an AREA51 prefix.
            // Map it once to the provider's canonical UUID format.
            let legacy = id
                .strip_prefix("area51-")
                .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
                .filter(|bytes| bytes.len() == 32)
                .ok_or("invalid saved OpenAI host identifier")?;
            let random = legacy[..16].try_into()?;
            let id = Builder::from_random_bytes(random)
                .into_uuid()
                .urn()
                .to_string();
            self.stage(id.as_bytes())?.persist(&path)?;
            File::open(&self.root)?.sync_all()?;
            return Ok(id);
        }
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|_| "could not generate OpenAI host identifier")?;
        let id = Builder::from_random_bytes(random)
            .into_uuid()
            .urn()
            .to_string();
        self.create(&path, id.as_bytes())?;
        Ok(id)
    }

    fn create(&self, path: &Path, bytes: &[u8]) -> Result<()> {
        self.stage(bytes)?.persist_noclobber(path)?;
        File::open(&self.root)?.sync_all()?;
        Ok(())
    }

    fn stage(&self, bytes: &[u8]) -> Result<tempfile::NamedTempFile> {
        let mut file = tempfile::NamedTempFile::new_in(&self.root)?;
        check_file(file.as_file())?;
        file.write_all(bytes)?;
        file.as_file().sync_all()?;
        Ok(file)
    }
}

fn checked_profile_root(root: &Path) -> Result<PathBuf> {
    let metadata = fs::symlink_metadata(root)?;
    if !metadata.is_dir() || !private_owner(&metadata) {
        return Err("account profiles require a private owner-only directory".into());
    }
    let root = root.canonicalize()?;
    let resolved = fs::symlink_metadata(&root)?;
    if (resolved.dev(), resolved.ino()) != (metadata.dev(), metadata.ino()) {
        return Err("account profile directory changed during validation".into());
    }
    let root_owner = fs::symlink_metadata("/")?.uid();
    // SAFETY: geteuid has no arguments or side effects.
    let uid = unsafe { libc::geteuid() };
    for parent in root.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(parent)?;
        if !metadata.is_dir()
            || (metadata.uid() != uid && metadata.uid() != root_owner)
            || (metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0)
        {
            return Err("account profile directory has an untrusted parent directory".into());
        }
    }
    Ok(root)
}

fn profile_path(root: &Path, name: &str) -> Result<PathBuf> {
    if name.is_empty()
        || name.len() > 48
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("profile name must use 1 to 48 letters, digits, hyphens or underscores".into());
    }
    Ok(root.join(format!("profile-{name}.json")))
}

fn profile_lock(root: &Path, write: bool) -> Result<Option<File>> {
    let lock = match OpenOptions::new()
        .read(true)
        .write(write)
        .create(write)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root.join("auth.lock"))
    {
        Ok(lock) => lock,
        Err(error) if !write && error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    check_file(&lock)?;
    let mode = if write { libc::LOCK_EX } else { libc::LOCK_SH };
    // SAFETY: the descriptor stays owned by Profiles until the operation ends.
    if unsafe { libc::flock(lock.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        return if error.kind() == io::ErrorKind::WouldBlock {
            Err(io::Error::new(
                error.kind(),
                "another Director account operation holds the profile directory lock",
            )
            .into())
        } else {
            Err(error.into())
        };
    }
    Ok(Some(lock))
}

fn private_owner(metadata: &fs::Metadata) -> bool {
    // SAFETY: geteuid has no arguments or side effects.
    let uid = unsafe { libc::geteuid() };
    metadata.uid() == uid && metadata.mode() & 0o077 == 0
}

fn check_file(file: &File) -> Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || !private_owner(&metadata) || metadata.nlink() != 1 {
        return Err("account profile metadata must be a private user-owned file".into());
    }
    Ok(())
}

fn read_private(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    check_file(&file)?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err("account profile metadata exceeds its size limit".into());
    }
    Ok(Some(bytes))
}

pub(super) fn enroll(
    profiles: &Profiles,
    store: &Store,
    name: &str,
    returning: bool,
    sign_in: impl FnOnce(Authorization, &str) -> Result<Record>,
) -> Result<()> {
    let (selected, host_id, mut attempt) = prepare_authorization(profiles, name, returning)?;
    request_plan_consent(&mut attempt, store, selected.as_ref())?;
    let record = sign_in(attempt, &host_id)?;
    save_authorization(profiles, store, name, selected, record)
}

fn prepare_authorization(
    profiles: &Profiles,
    name: &str,
    returning: bool,
) -> Result<(Option<Account>, String, Authorization)> {
    let selected = profiles.account(name)?;
    match (returning, &selected) {
        (false, Some(_)) => {
            return Err("profile already exists. Use reauthorize for this profile".into());
        }
        (true, None) => return Err("selected profile does not exist".into()),
        _ => {}
    }
    let host_id = profiles.host_id()?;
    let mut attempt =
        Authorization::start(selected.as_ref().map(|account| account.client.clone()))?;
    attempt.deadline = std::time::Instant::now() + Duration::from_secs(300);
    Ok((selected, host_id, attempt))
}

fn request_plan_consent(
    attempt: &mut Authorization,
    store: &Store,
    selected: Option<&Account>,
) -> Result<()> {
    if let Some(account) = selected {
        attempt.request_plan_consent = store
            .load(account)?
            .is_some_and(|record| !record.tokens.permits_plan_use());
    }
    Ok(())
}

fn save_authorization(
    profiles: &Profiles,
    store: &Store,
    name: &str,
    selected: Option<Account>,
    record: Record,
) -> Result<()> {
    let saved = if let Some(account) = selected {
        if record.account != account {
            return Err("verified identity does not match the selected profile".into());
        }
        store.save(&record)
    } else {
        if store.load(&record.account)?.is_some() {
            return Err("this account registration already exists in the Director store".into());
        }
        // Record the verified routing metadata first. If the native write fails,
        // explicit reauthorization can retry the same exact account binding.
        profiles.create(&profiles.path(name)?, &serde_json::to_vec(&record.account)?)?;
        store.create(&record)
    };
    saved.map_err(|_| "could not save native credentials. Reauthorize this profile when its store is available".into())
}

pub(super) fn director(directory: &Path, name: &str, returning: bool) -> Result<()> {
    let (selected, host_id, attempt, initial_credentials) = {
        let profiles = Profiles::open(directory)?;
        let (selected, host_id, mut attempt) = prepare_authorization(&profiles, name, returning)?;
        let initial_credentials = match &selected {
            Some(account) => {
                let _native_lock = director_store_lock()?;
                let store = Store::director()?;
                request_plan_consent(&mut attempt, &store, Some(account))?;
                store.record_fingerprint(account)?
            }
            None => None,
        };
        (selected, host_id, attempt, initial_credentials)
    };
    let record = browser_sign_in(attempt, &host_id)?;
    let profiles = Profiles::open(directory)?;
    let _native_lock = director_store_lock()?;
    let store = Store::director()?;
    verify_authorization_target(
        &profiles,
        &store,
        name,
        &selected,
        &host_id,
        initial_credentials,
    )?;
    let plan_enabled = record.tokens.permits_plan_use();
    save_authorization(&profiles, &store, name, selected, record)?;
    if !plan_enabled {
        println!("ChatGPT plan use is disabled. Reauthorize this profile to enable it.");
    }
    println!(
        "OpenAI account saved for Director profile {name}. Protected operation remains disabled."
    );
    Ok(())
}

fn verify_authorization_target(
    profiles: &Profiles,
    store: &Store,
    name: &str,
    selected: &Option<Account>,
    host_id: &str,
    initial_credentials: Option<[u8; 32]>,
) -> Result<()> {
    if profiles.account(name)?.as_ref() != selected.as_ref()
        || read_private(&profiles.root.join("host-id"), 128)?.as_deref() != Some(host_id.as_bytes())
    {
        return Err(
            "Director registration changed during browser authorization. Start again.".into(),
        );
    }
    if let Some(account) = selected
        && store.record_fingerprint(account)? != initial_credentials
    {
        return Err(
            "Director credentials changed during browser authorization. Start again.".into(),
        );
    }
    Ok(())
}

fn director_store_path() -> PathBuf {
    // SAFETY: geteuid has no arguments or side effects.
    let uid = unsafe { libc::geteuid() };
    PathBuf::from(format!("/tmp/area51-director-auth-{uid}"))
}

pub(super) fn director_store_read_lock() -> Result<Profiles> {
    const UNAVAILABLE: &str =
        "Console account status is unavailable while the local credential lock is absent.";
    let root = checked_profile_root(&director_store_path()).map_err(|error| {
        if error
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == io::ErrorKind::NotFound)
        {
            return UNAVAILABLE.into();
        }
        error
    })?;
    let lock = profile_lock(&root, false)?.ok_or(UNAVAILABLE)?;
    Ok(Profiles { root, _lock: lock })
}

pub(super) fn director_store_lock() -> Result<Profiles> {
    let path = director_store_path();
    match fs::DirBuilder::new().mode(0o700).create(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    Profiles::open(&path)
}

fn browser_sign_in(mut attempt: Authorization, host_id: &str) -> Result<Record> {
    let client = HttpsClient::provider();
    let keys = client.public_keys()?;
    let url = attempt.authorization_url(host_id);
    #[cfg(target_os = "macos")]
    let opener = "/usr/bin/open";
    #[cfg(target_os = "linux")]
    let opener = "xdg-open";
    let mut launcher = Command::new(opener)
        .arg(&url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "could not launch the system browser")?;
    thread::spawn(move || {
        let _ = launcher.wait();
    });
    println!(
        "Complete OpenAI authorization in the local browser. This attempt expires in five minutes."
    );
    let exchange = loop {
        match attempt.receive_callback() {
            Ok(exchange) => break exchange,
            Err(error) if attempt.consumed || std::time::Instant::now() >= attempt.deadline => {
                return Err(error);
            }
            Err(_) => continue,
        }
    };
    let issued_client = exchange.client.clone();
    let nonce = exchange.nonce.clone();
    let started_at = jsonwebtoken::get_current_timestamp();
    let (subject, tokens) = client.exchange_code(exchange, &keys)?;
    let mut record = Record::new(subject, issued_client, nonce, tokens);
    if record.received_at < started_at {
        return Err(
            "local clock moved backward during token exchange. Start authorization again".into(),
        );
    }
    record.received_at = started_at;
    Ok(record)
}

pub(super) fn probe() -> Result<()> {
    credentials::with_fixture(|open| {
        let temp = tempfile::Builder::new()
            .permissions(private_permissions())
            .tempdir()?;
        let profiles = Profiles::open(temp.path())?;
        let store = open()?;
        enroll(&profiles, &store, "fixture", false, |attempt, host| {
            super::enrollment_fixture(attempt, host, "synthetic-subject", false)
        })?;
        let bytes =
            read_private(&profiles.path("fixture")?, 4096)?.ok_or("fixture profile missing")?;
        let account: Account = serde_json::from_slice(&bytes)?;
        let before = store
            .load(&account)?
            .ok_or("fixture initial credentials missing")?;
        let first_host = profiles.host_id()?;
        drop(profiles);
        let profiles = Profiles::open(temp.path())?;
        let store = open()?;
        if profiles.host_id()? != first_host {
            return Err("stored authorization host identity changed".into());
        }
        let duplicate = enroll(&profiles, &store, "duplicate", false, |attempt, host| {
            super::enrollment_fixture(attempt, host, "synthetic-subject", false)
        });
        if duplicate
            .err()
            .ok_or("duplicate registration was accepted")?
            .to_string()
            != "this account registration already exists in the Director store"
            || read_private(&profiles.path("duplicate")?, 4096)?.is_some()
        {
            return Err("duplicate registration changed the saved profiles".into());
        }
        for (subject, wrong_client) in [
            ("different-verified-subject", false),
            ("synthetic-subject", true),
        ] {
            let result = enroll(&profiles, &store, "fixture", true, |attempt, host| {
                super::enrollment_fixture(attempt, host, subject, wrong_client)
            });
            let message = result
                .err()
                .ok_or("mismatched enrollment unexpectedly succeeded")?
                .to_string();
            let expected = if wrong_client {
                "OAuth client ID does not match its registration"
            } else {
                "verified identity does not match the selected profile"
            };
            if message != expected {
                return Err(message.into());
            }
            let after = store
                .load(&account)?
                .ok_or("denied enrollment lost stored credentials")?;
            if before.tokens.id_token != after.tokens.id_token
                || before.tokens.refresh_token != after.tokens.refresh_token
            {
                return Err("denied enrollment modified the selected credential set".into());
            }
        }
        let (selected, host_id, attempt) = prepare_authorization(&profiles, "fixture", true)?;
        let initial_credentials = store.record_fingerprint(&account)?;
        drop(profiles);
        Profiles::with_status_profile(temp.path(), "fixture", |read| {
            if read.as_ref() != Some(&account) {
                return Err(
                    "pending browser authorization changed the selected registration".into(),
                );
            }
            Ok(())
        })?;
        let record = super::enrollment_fixture(attempt, &host_id, "synthetic-subject", false)?;
        let profiles = Profiles::open(temp.path())?;
        verify_authorization_target(
            &profiles,
            &store,
            "fixture",
            &selected,
            &host_id,
            initial_credentials,
        )?;
        save_authorization(&profiles, &store, "fixture", selected, record)?;
        let after = store
            .load(&account)?
            .ok_or("fixture reauthorization credentials missing")?;
        if before.tokens.id_token == after.tokens.id_token
            || read_private(&profiles.path("fixture")?, 4096)?.as_deref() != Some(bytes.as_slice())
        {
            return Err("reauthorization did not replace the exact selected credential set".into());
        }
        let selected = Some(account.clone());
        let initial_credentials = store.record_fingerprint(&account)?;
        verify_authorization_target(
            &profiles,
            &store,
            "fixture",
            &selected,
            &first_host,
            initial_credentials,
        )?;
        store.remove(&account)?;
        if !verify_authorization_target(
            &profiles,
            &store,
            "fixture",
            &selected,
            &first_host,
            initial_credentials,
        )
        .is_err_and(|error| {
            error.to_string()
                == "Director credentials changed during browser authorization. Start again."
        }) || store.load(&account)?.is_some()
        {
            return Err("reauthorization from before sign-out kept its commit authority".into());
        }
        println!(
            "Director enrollment passed: registration, exact reauthorization, client and verified identity mismatch denied."
        );
        Ok(())
    })
}

pub(super) fn private_permissions() -> fs::Permissions {
    use std::os::unix::fs::PermissionsExt;
    fs::Permissions::from_mode(0o700)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_profile_never_creates_locks_and_serializes_with_writers() -> Result<()> {
        let directory = tempfile::Builder::new()
            .permissions(private_permissions())
            .tempdir()?;
        let path = directory.path();
        let lock = path.join("auth.lock");
        assert!(Profiles::with_status_profile(
            path,
            "selected",
            |account| Ok(account.is_none())
        )?);
        assert!(!lock.exists());

        let expected = Account::openai("synthetic-subject".into(), "synthetic-client".into());
        let selected = profile_path(path, "selected")?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&selected)?;
        file.write_all(&serde_json::to_vec(&expected)?)?;
        drop(file);
        assert!(Profiles::with_status_profile(path, "selected", |_| Ok(())).is_err());
        assert!(!lock.exists());

        let writer = Profiles::open(path)?;
        assert!(Profiles::with_status_profile(path, "selected", |_| Ok(())).is_err());
        drop(writer);
        Profiles::with_status_profile(path, "selected", |account| {
            assert!(account == Some(expected.clone()));
            assert!(Profiles::open(path).is_err());
            Profiles::with_status_profile(path, "selected", |again| {
                assert!(again == Some(expected));
                Ok(())
            })
        })?;

        fs::remove_file(&lock)?;
        std::os::unix::fs::symlink(&selected, &lock)?;
        assert!(Profiles::with_status_profile(path, "selected", |_| Ok(())).is_err());
        assert!(fs::symlink_metadata(lock)?.file_type().is_symlink());
        Ok(())
    }

    #[test]
    fn profile_directory_locks_matches_and_denies_links() -> Result<()> {
        let temp = tempfile::Builder::new()
            .permissions(private_permissions())
            .tempdir()?;
        let profiles = Profiles::open(temp.path())?;
        assert!(Profiles::open(temp.path()).is_err());
        let stable = profiles.host_id()?;
        assert!(stable.starts_with("urn:uuid:"));
        let uuid = Uuid::parse_str(&stable)?;
        assert_eq!(uuid.get_version(), Some(Version::Random));
        assert_eq!(uuid.get_variant(), Variant::RFC4122);
        assert!(profiles.path("../another").is_err());
        let target = profiles.path("example")?;
        profiles.create(&target, b"profile")?;
        assert!(profiles.create(&target, b"replacement").is_err());
        let link = profiles.path("symlink")?;
        std::os::unix::fs::symlink(&target, &link)?;
        assert!(read_private(&link, 4096).is_err());
        drop(profiles);
        assert_eq!(Profiles::open(temp.path())?.host_id()?, stable);
        assert_eq!(
            read_private(&target, 4096)?.as_deref(),
            Some(b"profile".as_slice())
        );
        Ok(())
    }

    #[test]
    fn legacy_host_identifier_is_migrated_once() -> Result<()> {
        let temp = tempfile::Builder::new()
            .permissions(private_permissions())
            .tempdir()?;
        let profiles = Profiles::open(temp.path())?;
        let path = temp.path().join("host-id");
        let legacy = format!("area51-{}", URL_SAFE_NO_PAD.encode([7; 32]));
        profiles.create(&path, legacy.as_bytes())?;
        let expected = "urn:uuid:07070707-0707-4707-8707-070707070707";
        assert_eq!(profiles.host_id()?, expected);
        assert_eq!(
            read_private(&path, 128)?.as_deref(),
            Some(expected.as_bytes())
        );
        assert_eq!(profiles.host_id()?, expected);
        Ok(())
    }
}
