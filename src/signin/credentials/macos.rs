use std::{fs, os::unix::fs::PermissionsExt, process::Command};

use security_framework::os::macos::{
    keychain::{CreateOptions, SecKeychain},
    keychain_item::SecKeychainItem,
    passwords::SecKeychainItemPassword,
};
use zeroize::Zeroizing;

use super::SERVICE;
use crate::Result;

// Security.framework errSecItemNotFound. Other errors retain their denial.
const ITEM_NOT_FOUND: i32 = -25300;
const AUTH_FAILED: i32 = -25293;
const NO_SUCH_KEYCHAIN: i32 = -25294;
const INVALID_KEYCHAIN: i32 = -25295;
const INTERACTION_NOT_ALLOWED: i32 = -25308;

pub(super) struct Backend(SecKeychain);

impl Backend {
    pub(in crate::signin) fn director() -> Result<Self> {
        let keychain =
            SecKeychain::default().map_err(|_| "Director default keychain unavailable")?;
        Ok(Self(keychain))
    }

    pub(super) fn create(&self, locator: &str, bytes: &[u8]) -> Result<()> {
        self.0
            .add_generic_password(SERVICE, locator, bytes)
            .map_err(|_| "could not create Director keychain item".into())
    }
    fn find(&self, locator: &str) -> Result<Option<(SecKeychainItemPassword, SecKeychainItem)>> {
        match self.0.find_generic_password(SERVICE, locator) {
            Ok(item) => Ok(Some(item)),
            Err(error) if error.code() == ITEM_NOT_FOUND => Ok(None),
            Err(_) => Err("could not find Director keychain item".into()),
        }
    }

    pub(super) fn put(&self, locator: &str, bytes: &[u8]) -> Result<()> {
        if let Some((_, mut item)) = self.find(locator)? {
            item.set_password(bytes)
                .map_err(|_| "could not replace Director keychain item")?;
        } else {
            self.0
                .add_generic_password(SERVICE, locator, bytes)
                .map_err(|_| "could not create Director keychain item")?;
        }
        Ok(())
    }

    pub(super) fn get(&self, locator: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self
            .find(locator)?
            .map(|(password, _)| Zeroizing::new(password.to_vec())))
    }

    pub(super) fn remove(&self, locator: &str) -> Result<()> {
        if let Some((_, item)) = self.find(locator)? {
            item.delete();
            // The crate's legacy deletion wrapper discards the OSStatus.
            if self.find(locator)?.is_some() {
                return Err("could not remove Director keychain item".into());
            }
        }
        Ok(())
    }
}

pub(super) fn fixture(run: impl FnOnce(&dyn Fn() -> Result<Backend>) -> Result<()>) -> Result<()> {
    fixture_with_endpoint(|open, _| run(open))
}

pub(super) fn fixture_with_endpoint(
    run: impl FnOnce(&dyn Fn() -> Result<Backend>, &std::path::Path) -> Result<()>,
) -> Result<()> {
    let directory = tempfile::Builder::new()
        .prefix("a51-keychain.")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let path = directory.path().join("area51-synthetic.keychain");
    let _no_prompt = SecKeychain::disable_user_interaction()
        .map_err(|_| "could not disable fixture keychain prompts")?;
    let password = Zeroizing::new(super::super::secret()?);
    let mut keychain = CreateOptions::new()
        .password(&password)
        .create(&path)
        .map_err(|_| "could not create a private fixture keychain")?;
    let event = (|| {
        keychain
            .unlock(Some(&password))
            .map_err(|_| "could not unlock the private fixture keychain")?;
        // File-based keychains may have a -db suffix on disk.
        let endpoint = if path.is_file() {
            path.clone()
        } else {
            directory.path().join("area51-synthetic.keychain-db")
        };
        if !endpoint.is_file() {
            return Err("private fixture keychain file was not created".into());
        }
        run(
            &|| {
                let mut keychain = SecKeychain::open(&endpoint)
                    .map_err(|_| "could not reopen private fixture keychain")?;
                keychain
                    .unlock(Some(&password))
                    .map_err(|_| "could not unlock the reopened fixture keychain")?;
                Ok(Backend(keychain))
            },
            &endpoint,
        )
    })();
    drop(keychain);
    // Remove this fixture through Security.framework's system command so any
    // native registration is cleaned up along with its temporary file.
    let cleanup = Command::new("/usr/bin/security")
        .arg("delete-keychain")
        .arg(&path)
        .output();
    event?;
    if !cleanup?.status.success() {
        return Err(
            "could not delete the private fixture Keychain through its native service".into(),
        );
    }
    Ok(())
}

pub(super) fn require_fixture_access_denied(path: &std::path::Path, locator: &str) -> Result<()> {
    let _no_prompt = SecKeychain::disable_user_interaction()
        .map_err(|_| "could not disable fixture keychain prompts")?;
    let keychain = match SecKeychain::open(path) {
        Ok(keychain) => keychain,
        Err(error)
            if matches!(
                error.code(),
                AUTH_FAILED | NO_SUCH_KEYCHAIN | INVALID_KEYCHAIN | INTERACTION_NOT_ALLOWED
            ) =>
        {
            eprintln!(
                "App Sandbox helper could not open the private synthetic Keychain via Security.framework (OSStatus {}).",
                error.code()
            );
            return Ok(());
        }
        Err(error) => {
            return Err(format!(
                "fixture Keychain open returned unexpected OSStatus {}",
                error.code()
            )
            .into());
        }
    };
    match keychain.find_generic_password(SERVICE, locator) {
        Err(error)
            if matches!(
                error.code(),
                AUTH_FAILED
                    | NO_SUCH_KEYCHAIN
                    | INVALID_KEYCHAIN
                    | INTERACTION_NOT_ALLOWED
                    | ITEM_NOT_FOUND
            ) =>
        {
            eprintln!(
                "App Sandbox helper did not retrieve the private synthetic Keychain item (OSStatus {}).",
                error.code()
            );
            Ok(())
        }
        Err(error) => Err(format!(
            "fixture Keychain lookup returned unexpected OSStatus {}",
            error.code()
        )
        .into()),
        Ok(_) => Err("confined VMM retrieved the synthetic Keychain item".into()),
    }
}
