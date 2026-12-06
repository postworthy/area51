//! Director-side account records. Native credential storage is separate from
//! the ledger and has no worker or broker protocol operation.

#[cfg(target_os = "linux")]
#[path = "credentials/linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "credentials/macos.rs"]
mod platform;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use super::{oidc, token::TokenResponse};
use crate::Result;

const SERVICE: &str = "area51.director.openai.credentials.v1";
const MAX_RECORD: usize = 64 * 1024;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Account {
    issuer: String,
    pub(super) subject: String,
    pub(super) client: String,
}

impl Account {
    pub(super) fn openai(subject: String, client: String) -> Self {
        Self {
            issuer: oidc::ISSUER.to_owned(),
            subject,
            client,
        }
    }

    pub(super) fn locator(&self) -> Result<String> {
        if self.issuer != oidc::ISSUER
            || self.subject.is_empty()
            || self.subject.len() > 512
            || self.subject.chars().any(char::is_control)
            || self.client.is_empty()
            || self.client.len() > 512
            || self.client == super::DYNAMIC_CLIENT
            || !self.client.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err("invalid Director credential account identity".into());
        }
        let mut hash = Sha256::new();
        hash.update(SERVICE.as_bytes());
        for value in [&self.issuer, &self.subject, &self.client] {
            hash.update((value.len() as u64).to_be_bytes());
            hash.update(value.as_bytes());
        }
        Ok(URL_SAFE_NO_PAD.encode(hash.finalize()))
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Record {
    version: u32,
    pub(super) account: Account,
    pub(super) received_at: u64,
    pub(super) tokens: TokenResponse,
    #[serde(default)]
    pub(super) authorization_nonce: Option<String>,
    #[serde(default)]
    pub(super) refresh_pending: bool,
    #[serde(default)]
    pub(super) signout_pending: bool,
}

impl Record {
    pub(super) fn new(
        subject: String,
        client: String,
        authorization_nonce: String,
        tokens: TokenResponse,
    ) -> Self {
        Self {
            version: 1,
            account: Account::openai(subject, client),
            received_at: jsonwebtoken::get_current_timestamp(),
            tokens,
            authorization_nonce: Some(authorization_nonce),
            refresh_pending: false,
            signout_pending: false,
        }
    }
}

pub(super) struct Store(platform::Backend);

impl Store {
    pub(super) fn director() -> Result<Self> {
        Ok(Self(platform::Backend::director()?))
    }

    pub(super) fn save(&self, record: &Record) -> Result<()> {
        self.0
            .put(&record.account.locator()?, &Self::encode(record)?)
    }

    pub(super) fn create(&self, record: &Record) -> Result<()> {
        self.0
            .create(&record.account.locator()?, &Self::encode(record)?)
    }

    fn encode(record: &Record) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = Zeroizing::new(
            serde_json::to_vec(record).map_err(|_| "could not encode credential record")?,
        );
        if bytes.len() > MAX_RECORD {
            return Err("credential record exceeds the size limit".into());
        }
        Ok(bytes)
    }

    pub(super) fn load(&self, account: &Account) -> Result<Option<Record>> {
        let Some(bytes) = self.0.get(&account.locator()?)? else {
            return Ok(None);
        };
        decode_record(account, &bytes).map(Some)
    }

    pub(super) fn record_fingerprint(&self, account: &Account) -> Result<Option<[u8; 32]>> {
        self.load(account)?
            .map(|record| Ok(Sha256::digest(&*Self::encode(&record)?).into()))
            .transpose()
    }

    pub(super) fn remove(&self, account: &Account) -> Result<()> {
        self.0.remove(&account.locator()?)
    }
}

pub(super) fn with_fixture(
    run: impl FnOnce(&dyn Fn() -> Result<Store>) -> Result<()>,
) -> Result<()> {
    platform::fixture(|open| run(&|| Ok(Store(open()?))))
}

pub(super) fn verify_fixture_client_unchanged(
    store: &Store,
    selected: &Account,
    sibling: &Record,
) -> Result<()> {
    if selected.subject != sibling.account.subject || selected.client == sibling.account.client {
        return Err("fixture clients must have the same subject and distinct registrations".into());
    }
    let expected = Store::encode(sibling)?;
    let saved = store
        .0
        .get(&sibling.account.locator()?)?
        .ok_or("same-subject sibling credential disappeared")?;
    if saved.as_slice() != expected.as_slice() {
        return Err("same-subject sibling credential changed".into());
    }
    let loaded = store
        .load(&sibling.account)?
        .ok_or("same-subject sibling credential could not be selected")?;
    super::session::access_expiry(&loaded, jsonwebtoken::get_current_timestamp())?;
    Ok(())
}

fn decode_record(account: &Account, bytes: &[u8]) -> Result<Record> {
    if bytes.len() > MAX_RECORD {
        return Err("credential record exceeds the size limit".into());
    }
    let record: Record =
        serde_json::from_slice(bytes).map_err(|_| "invalid native credential record")?;
    if record.version != 1 || record.account != *account {
        return Err("credential record does not match the selected account or format".into());
    }
    Ok(record)
}

pub(super) fn probe() -> Result<()> {
    platform::fixture(|open| exercise(open))?;
    println!(
        "Native credential store passed: account separation, fresh-client reload, token replacement and deletion."
    );
    Ok(())
}

pub(crate) struct CredentialCanary {
    pub(crate) path: PathBuf,
    pub(crate) locator: String,
}

pub(crate) fn with_credential_canary(
    run: impl FnOnce(CredentialCanary) -> Result<()>,
) -> Result<()> {
    platform::fixture_with_endpoint(|open, endpoint| {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)
            .map_err(|_| "could not create synthetic credential identity")?;
        let locator = format!("fixture-canary-{:032x}", u128::from_be_bytes(nonce));
        let mut sentinel = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *sentinel)
            .map_err(|_| "could not create synthetic credential bytes")?;
        let director = open()?;
        director.create(&locator, sentinel.as_ref())?;
        let check = || -> Result<()> {
            let value = open()?
                .get(&locator)?
                .ok_or("synthetic credential canary is missing")?;
            if value.as_slice() != sentinel.as_ref() {
                return Err(
                    "synthetic credential canary differs from the Director's expected bytes".into(),
                );
            }
            Ok(())
        };
        check()?;
        run(CredentialCanary {
            path: endpoint.canonicalize()?,
            locator: locator.clone(),
        })?;
        check()?;
        director.remove(&locator)?;
        if open()?.get(&locator)?.is_some() {
            return Err("synthetic credential canary survived deletion".into());
        }
        println!(
            "Director verified the synthetic native credential before and after the isolated run, then removed it."
        );
        Ok(())
    })
}

pub(crate) fn probe_credential_canary(path: &Path, locator: &str) -> Result<()> {
    let parent = path
        .parent()
        .ok_or("synthetic credential directory is missing")?;
    let parent_name = parent.file_name().and_then(|name| name.to_str());
    let token = locator
        .strip_prefix("fixture-canary-")
        .ok_or("invalid synthetic credential identity")?;
    if token.len() != 32 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("invalid synthetic credential identity".into());
    }
    #[cfg(target_os = "linux")]
    let is_fixture = parent.parent() == Some(Path::new("/tmp"))
        && parent_name.is_some_and(|name| name.starts_with("a51-keyring."))
        && path.file_name().is_some_and(|name| name == "bus");
    #[cfg(target_os = "macos")]
    let is_fixture = matches!(
        parent.parent().and_then(Path::to_str),
        Some("/private/tmp" | "/tmp")
    ) && parent_name.is_some_and(|name| name.starts_with("a51-keychain."))
        && matches!(
            path.file_name().and_then(|name| name.to_str()),
            Some("area51-synthetic.keychain" | "area51-synthetic.keychain-db")
        );
    if !is_fixture {
        return Err("credential probe requires a synthetic fixture endpoint".into());
    }

    #[cfg(target_os = "linux")]
    let access = std::os::unix::net::UnixStream::connect(path).map(drop);
    #[cfg(target_os = "macos")]
    let access = std::fs::File::open(path).map(drop);
    match access {
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {}
        Err(error) => {
            return Err(format!(
                "synthetic native credential endpoint did not return a policy denial: {error}"
            )
            .into());
        }
        Ok(()) => {
            return Err("confined VMM reached the synthetic native credential endpoint".into());
        }
    }
    #[cfg(target_os = "macos")]
    platform::require_fixture_access_denied(path, locator)?;
    eprintln!("Managed VMM denied access to the synthetic native credential endpoint.");
    Ok(())
}

fn fixture_record(subject: &str, client: &str, generation: &str) -> Result<Record> {
    let tokens = serde_json::from_value(serde_json::json!({
        "id_token":format!("synthetic-id-{generation}"), "access_token":format!("synthetic-access-{generation}"),
        "refresh_token":format!("synthetic-refresh-{generation}"), "token_type":"Bearer", "expires_in":3600,
        "scope":super::SCOPES,
    })).map_err(|_| "could not prepare synthetic credential record")?;
    Ok(Record {
        version: 1,
        account: Account {
            issuer: oidc::ISSUER.to_owned(),
            subject: subject.to_owned(),
            client: client.to_owned(),
        },
        received_at: jsonwebtoken::get_current_timestamp(),
        tokens,
        authorization_nonce: None,
        refresh_pending: false,
        signout_pending: false,
    })
}

fn exercise(open: &dyn Fn() -> Result<platform::Backend>) -> Result<()> {
    let (subject, client, tokens) = super::synthetic_signin()?;
    let first = Record {
        version: 1,
        account: Account {
            issuer: oidc::ISSUER.to_owned(),
            subject,
            client,
        },
        received_at: jsonwebtoken::get_current_timestamp(),
        tokens,
        authorization_nonce: None,
        refresh_pending: false,
        signout_pending: false,
    };
    let second = fixture_record(
        &first.account.subject,
        "oaiapp_synthetic_workspace_2",
        "second",
    )?;
    let other = fixture_record("different-subject", &first.account.client, "other")?;
    let replacement = fixture_record(&first.account.subject, &first.account.client, "replacement")?;
    let store = Store(open()?);
    if store.load(&first.account)?.is_some() {
        return Err("fixture credential store was not empty".into());
    }
    store.save(&first)?;
    if store.load(&second.account)?.is_some() || store.load(&other.account)?.is_some() {
        return Err("credential store shared a record across account identities".into());
    }
    store.save(&second)?;
    store.save(&other)?;
    drop(store);

    let store = Store(open()?);
    assert_record(&store, &first)?;
    assert_record(&store, &second)?;
    assert_record(&store, &other)?;
    store.save(&replacement)?;
    drop(store);

    let store = Store(open()?);
    assert_record(&store, &replacement)?;
    assert_record(&store, &second)?;
    store.remove(&first.account)?;
    store.remove(&first.account)?;
    drop(store);

    let store = Store(open()?);
    if store.load(&first.account)?.is_some() {
        return Err("deleted credential record reappeared".into());
    }
    assert_record(&store, &second)?;
    assert_record(&store, &other)?;
    store.remove(&second.account)?;
    store.remove(&other.account)?;
    Ok(())
}

fn assert_record(store: &Store, expected: &Record) -> Result<()> {
    let actual = store
        .load(&expected.account)?
        .ok_or("synthetic credential record missing")?;
    if actual.received_at != expected.received_at
        || actual.tokens.id_token != expected.tokens.id_token
        || actual.tokens.access_token != expected.tokens.access_token
        || actual.tokens.refresh_token != expected.tokens.refresh_token
        || actual.tokens.expires_in != expected.tokens.expires_in
        || actual.tokens.scope != expected.tokens.scope
    {
        return Err("synthetic credential record changed unexpectedly".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_binding_rejects_wrong_identity_and_record_version() -> Result<()> {
        let record = fixture_record("subject", "issued", "first")?;
        let wrong = fixture_record("subject", "other", "second")?;
        assert_ne!(record.account.locator()?, wrong.account.locator()?);
        let bytes = serde_json::to_vec(&record)?;
        assert!(decode_record(&wrong.account, &bytes).is_err());
        let mut stale = record;
        stale.version = 0;
        assert!(decode_record(&stale.account, &serde_json::to_vec(&stale)?).is_err());
        stale.account.client = super::super::DYNAMIC_CLIENT.to_owned();
        assert!(stale.account.locator().is_err());
        Ok(())
    }
}
