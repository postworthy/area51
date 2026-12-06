//! Director sign-out. Native credential removal and remote acknowledgement are
//! separate outcomes. Profile routing metadata survives both.

use std::{io::Read, path::Path, thread, time::Duration};

use zeroize::Zeroizing;

use super::{
    credentials::{self, Account, Record, Store},
    encoded,
    enrollment::{self, Profiles, director_store_lock},
    oidc::RevocationClient,
};
use crate::Result;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    NoLocalCredentials,
    Confirmed,
    Unconfirmed,
    LocalOnly,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Attempt {
    Confirmed,
    Retryable,
    Unconfirmed,
}

impl RevocationClient {
    fn revoke(&self, record: &Record) -> bool {
        let form = Zeroizing::new(encoded(&[
            ("token", &record.tokens.refresh_token),
            ("token_type_hint", "refresh_token"),
            ("client_id", &record.account.client),
        ]));
        for delay in [100, 200] {
            match self.send_once(&form) {
                Attempt::Confirmed => return true,
                Attempt::Unconfirmed => return false,
                Attempt::Retryable => thread::sleep(Duration::from_millis(delay)),
            }
        }
        self.send_once(&form) == Attempt::Confirmed
    }

    fn send_once(&self, form: &str) -> Attempt {
        let Ok(mut response) = self
            .agent
            .post(&self.endpoint)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .send(form.as_bytes())
        else {
            return Attempt::Retryable;
        };
        let status = response.status();
        if status.is_server_error() {
            return Attempt::Retryable;
        }
        if status != 200 {
            return Attempt::Unconfirmed;
        }
        match response.body_mut().as_reader().read(&mut [0; 1]) {
            Ok(0) => Attempt::Confirmed,
            Ok(_) => Attempt::Unconfirmed,
            Err(_) => Attempt::Retryable,
        }
    }
}

pub(super) fn director(directory: &Path, name: &str, local_only: bool) -> Result<()> {
    let profiles = Profiles::open(directory)?;
    let _native_lock = director_store_lock()?;
    let account = profiles
        .account(name)?
        .ok_or("selected profile does not exist")?;
    let store = Store::director()?;
    let result = sign_out(&store, &account, local_only, |record| {
        RevocationClient::provider().is_ok_and(|client| client.revoke(record))
    })?;
    let message = match result {
        Outcome::NoLocalCredentials => {
            "no local credentials to revoke. Remote session status is unknown"
        }
        Outcome::Confirmed => "local credentials removed and OpenAI confirmed revocation",
        Outcome::Unconfirmed => {
            "local credentials removed. Remote revocation was not confirmed. Manage the connection in ChatGPT Settings"
        }
        Outcome::LocalOnly => "local credentials removed. Remote revocation was skipped",
    };
    println!("Director profile {name}: {message}.");
    Ok(())
}

fn sign_out(
    store: &Store,
    account: &Account,
    local_only: bool,
    revoke: impl FnOnce(&Record) -> bool,
) -> Result<Outcome> {
    let Some(mut record) = store.load(account)? else {
        return Ok(Outcome::NoLocalCredentials);
    };
    // Once sign-out begins, a crash must not return this generation to use.
    record.signout_pending = true;
    store.save(&record)?;
    let result = if local_only {
        Outcome::LocalOnly
    } else if revoke(&record) && !record.refresh_pending {
        Outcome::Confirmed
    } else {
        // After an ambiguous refresh, acknowledgement of the recorded token
        // cannot establish the status of a possibly newer server generation.
        Outcome::Unconfirmed
    };
    store.remove(account).map_err(
        |_| "local credential removal failed. The profile remains blocked pending sign-out",
    )?;
    if store.load(account)?.is_some() {
        return Err("local credential removal could not be verified".into());
    }
    Ok(result)
}

pub(super) fn probe() -> Result<()> {
    use super::tls_fixture::Reply;
    credentials::with_fixture(|open| {
        let temp = tempfile::Builder::new()
            .permissions(enrollment::private_permissions())
            .tempdir()?;
        let profiles = Profiles::open(temp.path())?;
        let store = open()?;
        let authenticate = |attempt, host: &str| {
            super::enrollment_fixture(attempt, host, "synthetic-subject", false)
        };
        enrollment::enroll(&profiles, &store, "fixture", false, authenticate)?;
        let account = profiles
            .account("fixture")?
            .ok_or("fixture selected profile missing")?;
        let other = super::enrollment_fixture(
            super::Authorization::start(None)?,
            "synthetic-host",
            "unrelated-subject",
            false,
        )?;
        store.create(&other)?;
        let sibling = super::sibling_client_fixture(
            super::Authorization::start(None)?,
            "synthetic-host",
            &account.subject,
        )?;
        store.create(&sibling)?;
        let cases = [
            (
                vec![Reply::unavailable(), Reply::json(Vec::new())],
                false,
                Outcome::Confirmed,
            ),
            (
                vec![
                    Reply::truncated(Vec::new()),
                    Reply::truncated(Vec::new()),
                    Reply::truncated(Vec::new()),
                ],
                false,
                Outcome::Unconfirmed,
            ),
            (
                vec![Reply::json(b"unexpected body".to_vec())],
                false,
                Outcome::Unconfirmed,
            ),
            (vec![Reply::json(Vec::new())], true, Outcome::Unconfirmed),
        ];
        for (replies, refresh_pending, expected) in cases {
            let store = open()?;
            let mut record = store
                .load(&account)?
                .ok_or("fixture credentials missing before sign-out")?;
            record.refresh_pending = refresh_pending;
            store.save(&record)?;
            run_fixture_revocation(&store, &record, replies, expected)?;
            assert_removed(open()?, &profiles, &account, &other, &sibling)?;
            enrollment::enroll(&profiles, &store, "fixture", true, authenticate)?;
        }
        let store = open()?;
        if sign_out(&store, &account, true, |_| {
            panic!("local-only sign-out attempted remote revocation")
        })? != Outcome::LocalOnly
        {
            return Err("local-only sign-out did not report its outcome".into());
        }
        assert_removed(open()?, &profiles, &account, &other, &sibling)?;
        if sign_out(&store, &account, false, |_| {
            panic!("no local credentials were available")
        })? != Outcome::NoLocalCredentials
        {
            return Err("repeated sign-out did not report missing local credentials".into());
        }
        credentials::verify_fixture_client_unchanged(&store, &account, &sibling)?;
        store.remove(&other.account)?;
        store.remove(&sibling.account)?;
        println!(
            "Same-subject sign-out isolation passed: selected client revoked or removed, sibling credential unchanged and current."
        );
        println!(
            "Director sign-out passed: confirmed revocation, bounded recovery, unconfirmed and local-only removal, exact profile retention."
        );
        Ok(())
    })
}

fn assert_removed(
    store: Store,
    profiles: &Profiles,
    account: &Account,
    other: &Record,
    sibling: &Record,
) -> Result<()> {
    if store.load(account)?.is_some()
        || profiles.account("fixture")?.as_ref() != Some(account)
        || store.load(&other.account)?.is_none_or(|saved| {
            saved.tokens.refresh_token != other.tokens.refresh_token || saved.signout_pending
        })
    {
        return Err(
            "sign-out did not preserve the exact profile binding and unrelated credentials".into(),
        );
    }
    credentials::verify_fixture_client_unchanged(&store, account, sibling)
}

fn run_fixture_revocation(
    store: &Store,
    record: &Record,
    replies: Vec<super::tls_fixture::Reply>,
    expected: Outcome,
) -> Result<()> {
    let token = record.tokens.refresh_token.clone();
    let client_id = record.account.client.clone();
    let discovery = serde_json::to_vec(&super::fixture_discovery())?;
    let count = replies.len();
    let mut replies = replies.into_iter();
    let (client, server) = super::tls_fixture::start_revocation(&discovery, count, move |form| {
        let fields = super::fields(form)?;
        let field = |name| fields.get(name).map(String::as_str);
        if fields.len() != 3
            || field("token") != Some(token.as_str())
            || field("client_id") != Some(client_id.as_str())
            || field("token_type_hint") != Some("refresh_token")
        {
            return Err("synthetic issuer received the wrong revocation form".into());
        }
        replies
            .next()
            .ok_or_else(|| "unexpected additional synthetic revocation".into())
    })?;
    let outcome = sign_out(store, &record.account, false, |selected| {
        store
            .load(&selected.account)
            .ok()
            .flatten()
            .is_some_and(|saved| saved.signout_pending)
            && client.revoke(selected)
    });
    server
        .join()
        .map_err(|_| "synthetic revocation server panicked")??;
    if outcome? != expected {
        return Err("synthetic revocation reported the wrong outcome".into());
    }
    Ok(())
}
