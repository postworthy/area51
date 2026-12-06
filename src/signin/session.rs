//! Director-side status and rotation. Once a refresh may have reached the
//! provider, the saved generation cannot be used again until replaced.

use std::path::Path;

use super::{
    credentials::{self, Account, Record, Store},
    enrollment::{Profiles, director_store_lock, director_store_read_lock},
    oidc::{self, HttpsClient, ProviderKeys},
    token::RefreshResult,
};
use crate::Result;

const REFRESH_WINDOW: u64 = 60;
const REFRESH_LIFETIME: u64 = 30 * 24 * 60 * 60;

#[derive(Debug, PartialEq, Eq)]
enum State {
    Ready,
    RefreshDue,
    AccessExpired,
    Reauthorize,
}

fn state(record: &Record, now: u64) -> State {
    let Some(age) = now.checked_sub(record.received_at) else {
        return State::Reauthorize;
    };
    if record.refresh_pending
        || record.signout_pending
        || age >= REFRESH_LIFETIME
        || !(1..=3600).contains(&record.tokens.expires_in)
    {
        State::Reauthorize
    } else if age >= record.tokens.expires_in {
        State::AccessExpired
    } else if record.tokens.expires_in - age <= REFRESH_WINDOW {
        State::RefreshDue
    } else {
        State::Ready
    }
}

pub(super) fn access_expiry(record: &Record, now: u64) -> Result<u64> {
    if !matches!(state(record, now), State::Ready | State::RefreshDue) {
        return Err("selected account has no current inference credentials".into());
    }
    if !record.tokens.permits_plan_use() {
        return Err("ChatGPT plan use is disabled for the selected Director profile".into());
    }
    record
        .received_at
        .checked_add(record.tokens.expires_in)
        .ok_or_else(|| "access token expiry overflow".into())
}

fn status_label(state: State) -> &'static str {
    match state {
        State::Ready => "access token current",
        State::RefreshDue => "access token current, refresh due",
        State::AccessExpired => "access token expired, refresh available",
        State::Reauthorize => "reauthorization required",
    }
}

pub(super) fn status_projection(name: &str, record: Option<&Record>, now: u64) -> String {
    let label = record
        .map(|record| {
            let state = state(record, now);
            if state != State::Reauthorize && !record.tokens.permits_plan_use() {
                "ChatGPT plan use disabled. Reauthorize to enable it"
            } else {
                status_label(state)
            }
        })
        .unwrap_or("reauthorization required");
    format!("Director profile {name}: {label}.")
}

pub(super) fn status(directory: &Path, name: &str) -> Result<String> {
    let profiles = Profiles::open(directory)?;
    let Some(account) = profiles.account(name)? else {
        return Ok(format!("Director profile {name}: enrollment required."));
    };
    let _native_lock = director_store_lock()?;
    selected_status(&account, name)
}

pub(super) fn status_read_only(directory: &Path, name: &str) -> Result<String> {
    Profiles::with_status_profile(directory, name, |account| {
        let Some(account) = account else {
            return Ok(format!("Director profile {name}: enrollment required."));
        };
        let _native_lock = director_store_read_lock()?;
        #[cfg(target_os = "macos")]
        let _no_prompt =
            security_framework::os::macos::keychain::SecKeychain::disable_user_interaction()
                .map_err(|_| "could not disable status lookup Keychain prompts")?;
        selected_status(&account, name)
    })
}

fn selected_status(account: &Account, name: &str) -> Result<String> {
    let record = Store::director()?.load(account)?;
    Ok(status_projection(
        name,
        record.as_ref(),
        jsonwebtoken::get_current_timestamp(),
    ))
}

pub(super) fn director(directory: &Path, name: &str, refresh: bool) -> Result<()> {
    if !refresh {
        println!("{}", status(directory, name)?);
        return Ok(());
    }
    let profiles = Profiles::open(directory)?;
    let account = profiles
        .account(name)?
        .ok_or("selected profile does not exist")?;
    let _native_lock = director_store_lock()?;
    let store = Store::director()?;
    let rotated = rotate(
        &store,
        &account,
        jsonwebtoken::get_current_timestamp,
        || {
            let client = HttpsClient::provider();
            let keys = client.public_keys()?;
            Ok((client, keys))
        },
    )?;
    let label = if rotated {
        "tokens refreshed"
    } else {
        "access token current"
    };
    println!("Director profile {name}: {label}.");
    Ok(())
}

fn rotate(
    store: &Store,
    account: &Account,
    clock: impl Fn() -> u64,
    prepare: impl FnOnce() -> Result<(HttpsClient, ProviderKeys)>,
) -> Result<bool> {
    let now = clock();
    let mut selected = store
        .load(account)?
        .ok_or("selected profile has no credentials. Reauthorize it first")?;
    match state(&selected, now) {
        State::Ready => return Ok(false),
        State::Reauthorize => return Err("selected registration requires reauthorization".into()),
        State::RefreshDue | State::AccessExpired => {}
    }
    let (client, keys) = prepare()?;
    let started_at = clock();
    require_refresh_time(&selected, now, started_at)?;
    selected.refresh_pending = true;
    store.save(&selected)?;
    require_refresh_time(&selected, started_at, clock())?;
    // Retain the durable pending flag after any failed or ambiguous reply.
    // A rotating refresh token may already have been consumed remotely.
    let tokens = client
        .refresh(&selected, &keys)
        .map_err(|error| format!("{error}. Reauthorize this profile before further use"))?;
    selected.tokens = match tokens {
        RefreshResult::Rotated(tokens) => tokens,
        RefreshResult::Unusable => {
            store.remove(account).map_err(
                |_| "refresh token is unusable and local removal failed. Reauthorize this profile",
            )?;
            return Err("refresh token is unusable. Reauthorize this profile".into());
        }
    };
    if clock() < started_at {
        return Err(
            "local clock moved backward during token refresh. Reauthorize this profile".into(),
        );
    }
    // Bound the returned lifetime from before dispatch. Request and validation
    // latency can use part of the token's lifetime.
    selected.received_at = started_at;
    selected.refresh_pending = false;
    store.save(&selected).map_err(
        |_| "could not commit rotated tokens. Reauthorize this profile before further use",
    )?;
    Ok(true)
}

fn require_refresh_time(record: &Record, previous: u64, now: u64) -> Result<()> {
    if now < previous
        || now
            .checked_sub(record.received_at)
            .is_none_or(|age| age >= REFRESH_LIFETIME)
    {
        return Err("selected registration requires reauthorization".into());
    }
    Ok(())
}

pub(super) fn probe() -> Result<()> {
    credentials::with_fixture(|open| {
        let store = open()?;
        let mut record = super::enrollment_fixture(
            super::Authorization::start(None)?,
            "synthetic-host",
            "synthetic-subject",
            false,
        )?;
        let account = record.account.clone();
        let now = record.received_at;
        store.create(&record)?;
        let sibling = super::sibling_client_fixture(
            super::Authorization::start(None)?,
            "synthetic-host",
            &account.subject,
        )?;
        store.create(&sibling)?;
        if rotate(&store, &account, || now, no_request)? {
            return Err("current fixture credentials rotated unnecessarily".into());
        }
        record.received_at = now.checked_sub(3600).ok_or("fixture clock unavailable")?;
        store.save(&record)?;
        if state(&record, now) != State::AccessExpired {
            return Err("fixture access token was not classified as expired".into());
        }
        let before_send = rotate(
            &store,
            &account,
            || now,
            || Err("synthetic JWKS unavailable".into()),
        );
        if before_send
            .err()
            .is_none_or(|error| error.to_string() != "synthetic JWKS unavailable")
            || store
                .load(&account)?
                .is_none_or(|record| record.refresh_pending)
        {
            return Err("failed refresh preflight changed the selected generation".into());
        }
        run_fixture_refresh(
            &store,
            &record,
            "synthetic-refresh-2",
            Outcome::Complete,
            now,
        )?;
        let store = open()?;
        credentials::verify_fixture_client_unchanged(&store, &account, &sibling)?;
        let mut rotated = store.load(&account)?.ok_or("rotation did not persist")?;
        if rotated.tokens.refresh_token.as_str() != "synthetic-refresh-2"
            || rotated.received_at != now
            || state(&rotated, jsonwebtoken::get_current_timestamp()) != State::Ready
        {
            return Err("rotation did not replace the selected token generation".into());
        }
        rotated.received_at = record.received_at;
        store.save(&rotated)?;
        for outcome in [
            Outcome::Truncated,
            Outcome::WrongSignature,
            Outcome::WrongAudience(&sibling.account.client),
        ] {
            run_fixture_refresh(&store, &rotated, "synthetic-refresh-3", outcome, now)?;
            let fresh_store = open()?;
            verify_fixture_refresh_pending(&fresh_store, &rotated, now)?;
            credentials::verify_fixture_client_unchanged(&fresh_store, &account, &sibling)?;
            rotated = super::enrollment_fixture(
                super::Authorization::start(Some(account.client.clone()))?,
                "synthetic-host",
                &account.subject,
                false,
            )?;
            if rotated.account != account {
                return Err("synthetic reauthorization changed the registration".into());
            }
            fresh_store.save(&rotated)?;
            if fresh_store.load(&account)?.is_none_or(|record| {
                state(&record, jsonwebtoken::get_current_timestamp()) != State::Ready
            }) {
                return Err("verified reauthorization did not clear the no-replay state".into());
            }
            rotated.received_at = record.received_at;
            fresh_store.save(&rotated)?;
        }
        run_fixture_refresh(&store, &rotated, "unused", Outcome::Unusable, now)?;
        let store = open()?;
        if store.load(&account)?.is_some() {
            return Err("unusable refresh credentials remained in the native store".into());
        }
        credentials::verify_fixture_client_unchanged(&store, &account, &sibling)?;
        store.remove(&sibling.account)?;
        println!(
            "Refresh identity denial passed: forged signatures and sibling audiences left the prior generation blocked without replay."
        );
        println!(
            "Same-subject refresh isolation passed: selected client rotated or removed, sibling credential unchanged and current."
        );
        println!(
            "Director refresh passed: expiry, atomic rotation, interrupted-response replay denial and unusable credential removal."
        );
        Ok(())
    })
}

fn verify_fixture_refresh_pending(store: &Store, prior: &Record, now: u64) -> Result<()> {
    let pending = store
        .load(&prior.account)?
        .ok_or("refresh pending record missing")?;
    if !pending.refresh_pending
        || pending.received_at != prior.received_at
        || pending.tokens.id_token != prior.tokens.id_token
        || pending.tokens.access_token != prior.tokens.access_token
        || pending.tokens.refresh_token != prior.tokens.refresh_token
        || state(&pending, now) != State::Reauthorize
        || access_expiry(&pending, now).is_ok()
    {
        return Err("rejected refresh did not preserve the blocked credential generation".into());
    }
    let refused = rotate(store, &prior.account, || now, no_request)
        .err()
        .ok_or("rejected refresh was replayed")?;
    if refused.to_string() != "selected registration requires reauthorization" {
        return Err(refused);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn local_status_checks_expiry_boundaries_and_clock_rollback() -> Result<()> {
        let tokens = serde_json::from_value(
            json!({"id_token":"synthetic", "access_token":"synthetic-access",
            "refresh_token":"synthetic-refresh", "token_type":"Bearer", "expires_in":3600, "scope":super::super::SCOPES}),
        )?;
        let mut record = Record::new(
            "subject".to_owned(),
            "issued".to_owned(),
            "nonce".to_owned(),
            tokens,
        );
        let start = record.received_at;
        assert_eq!(
            status_projection("chosen", Some(&record), start),
            "Director profile chosen: access token current."
        );
        assert_eq!(
            status_projection("chosen", Some(&record), start + 3600),
            "Director profile chosen: access token expired, refresh available."
        );
        assert_eq!(state(&record, start - 1), State::Reauthorize);
        assert_eq!(state(&record, start + 3539), State::Ready);
        assert_eq!(state(&record, start + 3540), State::RefreshDue);
        assert_eq!(state(&record, start + 3599), State::RefreshDue);
        assert_eq!(state(&record, start + 3600), State::AccessExpired);
        assert_eq!(
            state(&record, start + REFRESH_LIFETIME - 1),
            State::AccessExpired
        );
        assert_eq!(state(&record, start + REFRESH_LIFETIME), State::Reauthorize);
        record.refresh_pending = true;
        assert_eq!(state(&record, start), State::Reauthorize);
        record.refresh_pending = false;
        record.signout_pending = true;
        assert_eq!(state(&record, start), State::Reauthorize);
        Ok(())
    }

    #[test]
    fn refresh_expiry_or_clock_rollback_during_preflight_withholds_dispatch() -> Result<()> {
        use std::{cell::Cell, net::TcpListener};

        credentials::with_fixture(|open| {
            let store = open()?;
            let tokens = serde_json::from_value(json!({
                "id_token":"synthetic", "access_token":"synthetic-access",
                "refresh_token":"synthetic-refresh", "token_type":"Bearer",
                "expires_in":3600, "scope":super::super::SCOPES,
            }))?;
            let mut record = Record::new("subject".into(), "issued".into(), "nonce".into(), tokens);
            record.received_at = 10_000;
            store.create(&record)?;
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
            listener.set_nonblocking(true)?;
            let port = listener.local_addr()?.port();
            let key = super::super::fixture_key()?;
            let now = record.received_at + REFRESH_LIFETIME - 1;
            let before = store.record_fingerprint(&record.account)?;
            for invalid_start in [now + 1, now - 1] {
                let clock = Cell::new(now);
                let result = rotate(
                    &store,
                    &record.account,
                    || clock.get(),
                    || {
                        clock.set(invalid_start);
                        let keys = ProviderKeys::parse(&serde_json::to_vec(
                            &json!({"keys":[super::super::fixture_jwk(&key)]}),
                        )?)?;
                        Ok((HttpsClient::fixture(port, &[]), keys))
                    },
                );
                assert!(
                    result.is_err_and(|error| error.to_string()
                        == "selected registration requires reauthorization")
                );
                assert_eq!(store.record_fingerprint(&record.account)?, before);
                assert!(
                    listener
                        .accept()
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::WouldBlock)
                );
            }
            Ok(())
        })
    }

    #[test]
    fn refreshed_identity_validates_an_optional_nonce() -> Result<()> {
        let key = super::super::fixture_key()?;
        let keys = ProviderKeys::parse(&serde_json::to_vec(
            &json!({"keys":[super::super::fixture_jwk(&key)]}),
        )?)?;
        let now = jsonwebtoken::get_current_timestamp();
        let mut claims =
            json!({"iss":oidc::ISSUER, "aud":"issued", "sub":"subject", "iat":now, "exp":now+60});
        let token = super::super::encode_fixture_token(&claims, &key)?;
        assert_eq!(
            keys.verify_refresh("issued", Some("nonce"), &token)?,
            "subject"
        );
        claims["nonce"] = json!("another");
        let token = super::super::encode_fixture_token(&claims, &key)?;
        assert!(
            keys.verify_refresh("issued", Some("nonce"), &token)
                .is_err()
        );
        assert!(keys.verify_refresh("issued", None, &token).is_err());
        Ok(())
    }
}

fn no_request() -> Result<(HttpsClient, ProviderKeys)> {
    Err("fixture unexpectedly attempted to prepare a refresh request".into())
}

#[derive(Clone, Copy)]
enum Outcome<'a> {
    Complete,
    Truncated,
    WrongSignature,
    WrongAudience(&'a str),
    Unusable,
}

fn run_fixture_refresh(
    store: &Store,
    record: &Record,
    next: &'static str,
    outcome: Outcome<'_>,
    now: u64,
) -> Result<()> {
    use serde_json::json;
    let key = super::fixture_key()?;
    let keys = ProviderKeys::parse(&serde_json::to_vec(
        &json!({"keys":[super::fixture_jwk(&key)]}),
    )?)?;
    let prior = record.tokens.refresh_token.clone();
    let client_id = record.account.client.clone();
    let issued_at = jsonwebtoken::get_current_timestamp();
    let audience = match outcome {
        Outcome::WrongAudience(client) => client,
        _ => &client_id,
    };
    let signing_key = match outcome {
        Outcome::WrongSignature => super::fixture_key()?,
        _ => key,
    };
    let signed = super::encode_fixture_token(
        &json!({"iss":oidc::ISSUER,"aud":audience,"sub":record.account.subject,"iat":issued_at,"exp":issued_at+60}),
        &signing_key,
    )?;
    let body = serde_json::to_vec(
        &json!({"id_token":signed,"token_type":"Bearer","expires_in":3600,"access_token":"synthetic-next-access","refresh_token":next}),
    )?;
    let reply = match outcome {
        Outcome::Complete | Outcome::WrongSignature | Outcome::WrongAudience(_) => {
            super::tls_fixture::Reply::json(body)
        }
        Outcome::Truncated => super::tls_fixture::Reply::truncated(body),
        Outcome::Unusable => super::tls_fixture::Reply::bad_request(
            br#"{"error":"invalid_grant","error_description":"synthetic-private-canary"}"#.to_vec(),
        ),
    };
    let (client, server) = super::tls_fixture::start(move |body| {
        let form = super::fields(body)?;
        let field = |name| form.get(name).map(String::as_str);
        if form.len() != 4
            || field("grant_type") != Some("refresh_token")
            || field("resource") != Some(super::RESOURCE)
            || field("client_id") != Some(&client_id)
            || field("refresh_token") != Some(prior.as_str())
        {
            return Err("synthetic refresh received the wrong grant or token generation".into());
        }
        Ok(reply)
    })?;
    let result = rotate(store, &record.account, || now, || Ok((client, keys)));
    server
        .join()
        .map_err(|_| "synthetic refresh server panicked")??;
    match (outcome, result) {
        (Outcome::Complete, Ok(true)) => Ok(()),
        (Outcome::Complete, Err(error)) => Err(error),
        (Outcome::Unusable, Err(error))
            if error.to_string() == "refresh token is unusable. Reauthorize this profile" =>
        {
            Ok(())
        }
        (Outcome::WrongSignature | Outcome::WrongAudience(_), Err(error))
            if error.to_string()
                == "ID token signature or claims failed verification. Reauthorize this profile before further use" =>
        {
            Ok(())
        }
        (Outcome::Truncated, Err(error))
            if error.to_string().contains("Reauthorize this profile") =>
        {
            Ok(())
        }
        _ => Err("synthetic refresh did not produce the expected outcome".into()),
    }
}
