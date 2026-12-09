//! Host-only OAuth qualification. The sign-in fixture performs no live requests.

mod credentials;
mod enrollment;
mod models;
mod oidc;
mod revocation;
mod session;
mod subscription;
mod tls_fixture;
pub(crate) use tls_fixture::no_dispatch_responses;
mod token;

use crate::responses::{SubscriptionCredential, SubscriptionRoute};
pub(crate) use models::{director as director_models, probe as models_probe};
pub(crate) use subscription::{
    FixtureMode as SubscriptionFixtureMode, prepare_local_native_responses, synthetic_responses,
};

pub(crate) use subscription::{
    MODEL as SUBSCRIPTION_FIXTURE_MODEL, director_live as live_subscription,
    director_review as inference_review,
};

use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    rand::SystemRandom,
    rsa::{KeyPair, KeySize, PublicKeyComponents},
    signature::{KeyPair as _, RSA_PKCS1_SHA256},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::Result;

const AUTHORIZE: &str = "https://auth.openai.com/api/accounts/authorize";
const RESOURCE: &str = "https://api.openai.com/v1";
const SCOPES: &str =
    "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct";
const CALLBACK: &str = "/auth/callback";
const DYNAMIC_CLIENT: &str = "dynamic_agent_client";
const FIXTURE_CLIENT: &str = "oaiapp_area51_synthetic";
const FIXTURE_KID: &str = "area51-ephemeral-test-key";
const MAX_HEADERS: usize = 8192;

struct Authorization {
    listener: TcpListener,
    host: String,
    redirect: String,
    state: String,
    nonce: String,
    verifier: Zeroizing<String>,
    existing_client: Option<String>,
    request_plan_consent: bool,
    deadline: Instant,
    consumed: bool,
}

struct CodeExchange {
    fields: Zeroizing<String>,
    client: String,
    nonce: String,
}

fn secret() -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| "OS randomness unavailable for sign-in")?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn encoded(fields: &[(&str, &str)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields.iter().copied())
        .finish()
}

fn fields(input: &str) -> Result<BTreeMap<String, String>> {
    let mut fields = BTreeMap::new();
    for (name, value) in form_urlencoded::parse(input.as_bytes()) {
        if fields
            .insert(name.into_owned(), value.into_owned())
            .is_some()
        {
            return Err("duplicate OAuth parameter".into());
        }
    }
    Ok(fields)
}

impl Authorization {
    fn start(existing_client: Option<String>) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let host = listener.local_addr()?.to_string();
        let redirect = format!("http://{host}{CALLBACK}");
        Ok(Self {
            listener,
            host,
            redirect,
            state: secret()?,
            nonce: secret()?,
            verifier: Zeroizing::new(secret()?),
            existing_client,
            request_plan_consent: false,
            deadline: Instant::now() + Duration::from_secs(30),
            consumed: false,
        })
    }

    fn authorization_url(&self, host_id: &str) -> String {
        let challenge = challenge(&self.verifier);
        let mut fields = vec![
            ("response_type", "code"),
            (
                "client_id",
                self.existing_client.as_deref().unwrap_or(DYNAMIC_CLIENT),
            ),
            ("ext_agent_host_id", host_id),
            ("redirect_uri", &self.redirect),
            ("scope", SCOPES),
            ("resource", RESOURCE),
            ("state", &self.state),
            ("nonce", &self.nonce),
            ("code_challenge_method", "S256"),
            ("code_challenge", &challenge),
        ];
        if self.existing_client.is_none() {
            fields.push(("agent_name_hint", "AREA51"));
        } else if self.request_plan_consent {
            fields.push(("prompt", "consent"));
        }
        format!("{AUTHORIZE}?{}", encoded(&fields))
    }

    fn receive_callback(&mut self) -> Result<CodeExchange> {
        let mut stream = loop {
            if Instant::now() >= self.deadline {
                return Err("OAuth callback deadline expired".into());
            }
            match self.listener.accept() {
                Ok((stream, peer)) if peer.ip().is_loopback() => break stream,
                Ok(_) => return Err("OAuth callback peer was not loopback".into()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(error) => return Err(error.into()),
            }
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        let result = read_callback(&mut stream, &self.host).and_then(|query| self.consume(&query));
        let status = if result.is_ok() {
            "200 OK"
        } else {
            "400 Bad Request"
        };
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        )?;
        result
    }

    fn consume(&mut self, query: &str) -> Result<CodeExchange> {
        if self.consumed || Instant::now() >= self.deadline {
            return Err("OAuth callback expired or already consumed".into());
        }
        let fields = fields(query)?;
        let state = fields.get("state").ok_or("OAuth state is absent")?;
        if !bool::from(state.as_bytes().ct_eq(self.state.as_bytes())) {
            return Err("OAuth state mismatch".into());
        }
        // A callback with matching state consumes the attempt, including a
        // denial or malformed result. No second code may be exchanged.
        self.consumed = true;
        if fields.contains_key("error") {
            return Err("OAuth authorization was declined or failed".into());
        }
        let code = fields
            .get("code")
            .filter(|value| !value.is_empty() && value.len() <= 2048)
            .ok_or("OAuth authorization code is absent or invalid")?;
        let issued = fields.get("client_id").map(String::as_str);
        let client = match (&self.existing_client, issued) {
            (Some(expected), None) => expected.as_str(),
            (Some(expected), Some(actual)) if expected == actual => actual,
            (None, Some(actual)) if actual != DYNAMIC_CLIENT && !actual.is_empty() => actual,
            _ => return Err("OAuth client ID does not match its registration".into()),
        };
        Ok(CodeExchange {
            fields: Zeroizing::new(encoded(&[
                ("grant_type", "authorization_code"),
                ("client_id", client),
                ("code", code),
                ("code_verifier", &self.verifier),
                ("redirect_uri", &self.redirect),
                ("resource", RESOURCE),
            ])),
            client: client.to_owned(),
            nonce: self.nonce.clone(),
        })
    }
}

fn read_callback(stream: &mut TcpStream, expected_host: &str) -> Result<String> {
    let mut buffer = [0; MAX_HEADERS];
    let mut used = 0;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if used == buffer.len() || Instant::now() >= deadline {
            return Err("OAuth callback header limit expired".into());
        }
        let count = stream.read(&mut buffer[used..])?;
        if count == 0 {
            return Err("incomplete OAuth callback request".into());
        }
        used += count;
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut request = httparse::Request::new(&mut headers);
        if request.parse(&buffer[..used])?.is_partial() {
            continue;
        }
        if request.method != Some("GET") || request.version != Some(1) {
            return Err("invalid OAuth callback method or version".into());
        }
        let mut hosts = request
            .headers
            .iter()
            .filter(|header| header.name.eq_ignore_ascii_case("host"));
        if hosts.next().map(|header| header.value) != Some(expected_host.as_bytes())
            || hosts.next().is_some()
        {
            return Err("OAuth callback host mismatch".into());
        }
        let (path, query) = request
            .path
            .and_then(|target| target.split_once('?'))
            .ok_or("OAuth callback query required")?;
        if path != CALLBACK {
            return Err("OAuth callback path mismatch".into());
        }
        return Ok(query.to_owned());
    }
}

fn fixture_callback(
    pending: &mut Authorization,
    parameters: &[(&str, &str)],
) -> Result<Result<CodeExchange>> {
    let url = format!("{}?{}", pending.redirect, encoded(parameters));
    let browser = thread::spawn(move || {
        let config = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(3)))
            .build();
        let agent: ureq::Agent = config.into();
        agent.get(url).call().map(|reply| reply.status().as_u16())
    });
    let callback = pending.receive_callback();
    let status = browser
        .join()
        .map_err(|_| "synthetic browser panicked")?
        .map_err(|_| "synthetic browser callback failed")?;
    if status != if callback.is_ok() { 200 } else { 400 } {
        return Err("synthetic browser observed an unexpected callback status".into());
    }
    Ok(callback)
}

fn fixture_token(
    request_body: &str,
    authorization: &BTreeMap<String, String>,
    key: &KeyPair,
) -> Result<Value> {
    fixture_token_for_subject(
        request_body,
        authorization,
        key,
        "synthetic-subject",
        FIXTURE_CLIENT,
    )
}

fn fixture_token_for_subject(
    request_body: &str,
    authorization: &BTreeMap<String, String>,
    key: &KeyPair,
    subject: &str,
    issued_client: &str,
) -> Result<Value> {
    let form = fields(request_body)?;
    let field = |name| form.get(name).map(String::as_str);
    if form.len() != 6
        || field("grant_type") != Some("authorization_code")
        || field("client_id") != Some(issued_client)
        || field("code") != Some("fixture-code")
        || field("redirect_uri") != authorization.get("redirect_uri").map(String::as_str)
        || field("resource") != Some(RESOURCE)
        || field("code_verifier").map(challenge).as_ref() != authorization.get("code_challenge")
    {
        return Err("synthetic identity provider rejected the code exchange".into());
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let claims = json!({
        "aud":issued_client, "iss":oidc::ISSUER, "sub":subject,
        "nonce":authorization["nonce"],
        "iat":now, "exp":now + 60
    });
    let token = encode_fixture_token(&claims, key)?;
    Ok(
        json!({"id_token":token, "scope":SCOPES, "token_type":"Bearer", "expires_in":3600,
        "access_token":"synthetic-access", "refresh_token":"synthetic-refresh"}),
    )
}

fn fixture_key() -> Result<KeyPair> {
    KeyPair::generate(KeySize::Rsa2048).map_err(|_| "synthetic RSA key generation failed".into())
}

fn fixture_jwk(key: &KeyPair) -> Value {
    let public: PublicKeyComponents<Vec<u8>> = key.public_key().into();
    json!({
        "kid":FIXTURE_KID, "kty":"RSA", "alg":"RS256", "use":"sig",
        "n":URL_SAFE_NO_PAD.encode(public.n), "e":URL_SAFE_NO_PAD.encode(public.e)
    })
}

fn fixture_discovery() -> Value {
    json!({
        "issuer":oidc::ISSUER, "authorization_endpoint":AUTHORIZE,
        "token_endpoint":oidc::TOKEN, "jwks_uri":oidc::JWKS, "revocation_endpoint":oidc::REVOCATION,
        "id_token_signing_alg_values_supported":["RS256"]
    })
}

fn encode_fixture_token(claims: &Value, key: &KeyPair) -> Result<String> {
    let header = json!({"typ":"JWT", "alg":"RS256", "kid": FIXTURE_KID});
    encode_fixture_jwt(&header, claims, key)
}

fn encode_fixture_jwt(header: &Value, claims: &Value, key: &KeyPair) -> Result<String> {
    let body = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(header)?),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?)
    );
    let mut signature = vec![0; key.public_key().modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        body.as_bytes(),
        &mut signature,
    )
    .map_err(|_| "synthetic RSA signing failed")?;
    Ok(format!("{body}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

pub fn public_discovery() -> Result<()> {
    oidc::probe_public_discovery()
}

pub fn credential_probe() -> Result<()> {
    credentials::probe()
}

pub(crate) use credentials::{CredentialCanary, probe_credential_canary, with_credential_canary};

pub fn enroll(directory: &std::path::Path, name: &str, returning: bool) -> Result<()> {
    enrollment::director(directory, name, returning)
}

pub fn enrollment_probe() -> Result<()> {
    enrollment::probe()
}

pub fn director_session(directory: &std::path::Path, name: &str, refresh: bool) -> Result<()> {
    session::director(directory, name, refresh)
}

pub(crate) fn director_status(directory: &std::path::Path, name: &str) -> Result<String> {
    session::status(directory, name)
}

pub(crate) fn director_status_read_only(directory: &std::path::Path, name: &str) -> Result<String> {
    session::status_read_only(directory, name)
}

pub(crate) fn director_registration(directory: &std::path::Path, name: &str) -> Result<()> {
    with_director_registration(directory, name, |registration| {
        println!("Director profile {name} | registration {registration}");
        Ok(())
    })
}

fn with_director_registration<T>(
    directory: &std::path::Path,
    name: &str,
    read: impl FnOnce(&str) -> Result<T>,
) -> Result<T> {
    enrollment::Profiles::with_status_profile(directory, name, |account| {
        let account = account.ok_or("selected Director profile does not exist")?;
        read(&account.locator()?)
    })
}

pub fn refresh_probe() -> Result<()> {
    session::probe()
}

pub(crate) fn with_inference_fixture(
    run: impl FnOnce(&str, SubscriptionCredential) -> Result<()>,
) -> Result<()> {
    credentials::with_fixture(|open| {
        let record = enrollment_fixture(
            Authorization::start(None)?,
            "synthetic-host",
            "synthetic-subject",
            false,
        )?;
        let approved_account = record.account.clone();
        let approved_locator = approved_account.locator()?;
        open()?.create(&record)?;
        let record = open()?
            .load(&approved_account)?
            .ok_or("approved synthetic account missing")?;
        run(&approved_locator, inference_credential(record)?)
    })
}

pub(crate) fn with_director_inference(
    directory: &std::path::Path,
    profile: &str,
    run: impl FnOnce(&str, &dyn Fn() -> Result<SubscriptionCredential>) -> Result<()>,
) -> Result<()> {
    let profiles = enrollment::Profiles::open(directory)?;
    let _lock = enrollment::director_store_lock()?;
    with_profile_inference(&profiles, profile, credentials::Store::director, run)
}

/// Reconcile a departed managed runner without opening any account credentials.
pub(crate) fn with_managed_dispatch_lock(operation: impl FnOnce() -> Result<()>) -> Result<()> {
    let _lock = enrollment::director_store_lock()?;
    operation()
}

pub(crate) fn with_inference_recipient(
    directory: &std::path::Path,
    profile: &str,
    dispatch: bool,
    operation: impl FnOnce(&str, Option<&dyn Fn() -> Result<SubscriptionCredential>>) -> Result<()>,
) -> Result<()> {
    if dispatch {
        with_director_inference(directory, profile, |account, load| {
            operation(account, Some(load))
        })
    } else {
        with_director_registration(directory, profile, |account| operation(account, None))
    }
}

fn with_profile_inference(
    profiles: &enrollment::Profiles,
    profile: &str,
    open_store: impl Fn() -> Result<credentials::Store>,
    run: impl FnOnce(&str, &dyn Fn() -> Result<SubscriptionCredential>) -> Result<()>,
) -> Result<()> {
    let account = profiles
        .account(profile)?
        .ok_or("selected Director profile does not exist")?;
    run(&account.locator()?, &|| {
        let record = open_store()?
            .load(&account)?
            .ok_or("approved Director profile has no stored credentials")?;
        inference_credential(record)
    })
}

fn inference_credential(record: credentials::Record) -> Result<SubscriptionCredential> {
    let expires_at = session::access_expiry(&record, jsonwebtoken::get_current_timestamp())?;
    Ok(SubscriptionCredential::new(
        record.account.locator()?,
        record.tokens.access_token,
        expires_at,
    ))
}

pub(crate) fn host_inference_route(loopback: Option<(u16, &[u8])>) -> SubscriptionRoute {
    use ureq::tls::{Certificate, RootCerts};
    let (endpoint, roots, timeout) = match loopback {
        Some((port, cert)) => (
            format!("https://127.0.0.1:{port}/v1/responses"),
            RootCerts::new_with_certs(&[Certificate::from_der(cert).to_owned()]),
            Duration::from_secs(5),
        ),
        None => (
            crate::responses::OPENAI_RESPONSES_ENDPOINT.to_owned(),
            RootCerts::WebPki,
            crate::responses::LIVE_REQUEST_TIMEOUT,
        ),
    };
    SubscriptionRoute::new(
        endpoint,
        oidc::https_agent_with_timeout(roots, timeout)
            .config()
            .clone(),
    )
}

pub(crate) fn synthetic_contractor_responses(
    expected: Vec<u8>,
    artifact: String,
    stop: Option<Box<dyn FnOnce() -> Result<()> + Send>>,
) -> Result<(SubscriptionRoute, tls_fixture::ServerHandle)> {
    let mut stop = stop;
    tls_fixture::start_responses(1, move |body, bearer| {
        if bearer != "Bearer synthetic-access" || body.as_bytes() != expected {
            return Err("synthetic Contractor received an unexpected credential or request".into());
        }
        if let Some(stop) = stop.take() {
            stop()?;
            return Ok(tls_fixture::Reply::silent());
        }
        let stream: String = crate::responses::contractor_artifact_events(&artifact, 12, 5)
            .iter()
            .map(|event| format!("data: {event}\n\n"))
            .collect();
        Ok(tls_fixture::Reply::events(stream.into_bytes(), false).without_content_type())
    })
}

#[cfg(test)]
pub(crate) fn synthetic_contractor_policy_denial(
    expected: Vec<u8>,
    expected_access_token: &'static str,
) -> Result<(SubscriptionRoute, tls_fixture::ServerHandle, TcpListener)> {
    tls_fixture::start_observed_responses(move |body, bearer| {
        if bearer.strip_prefix("Bearer ") != Some(expected_access_token)
            || body.as_bytes() != expected
        {
            return Err(
                "synthetic Contractor policy fixture received a different recipient or request"
                    .into(),
            );
        }
        Ok(tls_fixture::Reply::forbidden(
            br#"{"error":{"code":"subscription_sharing_user_not_eligible","message":"private-contractor-policy-canary"}}"#
                .to_vec(),
        ))
    })
}

#[cfg(test)]
pub(crate) fn synthetic_task_context_responses(
    requests: usize,
    mut events: impl FnMut(&str) -> Result<Vec<Value>> + Send + 'static,
) -> Result<(SubscriptionRoute, tls_fixture::ServerHandle)> {
    tls_fixture::start_responses(requests, move |body, bearer| {
        if bearer != "Bearer synthetic-access" {
            return Err("synthetic task context fixture received a different credential".into());
        }
        let stream: String = events(body)?
            .into_iter()
            .map(|event| format!("data: {event}\n\n"))
            .collect();
        Ok(tls_fixture::Reply::events(stream.into_bytes(), false))
    })
}

pub(crate) struct PreparedRepositoryFixture {
    prepared: tls_fixture::PreparedResponses,
    route: SubscriptionRoute,
    token: zeroize::Zeroizing<String>,
}

impl PreparedRepositoryFixture {
    pub(crate) fn bind() -> Result<Self> {
        let mut random = zeroize::Zeroizing::new([0; 32]);
        getrandom::fill(random.as_mut())?;
        let token = zeroize::Zeroizing::new(crate::package_release::digest_hex(random.as_ref()));
        let (route, prepared) = tls_fixture::PreparedResponses::bind()?;
        Ok(Self {
            prepared,
            route,
            token,
        })
    }

    pub(crate) fn route(&self) -> &SubscriptionRoute {
        &self.route
    }

    pub(crate) fn start(
        self,
        requests: usize,
        mut events: impl FnMut(&str) -> Result<Vec<Value>> + Send + 'static,
    ) -> Result<(
        impl Fn() -> SubscriptionCredential,
        tls_fixture::ServerHandle,
    )> {
        let expected = zeroize::Zeroizing::new(format!("Bearer {}", self.token.as_str()));
        let server = self.prepared.start(requests, move |body, bearer| {
            if !bool::from(subtle::ConstantTimeEq::ct_eq(
                bearer.as_bytes(),
                expected.as_bytes(),
            )) {
                return Err("repository fixture received a different synthetic bearer".into());
            }
            let stream: String = events(body)?
                .into_iter()
                .map(|event| format!("data: {event}\n\n"))
                .collect();
            Ok(tls_fixture::Reply::events(stream.into_bytes(), false))
        })?;
        Ok((
            move || {
                SubscriptionCredential::new(
                    crate::responses::LOCAL_NATIVE_ACCOUNT.into(),
                    self.token.clone(),
                    u64::MAX,
                )
            },
            server,
        ))
    }
}

pub(crate) fn synthetic_repository_responses(
    requests: usize,
    events: impl FnMut(&str) -> Result<Vec<Value>> + Send + 'static,
) -> Result<(
    SubscriptionRoute,
    SubscriptionCredential,
    tls_fixture::ServerHandle,
)> {
    let fixture = PreparedRepositoryFixture::bind()?;
    let route = fixture.route().clone();
    let (credential, server) = fixture.start(requests, events)?;
    Ok((route, credential(), server))
}

pub fn director_signout(directory: &std::path::Path, name: &str, local_only: bool) -> Result<()> {
    revocation::director(directory, name, local_only)
}

pub fn signout_probe() -> Result<()> {
    revocation::probe()
}

fn enrollment_fixture(
    attempt: Authorization,
    host: &str,
    subject: &str,
    wrong_client: bool,
) -> Result<credentials::Record> {
    enrollment_fixture_for_client(
        attempt,
        host,
        subject,
        FIXTURE_CLIENT,
        wrong_client.then_some("oaiapp_wrong_registration"),
    )
}

fn sibling_client_fixture(
    attempt: Authorization,
    host: &str,
    subject: &str,
) -> Result<credentials::Record> {
    let mut record = enrollment_fixture_for_client(
        attempt,
        host,
        subject,
        "oaiapp_area51_synthetic_sibling",
        None,
    )?;
    record.tokens.access_token = zeroize::Zeroizing::new("synthetic-sibling-access".to_owned());
    record.tokens.refresh_token = zeroize::Zeroizing::new("synthetic-sibling-refresh".to_owned());
    Ok(record)
}

fn enrollment_fixture_for_client(
    attempt: Authorization,
    host: &str,
    subject: &str,
    issued_client: &str,
    callback_override: Option<&str>,
) -> Result<credentials::Record> {
    enrollment_fixture_with_scope(
        attempt,
        host,
        subject,
        issued_client,
        callback_override,
        SCOPES,
    )
}

fn enrollment_fixture_with_scope(
    mut attempt: Authorization,
    host: &str,
    subject: &str,
    issued_client: &str,
    callback_override: Option<&str>,
    granted_scope: &'static str,
) -> Result<credentials::Record> {
    let returning = attempt.existing_client.is_some();
    let url = attempt.authorization_url(host);
    let query = url
        .strip_prefix(AUTHORIZE)
        .and_then(|url| url.strip_prefix('?'))
        .ok_or("unexpected enrollment provider")?;
    let authorization = fields(query)?;
    let expected_client = if returning {
        issued_client
    } else {
        DYNAMIC_CLIENT
    };
    if authorization.get("client_id").map(String::as_str) != Some(expected_client)
        || authorization.get("ext_agent_host_id").map(String::as_str) != Some(host)
        || authorization.contains_key("agent_name_hint") == returning
        || authorization.get("prompt").map(String::as_str)
            != attempt.request_plan_consent.then_some("consent")
    {
        return Err("synthetic enrollment sent an unexpected registration request".into());
    }
    let state = attempt.state.clone();
    let mut response = vec![("code", "fixture-code"), ("state", state.as_str())];
    if let Some(client) = callback_override {
        response.push(("client_id", client));
    } else if !returning {
        response.push(("client_id", issued_client));
    }
    let exchange = fixture_callback(&mut attempt, &response)??;
    let issued = exchange.client.clone();
    let nonce = exchange.nonce.clone();
    let key = fixture_key()?;
    let keys =
        oidc::ProviderKeys::parse(&serde_json::to_vec(&json!({"keys":[fixture_jwk(&key)]}))?)?;
    let subject = subject.to_owned();
    let issued_client = issued_client.to_owned();
    let (client, server) = tls_fixture::start(move |request| {
        let mut reply =
            fixture_token_for_subject(request, &authorization, &key, &subject, &issued_client)?;
        reply["scope"] = json!(granted_scope);
        Ok(tls_fixture::Reply::json(serde_json::to_vec(&reply)?))
    })?;
    let result = client.exchange_code(exchange, &keys);
    server
        .join()
        .map_err(|_| "synthetic token server panicked")??;
    let (verified_subject, tokens) = result?;
    Ok(credentials::Record::new(
        verified_subject,
        issued,
        nonce,
        tokens,
    ))
}

pub fn probe() -> Result<()> {
    synthetic_signin()?;
    println!(
        "Synthetic sign-in passed: HTTPS code exchange, PKCE, callback state, issuer JWKS, RS256 signature, nonce, plan permission and replay checks."
    );
    Ok(())
}

fn synthetic_signin() -> Result<(String, String, token::TokenResponse)> {
    let mut pending = Authorization::start(None)?;
    let host = "urn:uuid:07070707-0707-4707-8707-070707070707";
    let url = pending.authorization_url(host);
    let query = url
        .strip_prefix(AUTHORIZE)
        .and_then(|rest| rest.strip_prefix('?'))
        .ok_or("unexpected authorization endpoint")?;
    let authorization = fields(query)?;
    if authorization["client_id"] != DYNAMIC_CLIENT
        || authorization["agent_name_hint"] != "AREA51"
        || authorization["ext_agent_host_id"] != host
        || authorization["response_type"] != "code"
        || authorization["code_challenge_method"] != "S256"
        || authorization["scope"] != SCOPES
        || authorization["resource"] != RESOURCE
    {
        return Err("synthetic registration request differs from documented parameters".into());
    }
    if fixture_callback(
        &mut pending,
        &[
            ("code", "fixture-code"),
            ("state", "wrong"),
            ("client_id", FIXTURE_CLIENT),
        ],
    )?
    .is_ok()
    {
        return Err("wrong OAuth state accepted".into());
    }
    let state = pending.state.clone();
    let response = [
        ("code", "fixture-code"),
        ("state", state.as_str()),
        ("client_id", FIXTURE_CLIENT),
    ];
    let exchange = fixture_callback(&mut pending, &response)??;
    if fixture_callback(&mut pending, &response)?.is_ok() {
        return Err("OAuth callback replay accepted".into());
    }
    let key = fixture_key()?;
    let keys = oidc::discover(|endpoint| match endpoint {
        oidc::DISCOVERY => Ok(serde_json::to_vec(&fixture_discovery())?),
        oidc::JWKS => Ok(serde_json::to_vec(&json!({"keys":[fixture_jwk(&key)]}))?),
        _ => Err("unexpected synthetic OIDC metadata endpoint".into()),
    })?;
    let mut identity = CodeExchange {
        fields: Zeroizing::new(String::new()),
        client: exchange.client.clone(),
        nonce: exchange.nonce.clone(),
    };
    let (client, server) = tls_fixture::start(move |request| {
        Ok(tls_fixture::Reply::json(serde_json::to_vec(
            &fixture_token(request, &authorization, &key)?,
        )?))
    })?;
    let result = client.exchange_code(exchange, &keys);
    server
        .join()
        .map_err(|_| "synthetic HTTPS token server panicked")??;
    let (subject, tokens) = result?;
    if subject != "synthetic-subject"
        || tokens.access_token.as_str() != "synthetic-access"
        || tokens.refresh_token.as_str() != "synthetic-refresh"
        || tokens.expires_in != 3600
    {
        return Err("synthetic identity or credentials differed from the provider reply".into());
    }
    let nonce = std::mem::replace(&mut identity.nonce, secret()?);
    if keys.verify(&identity, &tokens.id_token).is_ok() {
        return Err("wrong OIDC nonce accepted".into());
    }
    identity.nonce = nonce;
    if !tokens.permits_plan_use() {
        return Err("synthetic plan grant was missing".into());
    }
    Ok((subject, identity.client, tokens))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_rfc_7636_pkce_vector() {
        assert_eq!(
            challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn returning_sign_in_rejects_client_changes_and_consumes_a_denial() -> Result<()> {
        let mut returning = Authorization::start(Some(FIXTURE_CLIENT.to_owned()))?;
        let state = returning.state.clone();
        let denied = encoded(&[("state", &state), ("error", "access_denied")]);
        assert!(returning.consume(&denied).is_err());
        assert!(returning.consumed);
        assert!(
            returning
                .consume(&encoded(&[("state", &state), ("code", "replayed")]))
                .is_err()
        );
        let mut returning = Authorization::start(Some(FIXTURE_CLIENT.to_owned()))?;
        let state = returning.state.clone();
        assert!(
            returning
                .consume(&encoded(&[
                    ("state", &state),
                    ("state", &state),
                    ("code", "duplicate")
                ]))
                .is_err()
        );
        assert!(!returning.consumed);
        assert!(
            returning
                .consume(&encoded(&[
                    ("state", &state),
                    ("code", "different-client"),
                    ("client_id", "unexpected")
                ]))
                .is_err()
        );
        let mut returning = Authorization::start(Some(FIXTURE_CLIENT.to_owned()))?;
        let state = returning.state.clone();
        let exchange =
            returning.consume(&encoded(&[("state", &state), ("code", "fixture-code")]))?;
        assert_eq!(exchange.client, FIXTURE_CLIENT);
        Ok(())
    }

    #[test]
    fn signed_identity_rejects_the_wrong_key_issuer_audience_or_expiration() -> Result<()> {
        let key = fixture_key()?;
        let jwk = fixture_jwk(&key);
        let keys = oidc::ProviderKeys::parse(&serde_json::to_vec(&json!({"keys":[jwk]}))?)?;
        let exchange = CodeExchange {
            fields: Zeroizing::new(String::new()),
            client: FIXTURE_CLIENT.to_owned(),
            nonce: "nonce".to_owned(),
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let mut claims = json!({"iss":oidc::ISSUER,"aud":FIXTURE_CLIENT,"sub":"subject","nonce":"nonce","iat":now,"exp":now+60});
        let token = encode_fixture_token(&claims, &key)?;
        assert_eq!(keys.verify(&exchange, &token)?, "subject");
        assert!(
            keys.verify(&exchange, &encode_fixture_token(&claims, &fixture_key()?)?)
                .is_err()
        );
        for (field, altered) in [
            ("iss", json!("https://wrong.invalid")),
            ("aud", json!("wrong")),
            ("aud", json!([FIXTURE_CLIENT, "other-audience"])),
            ("azp", json!("other-client")),
            ("iat", json!(now + 30)),
            ("exp", json!(1)),
        ] {
            let prior = claims[field].clone();
            claims[field] = altered;
            assert!(
                keys.verify(&exchange, &encode_fixture_token(&claims, &key)?)
                    .is_err()
            );
            claims[field] = prior;
        }
        Ok(())
    }

    #[test]
    fn discovery_rejects_changed_endpoints_before_fetching_keys() -> Result<()> {
        for field in [
            "issuer",
            "authorization_endpoint",
            "token_endpoint",
            "revocation_endpoint",
            "jwks_uri",
        ] {
            let mut document = fixture_discovery();
            document[field] = json!("https://unexpected.invalid");
            let body = serde_json::to_vec(&document)?;
            let mut requests = Vec::new();
            assert!(
                oidc::discover(|url| {
                    requests.push(url.to_owned());
                    Ok(body.clone())
                })
                .is_err()
            );
            assert_eq!(requests, [oidc::DISCOVERY]);
        }
        assert!(oidc::discover(|_| Ok(vec![b' '; 64 * 1024 + 1])).is_err());
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_keys_and_unapproved_token_key_sources() -> Result<()> {
        let key = fixture_key()?;
        let jwk = fixture_jwk(&key);
        let parse =
            |keys: Value| oidc::ProviderKeys::parse(&serde_json::to_vec(&json!({"keys":keys}))?);
        assert!(parse(json!([jwk, jwk])).is_err());
        for (field, value) in [
            ("use", json!("enc")),
            ("alg", json!("HS256")),
            ("key_ops", json!(["encrypt"])),
        ] {
            let mut unsuitable = jwk.clone();
            unsuitable[field] = value;
            assert!(parse(json!([unsuitable])).is_err());
        }
        let keys = parse(json!([jwk]))?;
        let exchange = CodeExchange {
            fields: Zeroizing::new(String::new()),
            client: FIXTURE_CLIENT.to_owned(),
            nonce: "nonce".to_owned(),
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let claims = json!({"iss":oidc::ISSUER,"aud":FIXTURE_CLIENT,"sub":"subject","nonce":"nonce","iat":now,"exp":now+60});
        for header in [
            json!({"alg":"RS256"}),
            json!({"alg":"RS256", "kid":"unknown"}),
            json!({"alg":"HS256", "kid":FIXTURE_KID}),
            json!({"alg":"RS256", "kid":FIXTURE_KID, "jku":"https://unexpected.invalid"}),
        ] {
            assert!(
                keys.verify(&exchange, &encode_fixture_jwt(&header, &claims, &key)?)
                    .is_err()
            );
        }
        Ok(())
    }

    fn token_exchange_fixture() -> Result<(CodeExchange, oidc::ProviderKeys, Value)> {
        let mut authorization = Authorization::start(None)?;
        let url = authorization.authorization_url("fixture-host");
        let (_, query) = url
            .split_once('?')
            .ok_or("fixture authorization query missing")?;
        let parameters = fields(query)?;
        let callback = encoded(&[
            ("code", "fixture-code"),
            ("state", &authorization.state),
            ("client_id", FIXTURE_CLIENT),
        ]);
        let exchange = authorization.consume(&callback)?;
        let key = fixture_key()?;
        let keys =
            oidc::ProviderKeys::parse(&serde_json::to_vec(&json!({"keys":[fixture_jwk(&key)]}))?)?;
        let reply = fixture_token(&exchange.fields, &parameters, &key)?;
        Ok((exchange, keys, reply))
    }

    #[test]
    fn token_exchange_rejects_invalid_grants_and_credential_metadata() -> Result<()> {
        let (exchange, keys, reply) = token_exchange_fixture()?;
        let valid = serde_json::to_vec(&reply)?;
        assert_eq!(
            token::validate_response(&valid, &exchange, &keys)?.0,
            "synthetic-subject"
        );
        for (field, value) in [
            ("id_token", json!("invalid")),
            ("access_token", json!("has whitespace")),
            ("refresh_token", json!("")),
            ("token_type", json!("Basic")),
            ("expires_in", json!(0)),
            ("expires_in", json!(3601)),
            ("scope", json!("offline_access resource.invoke")),
            (
                "scope",
                json!("openid resource.invoke chatgpt.tokens.use.direct"),
            ),
        ] {
            let mut changed = reply.clone();
            changed[field] = value;
            assert!(
                token::validate_response(&serde_json::to_vec(&changed)?, &exchange, &keys).is_err(),
                "accepted changed {field}"
            );
        }
        for scope in [
            "openid offline_access resource.invoke",
            "openid offline_access chatgpt.tokens.use.direct",
            "openid offline_access",
        ] {
            let mut changed = reply.clone();
            changed["scope"] = json!(scope);
            let (subject, tokens) =
                token::validate_response(&serde_json::to_vec(&changed)?, &exchange, &keys)?;
            assert_eq!(subject, "synthetic-subject");
            assert!(!tokens.permits_plan_use());
        }
        let mut duplicate = br#"{"expires_in":3600,"#.to_vec();
        duplicate.extend_from_slice(&valid[1..]);
        assert!(token::validate_response(&duplicate, &exchange, &keys).is_err());
        Ok(())
    }

    #[test]
    fn https_exchange_rejects_untrusted_certificate() -> Result<()> {
        let (exchange, keys, _) = token_exchange_fixture()?;
        let reached_http = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let request_flag = reached_http.clone();
        let (client, server) = tls_fixture::start(move |_| {
            request_flag.store(true, std::sync::atomic::Ordering::Relaxed);
            Ok(tls_fixture::Reply::json(Vec::new()))
        })?;
        let result = client
            .with_public_roots_for_test()
            .exchange_code(exchange, &keys);
        assert!(server.join().map_err(|_| "fixture panicked")?.is_err());
        assert!(!reached_http.load(std::sync::atomic::Ordering::Relaxed));
        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn https_exchange_hides_provider_errors_and_bounds_response_bytes() -> Result<()> {
        let (exchange, keys, _) = token_exchange_fixture()?;
        let (client, server) = tls_fixture::start(|_| {
            Ok(tls_fixture::Reply::unauthorized(
                br#"{"error":"private-canary"}"#.to_vec(),
            ))
        })?;
        let result = client.exchange_code(exchange, &keys);
        server.join().map_err(|_| "fixture panicked")??;
        assert_eq!(
            result.err().ok_or("HTTP 401 was accepted")?.to_string(),
            "authorization code exchange did not return HTTP 200"
        );

        let (exchange, keys, _) = token_exchange_fixture()?;
        let (client, server) =
            tls_fixture::start(|_| Ok(tls_fixture::Reply::json(vec![b' '; 64 * 1024 + 1])))?;
        let result = client.exchange_code(exchange, &keys);
        server.join().map_err(|_| "fixture panicked")??;
        assert_eq!(
            result
                .err()
                .ok_or("oversized response was accepted")?
                .to_string(),
            "authorization code exchange response exceeded limits or could not be read"
        );
        Ok(())
    }
}
