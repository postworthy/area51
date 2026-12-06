use std::{collections::BTreeSet, sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header, get_current_timestamp,
};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use ureq::tls::{Certificate, RootCerts, TlsConfig};

use super::{AUTHORIZE, CodeExchange};
use crate::Result;

pub(super) const ISSUER: &str = "https://auth.openai.com";
pub(super) const DISCOVERY: &str = "https://auth.openai.com/.well-known/openid-configuration";
pub(super) const JWKS: &str = "https://auth.openai.com/.well-known/jwks.json";
pub(super) const TOKEN: &str = "https://auth.openai.com/api/accounts/oauth/token";
pub(super) const REVOCATION: &str = "https://auth.openai.com/api/accounts/oauth/revoke";
pub(super) const REVOCATION_PATH: &str = "/api/accounts/oauth/revoke";
const MAX_JSON: usize = 64 * 1024;
const MAX_TOKEN: usize = 16 * 1024;

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    revocation_endpoint: String,
    jwks_uri: String,
    id_token_signing_alg_values_supported: Vec<String>,
}

#[derive(Deserialize)]
pub(super) struct ProviderKeys {
    keys: Vec<SigningKey>,
}

#[derive(Deserialize)]
struct SigningKey {
    kid: String,
    kty: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
}

fn valid_key_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|byte| byte.is_ascii_graphic())
}

pub(super) fn discover(mut get: impl FnMut(&str) -> Result<Vec<u8>>) -> Result<ProviderKeys> {
    validate_discovery(&get(DISCOVERY)?)?;
    ProviderKeys::parse(&get(JWKS)?)
}

fn validate_discovery(document: &[u8]) -> Result<()> {
    if document.len() > MAX_JSON {
        return Err("OIDC discovery document exceeds the size limit".into());
    }
    let metadata: Discovery =
        serde_json::from_slice(document).map_err(|_| "invalid OpenAI OIDC discovery document")?;
    if metadata.issuer != ISSUER
        || metadata.authorization_endpoint != AUTHORIZE
        || metadata.token_endpoint != TOKEN
        || metadata.revocation_endpoint != REVOCATION
        || metadata.jwks_uri != JWKS
        || !metadata
            .id_token_signing_alg_values_supported
            .iter()
            .any(|alg| alg == "RS256")
    {
        return Err("OpenAI OIDC issuer, endpoints or signing algorithm differ from policy".into());
    }
    Ok(())
}

fn https_get(agent: &ureq::Agent, endpoint: &str) -> Result<Vec<u8>> {
    let mut response = agent
        .get(endpoint)
        .call()
        .map_err(|error| format!("public OpenAI OIDC metadata request failed: {error}"))?;
    if response.status() != 200 {
        return Err("public OpenAI OIDC metadata did not return HTTP 200".into());
    }
    response
        .body_mut()
        .with_config()
        .limit(MAX_JSON as u64)
        .read_to_vec()
        .map_err(|error| format!("public OpenAI OIDC metadata body failed: {error}").into())
}

pub(super) struct HttpsClient {
    pub(super) agent: ureq::Agent,
    pub(super) token_url: String,
}

impl HttpsClient {
    pub(super) fn provider() -> Self {
        Self::new(RootCerts::WebPki, TOKEN.to_owned())
    }

    pub(super) fn public_keys(&self) -> Result<ProviderKeys> {
        discover(|endpoint| https_get(&self.agent, endpoint))
    }

    #[cfg(test)]
    pub(super) fn with_public_roots_for_test(&self) -> Self {
        Self::new(RootCerts::WebPki, self.token_url.clone())
    }

    pub(super) fn fixture(port: u16, trusted_cert: &[u8]) -> Self {
        Self::new(
            RootCerts::new_with_certs(&[Certificate::from_der(trusted_cert).to_owned()]),
            format!("https://127.0.0.1:{port}/api/accounts/oauth/token"),
        )
    }

    fn new(roots: RootCerts, token_url: String) -> Self {
        Self {
            agent: https_agent(roots),
            token_url,
        }
    }
}

pub(super) struct RevocationClient {
    pub(super) agent: ureq::Agent,
    pub(super) endpoint: String,
}

impl RevocationClient {
    pub(super) fn provider() -> Result<Self> {
        let agent = https_agent(RootCerts::WebPki);
        validate_discovery(&https_get(&agent, DISCOVERY)?)?;
        Ok(Self {
            agent,
            endpoint: REVOCATION.to_owned(),
        })
    }

    pub(super) fn fixture(port: u16, trusted_cert: &[u8], discovery: &[u8]) -> Result<Self> {
        validate_discovery(discovery)?;
        Ok(Self {
            agent: https_agent(RootCerts::new_with_certs(&[Certificate::from_der(
                trusted_cert,
            )
            .to_owned()])),
            endpoint: format!("https://127.0.0.1:{port}{REVOCATION_PATH}"),
        })
    }
}

pub(super) fn https_agent(roots: RootCerts) -> ureq::Agent {
    https_agent_with_timeout(roots, Duration::from_secs(5))
}

pub(super) fn https_agent_with_timeout(roots: RootCerts, timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .max_response_header_size(16 * 1024)
        .tls_config(
            TlsConfig::builder()
                .root_certs(roots)
                .unversioned_rustls_crypto_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .build(),
        )
        .build()
        .new_agent()
}

pub(super) fn probe_public_discovery() -> Result<()> {
    let client = HttpsClient::provider();
    let keys = client.public_keys()?;
    println!(
        "Public OpenAI OIDC discovery passed: {} unique key IDs from the verified HTTPS issuer.",
        keys.keys.len()
    );
    Ok(())
}

impl ProviderKeys {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_JSON {
            return Err("OpenAI JWKS exceeds the size limit".into());
        }
        let keys: Self = serde_json::from_slice(bytes).map_err(|_| "invalid OpenAI JWKS")?;
        let mut ids = BTreeSet::new();
        if keys.keys.is_empty()
            || keys.keys.len() > 32
            || keys
                .keys
                .iter()
                .any(|key| !valid_key_id(&key.kid) || !ids.insert(&key.kid))
        {
            return Err("OpenAI JWKS has invalid or duplicate key IDs".into());
        }
        if !keys.keys.iter().any(|key| key.rs256_key().is_ok()) {
            return Err("OpenAI JWKS has no usable RS256 signing key".into());
        }
        Ok(keys)
    }

    pub(super) fn verify(&self, exchange: &CodeExchange, token: &str) -> Result<String> {
        self.verify_identity(&exchange.client, Nonce::Required(&exchange.nonce), token)
    }

    pub(super) fn verify_refresh(
        &self,
        client: &str,
        retained_nonce: Option<&str>,
        token: &str,
    ) -> Result<String> {
        self.verify_identity(client, Nonce::Retained(retained_nonce), token)
    }

    fn verify_identity(&self, client: &str, nonce: Nonce<'_>, token: &str) -> Result<String> {
        if token.len() > MAX_TOKEN {
            return Err("ID token exceeds the size limit".into());
        }
        let header = decode_header(token).map_err(|_| "invalid ID token header")?;
        if header.alg != Algorithm::RS256
            || header.jku.is_some()
            || header.jwk.is_some()
            || header.x5u.is_some()
            || header.crit.is_some()
        {
            return Err("ID token header requests an unsupported algorithm or key source".into());
        }
        let id = header
            .kid
            .as_deref()
            .filter(|id| valid_key_id(id))
            .ok_or("ID token lacks a valid key ID")?;
        let key = self
            .keys
            .iter()
            .find(|key| key.kid == id)
            .ok_or("ID token key ID is unknown")?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[ISSUER]);
        validation.set_audience(&[client]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.validate_nbf = true;
        validation.leeway = 0;
        let claims = decode::<Identity>(token, &key.rs256_key()?, &validation)
            .map_err(|_| "ID token signature or claims failed verification")?
            .claims;
        let nonce_ok = match (nonce, claims.nonce.as_ref()) {
            (Nonce::Retained(_), None) => true,
            (Nonce::Required(expected) | Nonce::Retained(Some(expected)), Some(actual)) => {
                bool::from(actual.as_bytes().ct_eq(expected.as_bytes()))
            }
            _ => false,
        };
        if claims.sub.is_empty() || !nonce_ok {
            return Err("ID token has an invalid subject or nonce".into());
        }
        let audience = match &claims.aud {
            Audience::One(value) => value,
            Audience::Many(values) => match values.as_slice() {
                [value] => value,
                _ => return Err("ID token must address the selected client alone".into()),
            },
        };
        if audience != client || claims.azp.as_ref().is_some_and(|azp| azp != audience) {
            return Err(
                "ID token audience or authorized party mismatches the selected client".into(),
            );
        }
        let now = get_current_timestamp();
        if claims.exp <= now || claims.iat > now || claims.iat >= claims.exp {
            return Err("ID token has invalid issuance or expiration times".into());
        }
        Ok(claims.sub)
    }
}

impl SigningKey {
    fn rs256_key(&self) -> Result<DecodingKey> {
        if self.kty != "RSA"
            || self.alg.as_deref().is_some_and(|value| value != "RS256")
            || self.usage.as_deref().is_some_and(|value| value != "sig")
            || self
                .key_ops
                .as_ref()
                .is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
        {
            return Err("JWKS key is not authorized for RS256 verification".into());
        }
        let n = self
            .n
            .as_deref()
            .filter(|n| (342..=1366).contains(&n.len()))
            .ok_or("invalid RSA modulus length")?;
        let e = self
            .e
            .as_deref()
            .filter(|e| (2..=8).contains(&e.len()))
            .ok_or("invalid RSA exponent length")?;
        let n = URL_SAFE_NO_PAD
            .decode(n)
            .map_err(|_| "invalid RSA modulus encoding")?;
        let e = URL_SAFE_NO_PAD
            .decode(e)
            .map_err(|_| "invalid RSA exponent encoding")?;
        if n.first() == Some(&0)
            || n.last().is_none_or(|byte| byte & 1 == 0)
            || n.len() == 256 && n[0] < 128
            || e.first() == Some(&0)
            || e.as_slice() == [1]
            || e.last().is_none_or(|byte| byte & 1 == 0)
        {
            return Err("invalid RSA public key components".into());
        }
        Ok(DecodingKey::from_rsa_raw_components(&n, &e))
    }
}

#[derive(Deserialize)]
struct Identity {
    sub: String,
    nonce: Option<String>,
    aud: Audience,
    azp: Option<String>,
    iat: u64,
    exp: u64,
}

enum Nonce<'a> {
    Required(&'a str),
    Retained(Option<&'a str>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}
