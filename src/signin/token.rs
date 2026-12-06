use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    CodeExchange, RESOURCE,
    credentials::Record,
    encoded,
    oidc::{HttpsClient, ProviderKeys},
};
use crate::Result;

const MAX_REPLY: u64 = 64 * 1024;
const MAX_CREDENTIAL: usize = 16 * 1024;

#[derive(Deserialize, Serialize)]
pub(super) struct TokenResponse {
    pub(super) id_token: Zeroizing<String>,
    pub(super) access_token: Zeroizing<String>,
    pub(super) refresh_token: Zeroizing<String>,
    token_type: String,
    pub(super) expires_in: u64,
    pub(super) scope: String,
}

impl TokenResponse {
    pub(super) fn permits_plan_use(&self) -> bool {
        ["resource.invoke", "chatgpt.tokens.use.direct"]
            .iter()
            .all(|required| {
                self.scope
                    .split_ascii_whitespace()
                    .any(|scope| scope == *required)
            })
    }
}

pub(super) enum RefreshResult {
    Rotated(TokenResponse),
    Unusable,
}

impl HttpsClient {
    pub(super) fn exchange_code(
        &self,
        pending: CodeExchange,
        keys: &ProviderKeys,
    ) -> Result<(String, TokenResponse)> {
        let operation = "authorization code exchange";
        let raw = successful_reply(self.post_token(&pending.fields, operation)?, operation)?;
        validate_response(&raw, &pending, keys)
    }

    pub(super) fn refresh(&self, selected: &Record, keys: &ProviderKeys) -> Result<RefreshResult> {
        let form = Zeroizing::new(encoded(&[
            ("grant_type", "refresh_token"),
            ("client_id", &selected.account.client),
            ("refresh_token", &selected.tokens.refresh_token),
            ("resource", RESOURCE),
        ]));
        let operation = "token refresh";
        let mut response = self.post_token(&form, operation)?;
        if matches!(response.status().as_u16(), 400 | 401) {
            let raw = read_json(&mut response, operation)?;
            let error: OAuthError =
                serde_json::from_slice(&raw).map_err(|_| "invalid token refresh error response")?;
            if matches!(
                error.error.as_str(),
                "invalid_grant"
                    | "invalid_refresh_token"
                    | "token_expired"
                    | "refresh_token_expired"
                    | "refresh_token_invalidated"
                    | "refresh_token_reused"
            ) {
                return Ok(RefreshResult::Unusable);
            }
        }
        let body = successful_reply(response, operation)?;
        let reply: RefreshReply =
            serde_json::from_slice(&body).map_err(|_| "invalid token refresh response")?;
        let scope = reply.scope.unwrap_or_else(|| selected.tokens.scope.clone());
        if scope.split_ascii_whitespace().any(|scope| {
            !selected
                .tokens
                .scope
                .split_ascii_whitespace()
                .any(|prior| prior == scope)
        }) {
            return Err("token refresh attempted to expand the granted scopes".into());
        }
        validate_metadata(
            &reply.token_type,
            reply.expires_in,
            &reply.access_token,
            &reply.refresh_token,
            &scope,
        )?;
        if reply.refresh_token == selected.tokens.refresh_token {
            return Err("token refresh did not rotate the refresh token".into());
        }
        let id_token = match reply.id_token {
            Some(token) => {
                let subject = keys.verify_refresh(
                    &selected.account.client,
                    selected.authorization_nonce.as_deref(),
                    &token,
                )?;
                if subject != selected.account.subject {
                    return Err("token refresh returned a different verified subject".into());
                }
                token
            }
            None => selected.tokens.id_token.clone(),
        };
        Ok(RefreshResult::Rotated(TokenResponse {
            id_token,
            access_token: reply.access_token,
            refresh_token: reply.refresh_token,
            token_type: reply.token_type,
            expires_in: reply.expires_in,
            scope,
        }))
    }

    fn post_token(&self, form: &str, operation: &str) -> Result<ureq::http::Response<ureq::Body>> {
        self.agent
            .post(&self.token_url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .send(form.as_bytes())
            .map_err(|_| format!("{operation} failed").into())
    }
}

fn successful_reply(
    mut response: ureq::http::Response<ureq::Body>,
    operation: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    if response.status() != 200 {
        return Err(format!("{operation} did not return HTTP 200").into());
    }
    read_json(&mut response, operation)
}

fn read_json(
    response: &mut ureq::http::Response<ureq::Body>,
    operation: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    if !response
        .headers()
        .get("Content-Type")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
        })
    {
        return Err(format!("{operation} did not return JSON").into());
    }
    Ok(Zeroizing::new(
        response
            .body_mut()
            .with_config()
            .limit(MAX_REPLY)
            .read_to_vec()
            .map_err(|_| format!("{operation} response exceeded limits or could not be read"))?,
    ))
}

#[derive(Deserialize)]
struct OAuthError {
    error: Zeroizing<String>,
}

#[derive(Deserialize)]
struct RefreshReply {
    id_token: Option<Zeroizing<String>>,
    access_token: Zeroizing<String>,
    refresh_token: Zeroizing<String>,
    token_type: String,
    expires_in: u64,
    scope: Option<String>,
}

pub(super) fn validate_response(
    bytes: &[u8],
    pending: &CodeExchange,
    keys: &ProviderKeys,
) -> Result<(String, TokenResponse)> {
    let response: TokenResponse = serde_json::from_slice(bytes)
        .map_err(|_| "invalid authorization code exchange response")?;
    validate_metadata(
        &response.token_type,
        response.expires_in,
        &response.access_token,
        &response.refresh_token,
        &response.scope,
    )?;
    let subject = keys.verify(pending, &response.id_token)?;
    Ok((subject, response))
}

fn validate_metadata(
    kind: &str,
    lifetime: u64,
    access: &str,
    refresh: &str,
    scopes: &str,
) -> Result<()> {
    if !kind.eq_ignore_ascii_case("Bearer") || !(1..=3600).contains(&lifetime) {
        return Err("token endpoint returned an invalid bearer type or lifetime".into());
    }
    for credential in [access, refresh] {
        if credential.is_empty()
            || credential.len() > MAX_CREDENTIAL
            || !credential.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err("token endpoint returned a malformed credential".into());
        }
    }
    for required in ["openid", "offline_access"] {
        if !scopes
            .split_ascii_whitespace()
            .any(|scope| scope == required)
        {
            return Err("token endpoint lacks required grants".into());
        }
    }
    Ok(())
}
