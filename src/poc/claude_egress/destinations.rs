//! Offline destination review for direct Enterprise sign-in with the pinned CLI.
//!
//! Sources: https://code.claude.com/docs/en/network-config#network-access-requirements
//! and https://code.claude.com/docs/en/server-managed-settings#platform-availability.
//! This module provides no resolver, transport, browser opener, or redirect handler.

use std::io;

use serde::Serialize;
use sha2::{Digest, Sha256};
#[cfg(any(target_os = "linux", test))]
use uuid::Uuid;

use super::organization::ReviewedOrganizationPolicy;
use crate::package_release::digest_hex;

#[cfg(target_os = "linux")]
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "offline decision is prepared for the disabled live gate"
    )
)]
#[path = "reviewed_connect.rs"]
pub(super) mod reviewed_connect;

const PURPOSE: &str = "claude-enterprise-initial-login-v1";
const DIRECTOR_ORIGINS: [&str; 2] = ["https://claude.ai", "https://claude.com"];
const DIRECTOR_SSO_ORIGIN: &str = "https://sso.claude.com";
const LOGIN_CONNECT: &str = "platform.claude.com:443";
const VERIFY_POLICY_CONNECT: &str = "api.anthropic.com:443";

#[derive(Serialize)]
struct DirectorBrowser {
    area51_follows_redirects: bool,
    initial_https_origins: [&'static str; 2],
    sso_https_origin: &'static str,
}

#[derive(Serialize)]
struct GuestConnect {
    login: &'static str,
    verify_policy: &'static str,
}

#[derive(Serialize)]
struct Manifest {
    director_browser: DirectorBrowser,
    guest_connect: GuestConnect,
    guest_transport: ConnectTransport,
    live_egress: bool,
    local_policy_sha256: String,
    organization: String,
    purpose: &'static str,
    task_data: bool,
    tls_scope: &'static str,
}

pub(super) struct ReviewedLoginDestinations {
    #[cfg(any(target_os = "linux", test))]
    organization: Uuid,
    manifest_bytes: Vec<u8>,
}

impl ReviewedLoginDestinations {
    pub(super) fn new(policy: &ReviewedOrganizationPolicy) -> io::Result<Self> {
        let organization = policy.organization();
        let mut manifest_bytes = serde_json::to_vec(&Manifest {
            director_browser: DirectorBrowser {
                area51_follows_redirects: false,
                initial_https_origins: DIRECTOR_ORIGINS,
                sso_https_origin: DIRECTOR_SSO_ORIGIN,
            },
            guest_connect: GuestConnect {
                login: GuestPhase::Login.authority(),
                verify_policy: GuestPhase::VerifyPolicy.authority(),
            },
            guest_transport: ConnectTransport::Http11ConnectVisibleTlsSni,
            live_egress: false,
            local_policy_sha256: digest_hex(&Sha256::digest(policy.staged_bytes())),
            organization: organization.to_string(),
            purpose: PURPOSE,
            task_data: false,
            tls_scope: "CONNECT authority only. Encrypted HTTP paths and purpose are unverified.",
        })?;
        manifest_bytes.push(b'\n');
        Ok(Self {
            #[cfg(any(target_os = "linux", test))]
            organization,
            manifest_bytes,
        })
    }

    pub(super) fn manifest_bytes(&self) -> &[u8] {
        &self.manifest_bytes
    }

    #[cfg(test)]
    fn verify_review(&self, candidate: &[u8]) -> io::Result<()> {
        if candidate != self.manifest_bytes() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Claude login destinations differ from the exact organization review",
            ));
        }
        Ok(())
    }

    /// Tests the initial URL origin only. This does not attest to the OAuth
    /// path, parse redirect parameters, or permit following redirects.
    #[cfg(test)]
    fn permits_browser_url(&self, url: &str) -> bool {
        permits_browser_origin(url)
    }
}

pub(super) fn permits_browser_origin(url: &str) -> bool {
    let Some(candidate) = url.strip_prefix("https://") else {
        return false;
    };
    if url.len() > 4096
        || !candidate
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'\\' | b'#'))
    {
        return false;
    }
    let Ok(candidate) = url.parse::<ureq::http::Uri>() else {
        return false;
    };
    let Some(authority) = candidate.authority() else {
        return false;
    };
    DIRECTOR_ORIGINS
        .iter()
        .any(|origin| origin.strip_prefix("https://") == Some(authority.as_str()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum GuestPhase {
    Login,
    VerifyPolicy,
}

impl GuestPhase {
    fn authority(self) -> &'static str {
        match self {
            Self::Login => LOGIN_CONNECT,
            Self::VerifyPolicy => VERIFY_POLICY_CONNECT,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(super) enum ConnectTransport {
    #[serde(rename = "http11-connect-visible-tls-sni")]
    Http11ConnectVisibleTlsSni,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const ORGANIZATION: &str = "b29b9dad-f400-4381-88b3-84033a2c87a5";
    const OTHER: &str = "a40ea9fa-abb7-4aa9-ae50-f597dcd17827";

    fn review() -> io::Result<ReviewedLoginDestinations> {
        ReviewedLoginDestinations::new(&ReviewedOrganizationPolicy::new(ORGANIZATION)?)
    }

    #[test]
    fn binds_exact_organization_policy_purpose_and_separate_destinations() -> io::Result<()> {
        let reviewed = review()?;
        let policy = ReviewedOrganizationPolicy::new(ORGANIZATION)?;
        let built_again = ReviewedLoginDestinations::new(&policy)?;
        reviewed.verify_review(built_again.manifest_bytes())?;
        let manifest: Value = serde_json::from_slice(reviewed.manifest_bytes())?;
        assert_eq!(manifest["organization"], ORGANIZATION);
        assert_eq!(manifest["purpose"], PURPOSE);
        assert_eq!(
            manifest["guest_transport"],
            "http11-connect-visible-tls-sni"
        );
        assert_eq!(
            manifest["local_policy_sha256"],
            digest_hex(&Sha256::digest(policy.staged_bytes()))
        );
        assert_eq!(
            manifest["guest_connect"],
            json!({"login": LOGIN_CONNECT, "verify_policy": VERIFY_POLICY_CONNECT})
        );
        assert_eq!(
            manifest["director_browser"]["initial_https_origins"],
            json!(DIRECTOR_ORIGINS)
        );
        assert_eq!(
            manifest["director_browser"]["sso_https_origin"],
            DIRECTOR_SSO_ORIGIN
        );
        assert_eq!(
            manifest["director_browser"]["area51_follows_redirects"],
            false
        );
        assert_eq!(manifest["live_egress"], false);
        assert_eq!(manifest["task_data"], false);
        Ok(())
    }

    #[test]
    fn rejects_crossed_or_expanded_review() -> io::Result<()> {
        let reviewed = review()?;
        let crossed = ReviewedLoginDestinations::new(&ReviewedOrganizationPolicy::new(OTHER)?)?;
        assert!(reviewed.verify_review(crossed.manifest_bytes()).is_err());
        let exact = std::str::from_utf8(reviewed.manifest_bytes()).unwrap();
        for altered in [
            exact.replace(ORGANIZATION, OTHER),
            exact.replace(PURPOSE, "claude-enterprise-assignment-v1"),
            exact.replace(LOGIN_CONNECT, "*.claude.com:443"),
            exact.replace(VERIFY_POLICY_CONNECT, "api.anthropic.com:8443"),
            exact.replace("http11-connect-visible-tls-sni", "http-forward"),
            exact.replace(
                "\"area51_follows_redirects\":false",
                "\"area51_follows_redirects\":true",
            ),
            exact.replace("\"live_egress\":false", "\"live_egress\":true"),
            exact.replace("\"task_data\":false", "\"task_data\":true"),
            exact.trim_end().to_owned(),
        ] {
            assert!(reviewed.verify_review(altered.as_bytes()).is_err());
        }
        Ok(())
    }

    #[test]
    fn initial_browser_url_uses_exact_https_origin() -> io::Result<()> {
        let reviewed = review()?;
        assert!(reviewed.permits_browser_url("https://claude.com/synthetic?state=example"));
        assert!(reviewed.permits_browser_url("https://claude.ai/synthetic"));
        for denied in [
            "http://claude.com/synthetic",
            "https://claude.com:80/synthetic",
            "https://claude.com:443/synthetic",
            "https://claude.com.example/synthetic",
            "https://claude.com./synthetic",
            "https://CLAUDE.COM/synthetic",
            "https://claude.com@external.example/synthetic",
            "https://user@claude.com/synthetic",
            "https://claude.com\\@external.example/synthetic",
            "https://claude%2ecom/synthetic",
            "https://claude.com/synthetic#fragment",
            "https://claude.com/synthetic\n",
            "https://sso.claude.com/synthetic",
            "https://platform.claude.com/synthetic",
            "https://external.example/synthetic",
            "Location: https://claude.com/synthetic",
            "//claude.com/synthetic",
        ] {
            assert!(!reviewed.permits_browser_url(denied));
        }
        Ok(())
    }
}
