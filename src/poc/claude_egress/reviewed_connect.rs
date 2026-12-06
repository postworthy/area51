//! Match one reviewed phase against actual CONNECT and TLS bytes offline.
//!
//! The host selects a numeric pin before receiving guest bytes. A decision
//! does not establish who owns that address, qualify TLS, or authorize dialing.

use std::{io, net::SocketAddr};

use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::super::{allowed_connect, allowed_hello};
use super::{ConnectTransport, GuestPhase, ReviewedLoginDestinations};

#[path = "launch_attempt.rs"]
pub(in crate::poc::claude_egress) mod launch_attempt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Scope {
    organization: Uuid,
    review_sha256: [u8; 32],
}

impl Scope {
    fn from_review(review: &ReviewedLoginDestinations) -> Self {
        Self {
            organization: review.organization,
            review_sha256: Sha256::digest(review.manifest_bytes()).into(),
        }
    }
}

/// A numeric peer selected by the trusted host for an exact review and phase.
#[derive(Debug)]
pub(in crate::poc::claude_egress) struct HostPinnedAddress {
    scope: Scope,
    phase: GuestPhase,
    address: SocketAddr,
}

impl HostPinnedAddress {
    pub(in crate::poc::claude_egress) fn new(
        review: &ReviewedLoginDestinations,
        phase: GuestPhase,
        address: SocketAddr,
    ) -> io::Result<Self> {
        if address.port() != 443 || !peer_address(address) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Claude login pin requires an unscoped remote TLS peer on port 443",
            ));
        }
        Ok(Self {
            scope: Scope::from_review(review),
            phase,
            address,
        })
    }
}

fn peer_address(address: SocketAddr) -> bool {
    match address {
        SocketAddr::V4(address) => {
            let ip = address.ip();
            !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_private()
                && ip.octets()[0] != 0
                && ip.octets()[0] < 240
        }
        SocketAddr::V6(address) => {
            let ip = address.ip();
            address.scope_id() == 0
                && address.flowinfo() == 0
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_unicast_link_local()
                && !ip.is_multicast()
                && !ip.is_unique_local()
                && ip.to_ipv4().is_none()
        }
    }
}

/// The exact host pin and immutable first TLS record that matched one phase.
#[derive(Debug)]
pub(in crate::poc::claude_egress) struct OfflineConnectDecision<'a> {
    pin: &'a HostPinnedAddress,
    first_tls_record: &'a [u8],
}

impl<'a> OfflineConnectDecision<'a> {
    pub(in crate::poc::claude_egress) fn organization(&self) -> Uuid {
        self.pin.scope.organization
    }

    pub(in crate::poc::claude_egress) fn review_sha256(&self) -> [u8; 32] {
        self.pin.scope.review_sha256
    }

    pub(in crate::poc::claude_egress) fn phase(&self) -> GuestPhase {
        self.pin.phase
    }

    pub(in crate::poc::claude_egress) fn transport(&self) -> ConnectTransport {
        ConnectTransport::Http11ConnectVisibleTlsSni
    }

    pub(in crate::poc::claude_egress) fn candidate_peer(&self) -> SocketAddr {
        self.pin.address
    }

    pub(in crate::poc::claude_egress) fn first_tls_record(&self) -> &'a [u8] {
        self.first_tls_record
    }
}

pub(in crate::poc::claude_egress) fn review_connect<'a>(
    review: &ReviewedLoginDestinations,
    phase: GuestPhase,
    pin: &'a HostPinnedAddress,
    connect: &[u8],
    client_hello: &'a [u8],
) -> io::Result<OfflineConnectDecision<'a>> {
    if pin.phase != phase || pin.scope != Scope::from_review(review) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Claude login peer pin belongs to a different review or phase",
        ));
    }
    let authority = phase.authority();
    let name = authority.strip_suffix(":443").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Claude login review lacks its fixed TLS port",
        )
    })?;
    if !allowed_connect(connect, authority) || !allowed_hello(client_hello, name) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Claude login CONNECT or visible TLS name differs from the reviewed phase",
        ));
    }
    Ok(OfflineConnectDecision {
        pin,
        first_tls_record: client_hello,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Result,
        poc::claude_egress::{client_hello, organization::ReviewedOrganizationPolicy, vector},
    };

    const ORGANIZATION: &str = "b29b9dad-f400-4381-88b3-84033a2c87a5";
    const OTHER_ORGANIZATION: &str = "a40ea9fa-abb7-4aa9-ae50-f597dcd17827";

    fn plan(organization: &str) -> io::Result<ReviewedLoginDestinations> {
        ReviewedLoginDestinations::new(&ReviewedOrganizationPolicy::new(organization)?)
    }

    fn header(authority: &str) -> String {
        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n")
    }

    #[test]
    fn decision_binds_review_phase_transport_host_pin_and_exact_tls_record() -> Result<()> {
        let reviewed = plan(ORGANIZATION)?;
        for (phase, address, name) in [
            (GuestPhase::Login, "192.0.2.20:443", "platform.claude.com"),
            (
                GuestPhase::VerifyPolicy,
                "[2001:db8::20]:443",
                "api.anthropic.com",
            ),
        ] {
            let peer = address.parse()?;
            let pin = HostPinnedAddress::new(&reviewed, phase, peer)?;
            let hello = client_hello(name, true)?;
            let decision = review_connect(
                &reviewed,
                phase,
                &pin,
                header(phase.authority()).as_bytes(),
                &hello,
            )?;
            assert_eq!(decision.organization().to_string(), ORGANIZATION);
            assert_eq!(
                decision.review_sha256(),
                <[u8; 32]>::from(Sha256::digest(reviewed.manifest_bytes()))
            );
            assert_eq!(decision.phase(), phase);
            assert_eq!(
                decision.transport(),
                ConnectTransport::Http11ConnectVisibleTlsSni
            );
            assert_eq!(decision.candidate_peer(), peer);
            assert!(std::ptr::eq(decision.first_tls_record(), hello.as_slice()));
        }
        Ok(())
    }

    #[test]
    fn crossed_host_pin_is_denied_before_connect_or_tls_bytes_can_change_it() -> Result<()> {
        let reviewed = plan(ORGANIZATION)?;
        let other = plan(OTHER_ORGANIZATION)?;
        let login = GuestPhase::Login;
        let policy = GuestPhase::VerifyPolicy;
        let peer = "192.0.2.20:443".parse()?;
        let hello = client_hello("platform.claude.com", true)?;
        let header = header(login.authority());
        for pin in [
            HostPinnedAddress::new(&other, login, peer)?,
            HostPinnedAddress::new(&reviewed, policy, peer)?,
        ] {
            assert!(review_connect(&reviewed, login, &pin, header.as_bytes(), &hello).is_err());
        }
        Ok(())
    }

    #[test]
    fn pin_rejects_port_changes_and_non_peer_addresses() -> Result<()> {
        let reviewed = plan(ORGANIZATION)?;
        for denied in [
            "192.0.2.20:80",
            "0.0.0.0:443",
            "0.1.2.3:443",
            "127.0.0.1:443",
            "10.0.0.1:443",
            "169.254.1.1:443",
            "224.0.0.1:443",
            "255.255.255.255:443",
            "[::]:443",
            "[::1]:443",
            "[::ffff:127.0.0.1]:443",
            "[fc00::1]:443",
            "[fe80::1]:443",
            "[ff02::1]:443",
            "[2001:db8::1%5]:443",
        ] {
            assert!(
                HostPinnedAddress::new(&reviewed, GuestPhase::Login, denied.parse()?).is_err(),
                "{denied}"
            );
        }
        Ok(())
    }

    #[test]
    fn requires_actual_matching_connect_and_visible_tls_hello_in_both_phases() -> Result<()> {
        let reviewed = plan(ORGANIZATION)?;
        for (phase, name, crossed) in [
            (
                GuestPhase::Login,
                "platform.claude.com",
                "api.anthropic.com",
            ),
            (
                GuestPhase::VerifyPolicy,
                "api.anthropic.com",
                "platform.claude.com",
            ),
        ] {
            let pin = HostPinnedAddress::new(&reviewed, phase, "192.0.2.20:443".parse()?)?;
            let checked = header(phase.authority());
            let hello = client_hello(name, true)?;
            for denied in [
                header(&format!("{crossed}:443")),
                header(&format!("{name}:443/v1/messages")),
                header(&format!("{name}:0443")),
                header(&format!("{name}:80")),
                header(&format!("{name}.example:443")),
                header(&format!("{name}.:443")),
                header(&format!("{}:443", name.to_uppercase())),
                header(&format!("https://{name}:443")),
                header("claude.ai:443"),
                header("mcp-proxy.anthropic.com:443"),
                header("127.0.0.1:443"),
                checked.replace("CONNECT", "GET"),
                checked.replace("Host: ", "X-Forwarded-Host: "),
                format!("{checked}extra"),
            ] {
                assert!(review_connect(&reviewed, phase, &pin, denied.as_bytes(), &hello).is_err());
            }

            // Rewrite the first extension tag to ECH without changing the record shape.
            let mut remainder = &hello[9 + 34..];
            vector(&mut remainder, false).unwrap();
            vector(&mut remainder, true).unwrap();
            vector(&mut remainder, false).unwrap();
            let index = hello.len() - remainder.len() + 2;
            let mut encrypted = hello.clone();
            encrypted[index..index + 2].copy_from_slice(&[0xfe, 0x0d]);
            for denied in [
                client_hello(crossed, true)?,
                client_hello(name, false)?,
                hello[..hello.len() - 1].to_vec(),
                [hello.as_slice(), b"tail"].concat(),
                encrypted,
            ] {
                assert!(
                    review_connect(&reviewed, phase, &pin, checked.as_bytes(), &denied).is_err()
                );
            }
        }
        Ok(())
    }
}
