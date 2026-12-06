//! Exact endpoint policy for a synthetic Claude guest qualification.
//!
//! This proves only that the staged local bytes match the reviewed policy.

use std::io;

use serde::Serialize;
use uuid::Uuid;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ManagedSettings<'a> {
    force_login_method: &'static str,
    #[serde(rename = "forceLoginOrgUUID")]
    force_login_org_uuid: [&'a str; 1],
    force_remote_settings_refresh: bool,
}

pub(super) struct ReviewedOrganizationPolicy {
    organization: Uuid,
    staged_bytes: Vec<u8>,
}

impl ReviewedOrganizationPolicy {
    pub(super) fn new(organization: &str) -> io::Result<Self> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Claude organization requires a canonical non-nil UUID",
            )
        };
        // The UUID parser also accepts aliases. Keep just one external spelling.
        if organization.len() != 36 {
            return Err(invalid());
        }
        let uuid = Uuid::parse_str(organization).map_err(|_| invalid())?;
        if uuid.is_nil()
            || uuid.hyphenated().encode_lower(&mut Uuid::encode_buffer()) != organization
        {
            return Err(invalid());
        }
        let mut staged_bytes = serde_json::to_vec(&ManagedSettings {
            force_login_method: "claudeai",
            force_login_org_uuid: [organization],
            force_remote_settings_refresh: true,
        })?;
        staged_bytes.push(b'\n');
        Ok(Self {
            organization: uuid,
            staged_bytes,
        })
    }

    pub(super) fn organization(&self) -> Uuid {
        self.organization
    }

    pub(super) fn staged_bytes(&self) -> &[u8] {
        &self.staged_bytes
    }

    pub(super) fn verify_staged(&self, candidate: &[u8]) -> io::Result<()> {
        if candidate != self.staged_bytes() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged Claude policy differs from the exact organization review",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORGANIZATION: &str = "1d6379b6-d5d4-4b43-9a9a-18b9982fd175";
    const OTHER: &str = "b0bdfd7e-33ad-4ace-8fa5-e95c8baec663";
    const POLICY: &str = concat!(
        r#"{"forceLoginMethod":"claudeai","forceLoginOrgUUID":["1d6379b6-d5d4-4b43-9a9a-18b9982fd175"],"forceRemoteSettingsRefresh":true}"#,
        "\n",
    );

    #[test]
    fn renders_and_verifies_exact_endpoint_policy() -> io::Result<()> {
        let reviewed = ReviewedOrganizationPolicy::new(ORGANIZATION)?;
        assert_eq!(reviewed.organization().to_string(), ORGANIZATION);
        assert_eq!(reviewed.staged_bytes(), POLICY.as_bytes());
        reviewed.verify_staged(POLICY.as_bytes())?;
        Ok(())
    }

    #[test]
    fn rejects_nil_and_noncanonical_organization_names() {
        for input in [
            String::new(),
            "00000000-0000-0000-0000-000000000000".into(),
            "claude-enterprise".into(),
            ORGANIZATION.to_uppercase(),
            ORGANIZATION.replace('-', ""),
            format!("{{{ORGANIZATION}}}"),
            format!("urn:uuid:{ORGANIZATION}"),
            format!(" {ORGANIZATION}"),
            format!("{ORGANIZATION}\0"),
        ] {
            assert!(ReviewedOrganizationPolicy::new(&input).is_err());
        }
    }

    #[test]
    fn rejects_crossed_organization_and_scope_expansion() -> io::Result<()> {
        let reviewed = ReviewedOrganizationPolicy::new(ORGANIZATION)?;
        let crossed = ReviewedOrganizationPolicy::new(OTHER)?;
        assert!(reviewed.verify_staged(crossed.staged_bytes()).is_err());
        let expanded = POLICY.replace(ORGANIZATION, &format!("{ORGANIZATION}\",\"{OTHER}"));
        assert!(reviewed.verify_staged(expanded.as_bytes()).is_err());
        Ok(())
    }

    #[test]
    fn rejects_tampering_types_aliases_and_weaker_controls() -> io::Result<()> {
        let reviewed = ReviewedOrganizationPolicy::new(ORGANIZATION)?;
        for candidate in [
            POLICY.replace("claudeai", "console"),
            POLICY.replace("claudeai", "ClaudeAI"),
            POLICY.replace("true", "false"),
            POLICY.replace("true", "\"true\""),
            POLICY.replace("true", "null"),
            POLICY.replace(
                &format!("[\"{ORGANIZATION}\"]"),
                &format!("\"{ORGANIZATION}\""),
            ),
            POLICY.replace("forceLoginOrgUUID", "forceLoginOrgUuid"),
            POLICY.replace(",\"forceRemoteSettingsRefresh\":true", ""),
            POLICY.replace('}', ",\"extra\":false}"),
            POLICY.replace('}', ",\"forceRemoteSettingsRefresh\":true}"),
            POLICY.replace("\":", "\": "),
            format!(
                "{{\"forceRemoteSettingsRefresh\":true,\"forceLoginOrgUUID\":[\"{ORGANIZATION}\"],\"forceLoginMethod\":\"claudeai\"}}\n"
            ),
            POLICY.trim_end().to_owned(),
        ] {
            assert!(reviewed.verify_staged(candidate.as_bytes()).is_err());
        }
        Ok(())
    }
}
