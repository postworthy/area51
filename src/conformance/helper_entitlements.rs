use serde::Deserialize;

use crate::Result;

const POLICY_MISMATCH: &str = "installed App Sandbox helper entitlement policy mismatch";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entitlements {
    #[serde(rename = "com.apple.security.app-sandbox")]
    sandbox: bool,
    #[serde(rename = "com.apple.security.hypervisor")]
    hypervisor: bool,
}

fn require_exact(json: &[u8]) -> Result<()> {
    let entitlements: Entitlements = serde_json::from_slice(json).map_err(|_| POLICY_MISMATCH)?;
    if !entitlements.sandbox || !entitlements.hypervisor {
        return Err(POLICY_MISMATCH.into());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
mod macos {
    use std::{
        io::{Read, Seek, Write},
        path::Path,
        process::{Command, Stdio},
    };

    use super::require_exact;
    use crate::Result;

    const MAX_ENTITLEMENTS_BYTES: u64 = 16 * 1024;
    const SIGNATURE_FAILED: &str = "installed App Sandbox helper signature verification failed";
    const EXTRACTION_FAILED: &str = "installed App Sandbox helper entitlement extraction failed";

    pub(crate) fn verify(bundle: &Path) -> Result<()> {
        let executable = bundle.join("Contents/MacOS/area51-vmm");
        let verified = Command::new("/usr/bin/codesign")
            .env_clear()
            .args(["--verify", "--strict", "--architecture", "arm64"])
            .arg(bundle)
            .arg(&executable)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !verified.success() {
            return Err(SIGNATURE_FAILED.into());
        }

        // Read only Apple's structured entitlement display. The separate
        // stderr stream contains codesign's diagnostic header.
        let xml = capture(
            Command::new("/usr/bin/codesign")
                .env_clear()
                .args([
                    "--display",
                    "--architecture",
                    "arm64",
                    "--entitlements",
                    "-",
                    "--xml",
                ])
                .arg(&executable)
                .stdin(Stdio::null()),
        )?;
        let mut input = tempfile::tempfile()?;
        input.write_all(&xml)?;
        input.rewind()?;
        let json = capture(
            Command::new("/usr/bin/plutil")
                .env_clear()
                .args(["-convert", "json", "-o", "-", "-"])
                .stdin(Stdio::from(input)),
        )?;
        require_exact(&json)
    }

    fn capture(command: &mut Command) -> Result<Vec<u8>> {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut bytes = Vec::new();
        let result = child
            .stdout
            .take()
            .expect("capture configured a stdout pipe")
            .take(MAX_ENTITLEMENTS_BYTES + 1)
            .read_to_end(&mut bytes);
        if result.is_err() || bytes.len() as u64 > MAX_ENTITLEMENTS_BYTES {
            let _ = child.kill();
            let _ = child.wait();
            return Err(EXTRACTION_FAILED.into());
        }
        if !child.wait()?.success() || bytes.is_empty() {
            return Err(EXTRACTION_FAILED.into());
        }
        Ok(bytes)
    }
}

#[cfg(target_os = "macos")]
pub(crate) use macos::verify;

#[cfg(test)]
mod tests {
    use super::*;

    const EXACT: &[u8] = br#"{
        "com.apple.security.hypervisor": true,
        "com.apple.security.app-sandbox": true
    }"#;

    #[test]
    fn permits_only_the_two_true_helper_entitlements() -> Result<()> {
        require_exact(EXACT)?;
        for extra in [
            "com.apple.security.network.client",
            "com.apple.security.network.server",
            "get-task-allow",
            "com.apple.security.get-task-allow",
            "com.apple.security.application-groups",
            "keychain-access-groups",
        ] {
            let rejected = format!(
                r#"{{"com.apple.security.app-sandbox":true,"com.apple.security.hypervisor":true,"{extra}":true}}"#
            );
            assert!(require_exact(rejected.as_bytes()).is_err());
        }
        for rejected in [
            "",
            "[]",
            r#"{"com.apple.security.app-sandbox":true}"#,
            r#"{"com.apple.security.hypervisor":true}"#,
            r#"{"com.apple.security.app-sandbox":false,"com.apple.security.hypervisor":true}"#,
            r#"{"com.apple.security.app-sandbox":true,"com.apple.security.hypervisor":false}"#,
            r#"{"com.apple.security.app-sandbox":true,"com.apple.security.hypervisor":1}"#,
            r#"{"com.apple.security.app-sandbox":true,"com.apple.security.hypervisor":true,"com.apple.security.hypervisor":true}"#,
            r#"{"com.apple.security.app-sandbox":true,"com.apple.security.hypervisor":true,"com.apple.security.application-groups":["group.example"]}"#,
        ] {
            assert!(require_exact(rejected.as_bytes()).is_err());
        }
        Ok(())
    }
}
