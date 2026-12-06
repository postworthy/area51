//! Read-only evidence handoff for a reviewed synthetic deployment.

use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    conformance::{self, Host, ProfileKind, ProfileReview, VerifiedNativeInstallation},
    director,
    package_release::{self, InstalledRelease, digest_hex},
};

mod candidate;
pub(crate) use candidate::NativeQualificationGate;

const SCHEMA: u32 = 1;
const MAX_REVIEW_BYTES: usize = 16 * 1024;
const APPROVAL_SCHEMA: u32 = 1;
const MAX_APPROVAL_BYTES: usize = 2048;
const APPROVAL_LIFETIME_SECONDS: u64 = 3600;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Scope {
    SyntheticHandoff,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Handoff {
    schema: u32,
    scope: Scope,
    policy: u32,
    director: String,
    state_directory: PathBuf,
    installation: PathBuf,
    host: Host,
    release: InstalledRelease,
    publisher_key_sha256: String,
    reviewer_key_sha256: String,
    profiles: Vec<ProfileReview>,
}

impl Handoff {
    fn render(&self) -> Result<Vec<u8>> {
        let mut canonical = serde_json::to_vec_pretty(self)?;
        canonical.push(b'\n');
        if canonical.len() > MAX_REVIEW_BYTES {
            return Err("synthetic handoff review exceeds its size limit".into());
        }
        Ok(canonical)
    }

    fn read(path: &Path) -> Result<(Self, Vec<u8>)> {
        let (review, bytes) = Self::read_canonical(path)?;
        if review.policy != conformance::POLICY {
            return Err(
                "synthetic handoff review is noncanonical or uses an unsupported policy".into(),
            );
        }
        Ok((review, bytes))
    }

    fn read_canonical(path: &Path) -> Result<(Self, Vec<u8>)> {
        let bytes = package_release::read_bounded(path, MAX_REVIEW_BYTES)?;
        let review: Self =
            serde_json::from_slice(&bytes).map_err(|_| "invalid synthetic handoff review")?;
        if review.schema != SCHEMA || review.policy == 0 || review.render()? != bytes {
            return Err(
                "synthetic handoff review is noncanonical or uses an unsupported policy".into(),
            );
        }
        Ok((review, bytes))
    }
}

fn sample(
    state: &Path,
    publisher: &[u8],
    reviewer: &[u8],
    expected_director: Option<&str>,
) -> Result<Handoff> {
    director::with_verified_state(state, false, |path, identity| {
        let (review, _) =
            sample_for_director(path, identity, publisher, reviewer, expected_director)?;
        Ok(review)
    })
}

fn sample_for_director(
    path: &Path,
    identity: [u8; 16],
    publisher: &[u8],
    reviewer: &[u8],
    expected_director: Option<&str>,
) -> Result<(Handoff, VerifiedNativeInstallation)> {
    if publisher == reviewer {
        return Err("synthetic handoff requires distinct publisher and reviewer keys".into());
    }
    let director = digest_hex(&identity);
    if expected_director.is_some_and(|expected| expected != director) {
        return Err("synthetic handoff belongs to another Director".into());
    }
    let (installation, host, profiles) = conformance::handoff_evidence(path, identity)?;
    let release = package_release::verify_handoff_release(
        &installation.path,
        publisher,
        &installation.manifest_digest,
    )?;
    conformance::check_handoff_evidence(path, identity, &profiles)?;
    let review = Handoff {
        schema: SCHEMA,
        scope: Scope::SyntheticHandoff,
        policy: conformance::POLICY,
        director,
        state_directory: path.to_owned(),
        installation: installation.path.clone(),
        host,
        release,
        publisher_key_sha256: digest_hex(&Sha256::digest(publisher)),
        reviewer_key_sha256: digest_hex(&Sha256::digest(reviewer)),
        profiles,
    };
    Ok((review, installation))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ApprovalScope {
    SyntheticDeploymentDirectorApproval,
    NativeQualificationCandidateDirectorApproval,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectorApproval {
    schema: u32,
    scope: ApprovalScope,
    profile: ProfileKind,
    director: String,
    handoff_sha256: String,
    approved_at: u64,
    expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issuance: Option<[u8; 16]>,
}

impl DirectorApproval {
    fn issue(identity: [u8; 16], profile: ProfileKind, reviewed: &[u8], now: u64) -> Result<Self> {
        Self::issue_for(
            ApprovalScope::SyntheticDeploymentDirectorApproval,
            identity,
            profile,
            reviewed,
            now,
        )
    }

    fn issue_for(
        scope: ApprovalScope,
        identity: [u8; 16],
        profile: ProfileKind,
        reviewed: &[u8],
        now: u64,
    ) -> Result<Self> {
        let issuance = if scope == ApprovalScope::NativeQualificationCandidateDirectorApproval {
            // Two approvals for the same review in one clock second must still differ.
            let mut issuance = [0; 16];
            getrandom::fill(&mut issuance)
                .map_err(|_| "OS randomness unavailable for Native candidate approval")?;
            Some(issuance)
        } else {
            None
        };
        Ok(Self {
            schema: APPROVAL_SCHEMA,
            scope,
            profile,
            director: digest_hex(&identity),
            handoff_sha256: digest_hex(&Sha256::digest(reviewed)),
            approved_at: now,
            expires_at: now
                .checked_add(APPROVAL_LIFETIME_SECONDS)
                .ok_or("synthetic Director approval expiration overflow")?,
            issuance,
        })
    }

    fn render(&self) -> Result<Vec<u8>> {
        let mut canonical = serde_json::to_vec(self)?;
        canonical.push(b'\n');
        if canonical.len() > MAX_APPROVAL_BYTES {
            return Err("synthetic Director approval exceeds its size limit".into());
        }
        Ok(canonical)
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_APPROVAL_BYTES {
            return Err("synthetic Director approval exceeds its size limit".into());
        }
        let approval: Self =
            serde_json::from_slice(bytes).map_err(|_| "invalid synthetic Director approval")?;
        if approval.schema != APPROVAL_SCHEMA || approval.render()? != bytes {
            return Err("synthetic Director approval is noncanonical or unsupported".into());
        }
        Ok(approval)
    }

    fn verify(
        &self,
        identity: [u8; 16],
        profile: ProfileKind,
        reviewed: &[u8],
        now: u64,
    ) -> Result<()> {
        self.verify_for(
            ApprovalScope::SyntheticDeploymentDirectorApproval,
            identity,
            profile,
            reviewed,
            now,
        )
    }

    fn verify_for(
        &self,
        scope: ApprovalScope,
        identity: [u8; 16],
        profile: ProfileKind,
        reviewed: &[u8],
        now: u64,
    ) -> Result<()> {
        if !self.matches_recipient(scope, identity, profile)
            || self.handoff_sha256 != digest_hex(&Sha256::digest(reviewed))
            || self.issuance.is_some()
                != (scope == ApprovalScope::NativeQualificationCandidateDirectorApproval)
        {
            return Err("synthetic Director approval differs from this reviewed deployment".into());
        }
        if !self.valid_at(now) {
            return Err("synthetic Director approval is stale or has an invalid lifetime".into());
        }
        Ok(())
    }

    fn matches_recipient(
        &self,
        scope: ApprovalScope,
        identity: [u8; 16],
        profile: ProfileKind,
    ) -> bool {
        self.scope == scope && self.profile == profile && self.director == digest_hex(&identity)
    }

    fn valid_at(&self, now: u64) -> bool {
        now >= self.approved_at
            && now < self.expires_at
            && self.expires_at.checked_sub(self.approved_at) == Some(APPROVAL_LIFETIME_SECONDS)
    }
}

fn approval_record(state: &Path, profile: ProfileKind) -> PathBuf {
    state.join(match profile {
        ProfileKind::Native => "synthetic-deployment-approval-native.json",
        ProfileKind::Codex => "synthetic-deployment-approval-codex.json",
        ProfileKind::Assembly => "synthetic-deployment-approval-assembly.json",
    })
}

fn read_approval(path: &Path) -> Result<DirectorApproval> {
    read_optional_approval(path)?.ok_or_else(|| "synthetic Director approval is missing".into())
}

fn read_optional_approval(path: &Path) -> Result<Option<DirectorApproval>> {
    let Some(file) = director::open_record(path)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take((MAX_APPROVAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    Ok(Some(DirectorApproval::decode(&bytes)?))
}

fn write_approval(state: &Path, path: &Path, approval: &DirectorApproval) -> Result<()> {
    // An explicit approval replaces the previous one for the selected profile.
    // Refuse unsafe existing paths and publish the new private record atomically.
    director::open_record(path)?;
    let mut staged = tempfile::NamedTempFile::new_in(state)?;
    staged.write_all(&approval.render()?)?;
    staged.as_file().sync_all()?;
    staged.persist(path)?;
    File::open(state)?.sync_all()?;
    Ok(())
}

fn epoch_seconds() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

struct ArchivedHandoff {
    release: InstalledRelease,
    policy: u32,
}

fn verify_archived(directory: &Path, publisher: &Path, reviewer: &Path) -> Result<ArchivedHandoff> {
    let (review, bytes) = Handoff::read_canonical(&directory.join("handoff.json"))?;
    let publisher = package_release::trusted_public(publisher)?;
    let reviewer = package_release::trusted_public(reviewer)?;
    if publisher == reviewer {
        return Err("synthetic handoff requires distinct publisher and reviewer keys".into());
    }
    let signature = package_release::read_signature(&directory.join("handoff.sig"))?;
    package_release::verify_detached(&reviewer, &bytes, &signature)
        .map_err(|_| "invalid synthetic handoff reviewer signature")?;
    let release = package_release::verify_archived_handoff_release(directory, &publisher)?;
    if release != review.release || !review.host.matches_release_platform(&release.platform) {
        return Err("archived publisher release differs from signed handoff".into());
    }
    if digest_hex(&Sha256::digest(publisher)) != review.publisher_key_sha256
        || digest_hex(&Sha256::digest(reviewer)) != review.reviewer_key_sha256
    {
        return Err("archived signing key fingerprint differs from signed handoff".into());
    }
    conformance::check_archived_handoff_evidence(
        directory,
        &review.profiles,
        &review.host,
        &review.installation,
        &review.director,
        review.policy,
        &release.inventory_sha256,
    )?;
    Ok(ArchivedHandoff {
        release,
        policy: review.policy,
    })
}

struct ArchivedPackage<'a> {
    evidence: &'a Path,
    archive: &'a Path,
    publisher: &'a Path,
    reviewer: &'a Path,
}

fn verify_archived_pair(
    linux: ArchivedPackage<'_>,
    macos: ArchivedPackage<'_>,
) -> Result<(String, u32)> {
    let linux_handoff = verify_archived(linux.evidence, linux.publisher, linux.reviewer)?;
    let macos_handoff = verify_archived(macos.evidence, macos.publisher, macos.reviewer)?;
    if linux_handoff.release.platform != "linux-x86_64"
        || macos_handoff.release.platform != "macos-arm64"
    {
        return Err("archived pair requires Linux x86-64 followed by Apple-silicon macOS".into());
    }
    if linux_handoff.release.source_sha256 != macos_handoff.release.source_sha256 {
        return Err("archived handoffs have different reviewed source fingerprints".into());
    }
    if linux_handoff.policy != macos_handoff.policy {
        return Err("archived handoffs have different conformance policies".into());
    }
    package_release::verify_archived_package(linux.archive, &linux_handoff.release)?;
    package_release::verify_archived_package(macos.archive, &macos_handoff.release)?;
    Ok((linux_handoff.release.source_sha256, linux_handoff.policy))
}

pub(crate) fn command(args: &[OsString]) -> Result<()> {
    match args {
        [verb, tail @ ..] if verb == "candidate" => candidate::command(tail),
        [verb, state, publisher, reviewer] if verb == "preview" => {
            let publisher = package_release::trusted_public(Path::new(publisher))?;
            let reviewer = package_release::trusted_public(Path::new(reviewer))?;
            let review = sample(Path::new(state), &publisher, &reviewer, None)?;
            io::stdout().lock().write_all(&review.render()?)?;
            Ok(())
        }
        [verb, private, reviewed, signature] if verb == "sign-synthetic" => {
            let (review, bytes) = Handoff::read(Path::new(reviewed))?;
            if review.publisher_key_sha256 == review.reviewer_key_sha256 {
                return Err(
                    "synthetic handoff requires distinct publisher and reviewer keys".into(),
                );
            }
            package_release::sign_detached_for(
                Path::new(private),
                &bytes,
                Path::new(signature),
                Some(&review.reviewer_key_sha256),
            )
        }
        [verb, state, publisher, reviewer, reviewed, signature] if verb == "verify" => {
            let (review, bytes) = Handoff::read(Path::new(reviewed))?;
            let publisher = package_release::trusted_public(Path::new(publisher))?;
            let reviewer = package_release::trusted_public(Path::new(reviewer))?;
            let signature = package_release::read_signature(Path::new(signature))?;
            package_release::verify_detached(&reviewer, &bytes, &signature)
                .map_err(|_| "invalid synthetic handoff reviewer signature")?;
            let current = sample(
                Path::new(state),
                &publisher,
                &reviewer,
                Some(&review.director),
            )?;
            if current.render()? != bytes {
                return Err(
                    "signed handoff differs from the current deployment or conformance evidence"
                        .into(),
                );
            }
            println!(
                "Verified signed synthetic deployment handoff. Protected operation remains disabled."
            );
            Ok(())
        }
        [
            verb,
            state,
            profile,
            publisher,
            reviewer,
            reviewed,
            signature,
        ] if verb == "approve" || verb == "verify-approval" => {
            let approve = verb == "approve";
            let profile = ProfileKind::parse(profile)?;
            let (review, bytes) = Handoff::read(Path::new(reviewed))?;
            let publisher = package_release::trusted_public(Path::new(publisher))?;
            let reviewer = package_release::trusted_public(Path::new(reviewer))?;
            let signature = package_release::read_signature(Path::new(signature))?;
            package_release::verify_detached(&reviewer, &bytes, &signature)
                .map_err(|_| "invalid synthetic handoff reviewer signature")?;
            director::with_verified_state(Path::new(state), approve, |path, identity| {
                let (current, installation) = sample_for_director(
                    path,
                    identity,
                    &publisher,
                    &reviewer,
                    Some(&review.director),
                )?;
                if current.render()? != bytes {
                    return Err(
                        "signed handoff differs from the current deployment or conformance evidence"
                            .into(),
                    );
                }
                let record = approval_record(path, profile);
                installation.generation.require_current()?;
                if approve {
                    let approval =
                        DirectorApproval::issue(identity, profile, &bytes, epoch_seconds()?)?;
                    write_approval(path, &record, &approval)?;
                    println!(
                        "Recorded synthetic Director deployment approval. Protected operation remains disabled."
                    );
                } else {
                    read_approval(&record)?.verify(identity, profile, &bytes, epoch_seconds()?)?;
                    println!(
                        "Verified synthetic Director deployment approval. Protected operation remains disabled."
                    );
                }
                Ok(())
            })
        }
        [verb, directory, publisher, reviewer] if verb == "verify-archived" => {
            verify_archived(
                Path::new(directory),
                Path::new(publisher),
                Path::new(reviewer),
            )?;
            println!(
                "Verified archived signed synthetic handoff. Protected operation remains disabled."
            );
            Ok(())
        }
        [verb, directory, archive, publisher, reviewer] if verb == "verify-archived-package" => {
            let handoff = verify_archived(
                Path::new(directory),
                Path::new(publisher),
                Path::new(reviewer),
            )?;
            package_release::verify_archived_package(Path::new(archive), &handoff.release)?;
            println!(
                "Verified archived synthetic handoff and package digest. Protected operation remains disabled."
            );
            Ok(())
        }
        [
            verb,
            linux_evidence,
            linux_archive,
            linux_publisher,
            linux_reviewer,
            macos_evidence,
            macos_archive,
            macos_publisher,
            macos_reviewer,
        ] if verb == "verify-archived-pair" => {
            let (source, policy) = verify_archived_pair(
                ArchivedPackage {
                    evidence: Path::new(linux_evidence),
                    archive: Path::new(linux_archive),
                    publisher: Path::new(linux_publisher),
                    reviewer: Path::new(linux_reviewer),
                },
                ArchivedPackage {
                    evidence: Path::new(macos_evidence),
                    archive: Path::new(macos_archive),
                    publisher: Path::new(macos_publisher),
                    reviewer: Path::new(macos_reviewer),
                },
            )?;
            println!(
                "Verified matching archived synthetic handoffs and package digests for Linux x86-64 and Apple-silicon macOS."
            );
            println!("Source SHA-256 {source} | Conformance policy {policy}");
            println!("Historical evidence only. This check grants no protected operation.");
            Ok(())
        }
        _ => Err("invalid synthetic handoff command; see area51 --help".into()),
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink, path::Path};

    use serde_json::json;

    use super::*;

    struct Fixture {
        directory: PathBuf,
        archive: PathBuf,
        publisher: PathBuf,
        reviewer: PathBuf,
        reviewer_key: PathBuf,
        review: Handoff,
    }

    impl Fixture {
        fn package(&self) -> ArchivedPackage<'_> {
            ArchivedPackage {
                evidence: &self.directory,
                archive: &self.archive,
                publisher: &self.publisher,
                reviewer: &self.reviewer,
            }
        }
    }

    fn key(root: &Path, name: &str) -> Result<(PathBuf, PathBuf)> {
        let private = root.join(format!("{name}.key"));
        let public = root.join(format!("{name}.pub"));
        package_release::command(&[
            "keygen-synthetic".into(),
            private.as_os_str().into(),
            public.as_os_str().into(),
        ])?;
        Ok((private, public))
    }

    fn fingerprint(path: &Path) -> Result<String> {
        Ok(digest_hex(&Sha256::digest(
            package_release::trusted_public(path)?,
        )))
    }

    fn write_handoff(directory: &Path, reviewer_key: &Path, review: &Handoff) -> Result<Vec<u8>> {
        let bytes = review.render()?;
        let signature = directory.join("handoff.sig");
        if signature.exists() {
            fs::remove_file(&signature)?;
        }
        fs::write(directory.join("handoff.json"), &bytes)?;
        package_release::sign_detached(reviewer_key, &bytes, &signature)?;
        Ok(bytes)
    }

    fn fixture(
        parent: &Path,
        name: &str,
        platform: &str,
        source: String,
        policy: u32,
    ) -> Result<Fixture> {
        let root = parent.join(name);
        let directory = root.join("evidence");
        fs::create_dir_all(&directory)?;
        let (publisher_key, publisher) = key(&root, "publisher")?;
        let (reviewer_key, reviewer) = key(&root, "reviewer")?;
        let (os, arch) = match platform {
            "linux-x86_64" => ("linux", "x86_64"),
            "macos-arm64" => ("macos", "aarch64"),
            _ => panic!("unsupported fixture platform"),
        };
        let archive_path = root.join("archive.tar.gz");
        let archive_bytes = format!("synthetic archive {name} {platform}");
        fs::write(&archive_path, &archive_bytes)?;
        let archive = digest_hex(&Sha256::digest(archive_bytes.as_bytes()));
        let inventory =
            format!("AREA51 synthetic package v2\nplatform {platform}\nsource-sha256 {source}\n");
        let inventory_digest = <[u8; 32]>::from(Sha256::digest(inventory.as_bytes()));
        let inventory_sha256 = digest_hex(&inventory_digest);
        fs::write(directory.join("PACKAGE-MANIFEST"), &inventory)?;
        let publisher_metadata = directory.join(".area51-release");
        let publisher_signature = directory.join(".area51-release.sig");
        let predecessor = "33".repeat(32);
        let release = format!(
            "AREA51 synthetic release v2\nplatform {platform}\nsource-sha256 {source}\narchive-sha256 {archive}\ninventory-sha256 {inventory_sha256}\nsequence 2\nprevious-sha256 {predecessor}\n"
        );
        fs::write(&publisher_metadata, &release)?;
        package_release::sign_detached(&publisher_key, release.as_bytes(), &publisher_signature)?;

        let host = json!({
            "os":os, "arch":arch, "product_version":"retired", "kernel_release":"historical",
            "kernel_build":"historical", "boot_session":"unavailable",
        });
        let installation = Path::new("/missing-synthetic-installation");
        let director = [42_u8; 16];
        let configuration = json!({
            "name":"historical-synthetic-configuration", "vcpus":1, "memory_mib":128,
            "filesystem":"private", "network":"denied", "broker_port":null,
            "time_limit":"reviewed historical profile", "host_confinement":"historical",
        });
        let mut profiles = Vec::new();
        for (kind, filename) in [
            ("native", "conformance.json"),
            ("codex", "conformance-codex.json"),
            ("assembly", "conformance-assembly.json"),
        ] {
            let checks = [format!("archived-{kind}-check")];
            let contents = serde_json::to_vec(&json!({
                "schema":5, "kind":kind, "policy":policy, "scope":"synthetic-only",
                "director":director, "collected_at":1, "passed_checks":checks,
                "binding":{
                    "host":host, "backend":"historical", "installation":installation,
                    "package_manifest":inventory_digest, "executable":([1_u8; 32]),
                    "runtime":([2_u8; 32]), "firmware":([3_u8; 32]), "guest_worker":([4_u8; 32]),
                    "managed_files":[], "profile":configuration, "payload_digest":null,
                },
            }))?;
            fs::write(directory.join(filename), &contents)?;
            profiles.push(serde_json::from_value(json!({
                "kind":kind, "collected_at":1, "passed_checks":checks,
                "configuration":configuration, "evidence_sha256":digest_hex(&Sha256::digest(&contents)),
            }))?);
        }

        let review = Handoff {
            schema: SCHEMA,
            scope: Scope::SyntheticHandoff,
            policy,
            director: digest_hex(&director),
            state_directory: Path::new("/missing-synthetic-director").into(),
            installation: installation.into(),
            host: serde_json::from_value(host)?,
            release: InstalledRelease {
                platform: platform.into(),
                source_sha256: source,
                archive_sha256: archive,
                inventory_sha256,
                metadata_sha256: digest_hex(&Sha256::digest(release.as_bytes())),
                sequence: 2,
            },
            publisher_key_sha256: fingerprint(publisher.as_path())?,
            reviewer_key_sha256: fingerprint(reviewer.as_path())?,
            profiles,
        };
        write_handoff(&directory, &reviewer_key, &review)?;
        Ok(Fixture {
            directory,
            archive: archive_path,
            publisher,
            reviewer,
            reviewer_key,
            review,
        })
    }

    #[test]
    fn director_approval_is_exact_profile_bound_and_expiring() -> Result<()> {
        let root = tempfile::tempdir()?;
        let state = root.path().join("state");
        director::report(Some(&state), true)?;
        director::with_verified_state(&state, true, |path, identity| {
            let profile = ProfileKind::Native;
            let now = 10_000;
            let reviewed = b"synthetic signed review";
            let record = approval_record(path, profile);
            assert!(read_approval(&record).is_err());
            let approval = DirectorApproval::issue(identity, profile, reviewed, now)?;
            write_approval(path, &record, &approval)?;
            let mut read = read_approval(&record)?;
            read.verify(identity, profile, reviewed, now)?;
            read.verify(identity, profile, reviewed, approval.expires_at - 1)?;
            assert!(
                read.verify(identity, profile, reviewed, approval.expires_at)
                    .is_err()
            );
            assert!(read.verify(identity, profile, reviewed, now - 1).is_err());
            assert!(read.verify([0; 16], profile, reviewed, now).is_err());
            assert!(
                read.verify(identity, ProfileKind::Codex, reviewed, now)
                    .is_err()
            );
            assert!(
                read.verify(identity, profile, b"changed review", now)
                    .is_err()
            );
            assert!(read_approval(&approval_record(path, ProfileKind::Codex)).is_err());

            let bytes = approval.render()?;
            assert!(DirectorApproval::decode(&[bytes.as_slice(), b" "].concat()).is_err());
            let wrong_scope = String::from_utf8(bytes)?.replace(
                "synthetic-deployment-director-approval",
                "protected-deployment-director-approval",
            );
            assert!(DirectorApproval::decode(wrong_scope.as_bytes()).is_err());
            read.expires_at += 1;
            assert!(read.verify(identity, profile, reviewed, now).is_err());
            fs::remove_file(&record)?;
            symlink(path.join("director.json"), &record)?;
            assert!(write_approval(path, &record, &approval).is_err());
            Ok(())
        })
    }

    #[test]
    fn director_approval_rejects_wrong_reviewer_before_writing() -> Result<()> {
        let root = tempfile::tempdir()?;
        let state = root.path().join("state");
        director::report(Some(&state), true)?;
        let platform = if cfg!(target_os = "macos") {
            "macos-arm64"
        } else {
            "linux-x86_64"
        };
        let fixture = fixture(
            root.path(),
            "signed",
            platform,
            "11".repeat(32),
            conformance::POLICY,
        )?;
        let args = [
            "approve".into(),
            state.as_os_str().into(),
            "native".into(),
            fixture.publisher.as_os_str().into(),
            fixture.publisher.as_os_str().into(),
            fixture.directory.join("handoff.json").into_os_string(),
            fixture.directory.join("handoff.sig").into_os_string(),
        ];
        assert_eq!(
            command(&args).unwrap_err().to_string(),
            "invalid synthetic handoff reviewer signature"
        );
        assert!(!approval_record(&state, ProfileKind::Native).exists());
        Ok(())
    }

    #[test]
    fn archived_handoff_checks_exact_signed_historical_evidence_without_live_authority()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        // Use an archived host with a different platform than this verifier and an obsolete time.
        let platform = if cfg!(target_os = "macos") {
            "linux-x86_64"
        } else {
            "macos-arm64"
        };
        let policy = conformance::POLICY - 1;
        let Fixture {
            directory,
            publisher,
            reviewer,
            reviewer_key,
            mut review,
            ..
        } = fixture(root.path(), "historical", platform, "11".repeat(32), policy)?;
        let (_, unrelated) = key(root.path(), "unrelated")?;
        let reviewed = directory.join("handoff.json");
        let inventory = fs::read(directory.join("PACKAGE-MANIFEST"))?;
        let canonical = fs::read(&reviewed)?;
        let write_review = |review: &Handoff| write_handoff(&directory, &reviewer_key, review);
        let verify = |publisher: &Path, reviewer: &Path| {
            verify_archived(&directory, publisher, reviewer).map(|_| ())
        };
        let failed = |message: &str| {
            assert_eq!(
                verify(&publisher, &reviewer).unwrap_err().to_string(),
                message
            );
        };

        verify(&publisher, &reviewer)?;
        assert!(Handoff::read(&reviewed).is_err());
        assert_eq!(
            verify(&unrelated, &reviewer).unwrap_err().to_string(),
            "invalid synthetic publisher signature"
        );
        assert_eq!(
            verify(&publisher, &unrelated).unwrap_err().to_string(),
            "invalid synthetic handoff reviewer signature"
        );
        assert!(verify(&publisher, &publisher).is_err());

        fs::write(&reviewed, review.render()?.strip_suffix(b"\n").unwrap())?;
        failed("synthetic handoff review is noncanonical or uses an unsupported policy");
        review.release.sequence = 3;
        fs::write(&reviewed, review.render()?)?;
        failed("invalid synthetic handoff reviewer signature");
        write_review(&review)?;
        failed("archived publisher release differs from signed handoff");
        review.release.sequence = 2;
        write_review(&review)?;

        let inventory_path = directory.join("PACKAGE-MANIFEST");
        fs::write(&inventory_path, b"altered inventory")?;
        failed("archived package inventory differs from authenticated publisher release");
        fs::write(&inventory_path, &inventory)?;

        let codex = directory.join("conformance-codex.json");
        let codex_bytes = fs::read(&codex)?;
        fs::write(
            &codex,
            fs::read(directory.join("conformance-assembly.json"))?,
        )?;
        failed("archived codex conformance digest differs from signed handoff");
        fs::remove_file(&codex)?;
        assert!(
            verify(&publisher, &reviewer)
                .unwrap_err()
                .to_string()
                .contains("cannot read archived codex conformance evidence")
        );
        fs::write(&codex, codex_bytes)?;
        review.policy += 1;
        write_review(&review)?;
        failed("archived native conformance binding differs from signed handoff");
        review.policy = policy;
        review.profiles.swap(0, 1);
        write_review(&review)?;
        failed("archived handoff requires exactly native, codex and assembly profiles");
        review.profiles.swap(0, 1);
        review.reviewer_key_sha256 = "00".repeat(32);
        write_review(&review)?;
        failed("archived signing key fingerprint differs from signed handoff");
        review.reviewer_key_sha256 = fingerprint(reviewer.as_path())?;
        assert_eq!(write_review(&review)?, canonical);
        verify(&publisher, &reviewer)?;
        assert_eq!(fs::read(&reviewed)?, canonical);
        assert_eq!(fs::read_dir(&directory)?.count(), 8);
        Ok(())
    }

    #[test]
    fn signing_requires_the_reviewed_key_before_creating_a_signature() -> Result<()> {
        let root = tempfile::tempdir()?;
        let fixture = fixture(
            root.path(),
            "release",
            "linux-x86_64",
            "11".repeat(32),
            conformance::POLICY,
        )?;
        let (wrong_key, _) = key(root.path(), "wrong")?;
        let reviewed = fixture.directory.join("handoff.json");
        let output = root.path().join("review.sig");
        let sign = |key: &Path| {
            command(&[
                "sign-synthetic".into(),
                key.as_os_str().into(),
                reviewed.as_os_str().into(),
                output.as_os_str().into(),
            ])
        };
        assert_eq!(
            sign(&wrong_key).unwrap_err().to_string(),
            "synthetic signing key differs from the reviewed key fingerprint"
        );
        assert!(!output.exists());
        sign(&fixture.reviewer_key)?;
        assert_eq!(
            fs::read(output)?,
            fs::read(fixture.directory.join("handoff.sig"))?
        );
        Ok(())
    }

    #[test]
    fn archived_pair_authenticates_both_platforms_and_hashes_both_actual_archives() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = "11".repeat(32);
        let policy = conformance::POLICY - 1;
        let linux = fixture(root.path(), "linux", "linux-x86_64", source.clone(), policy)?;
        let macos = fixture(root.path(), "mac", "macos-arm64", source.clone(), policy)?;
        let other_source = fixture(
            root.path(),
            "other-source",
            "macos-arm64",
            "22".repeat(32),
            policy,
        )?;
        let other_policy = fixture(
            root.path(),
            "other-policy",
            "macos-arm64",
            source.clone(),
            policy + 1,
        )?;

        assert_eq!(
            verify_archived_pair(linux.package(), macos.package())?,
            (source, policy)
        );
        command(&[
            "verify-archived-pair".into(),
            linux.directory.as_os_str().into(),
            linux.archive.as_os_str().into(),
            linux.publisher.as_os_str().into(),
            linux.reviewer.as_os_str().into(),
            macos.directory.as_os_str().into(),
            macos.archive.as_os_str().into(),
            macos.publisher.as_os_str().into(),
            macos.reviewer.as_os_str().into(),
        ])?;
        let single_package = |archive: &Path| {
            command(&[
                "verify-archived-package".into(),
                linux.directory.as_os_str().into(),
                archive.as_os_str().into(),
                linux.publisher.as_os_str().into(),
                linux.reviewer.as_os_str().into(),
            ])
        };
        single_package(&linux.archive)?;
        assert_eq!(
            single_package(&macos.archive).unwrap_err().to_string(),
            "archive SHA-256 differs from the authenticated publisher release"
        );
        assert_eq!(
            verify_archived_pair(macos.package(), linux.package())
                .unwrap_err()
                .to_string(),
            "archived pair requires Linux x86-64 followed by Apple-silicon macOS"
        );
        assert_eq!(
            verify_archived_pair(linux.package(), linux.package())
                .unwrap_err()
                .to_string(),
            "archived pair requires Linux x86-64 followed by Apple-silicon macOS"
        );
        assert_eq!(
            verify_archived_pair(linux.package(), other_source.package())
                .unwrap_err()
                .to_string(),
            "archived handoffs have different reviewed source fingerprints"
        );
        assert_eq!(
            verify_archived_pair(linux.package(), other_policy.package())
                .unwrap_err()
                .to_string(),
            "archived handoffs have different conformance policies"
        );
        let wrong_publisher = ArchivedPackage {
            publisher: &macos.publisher,
            ..linux.package()
        };
        assert_eq!(
            verify_archived_pair(wrong_publisher, macos.package())
                .unwrap_err()
                .to_string(),
            "invalid synthetic publisher signature"
        );
        let wrong_reviewer = ArchivedPackage {
            reviewer: &linux.reviewer,
            ..macos.package()
        };
        assert_eq!(
            verify_archived_pair(linux.package(), wrong_reviewer)
                .unwrap_err()
                .to_string(),
            "invalid synthetic handoff reviewer signature"
        );
        let wrong_archive = ArchivedPackage {
            archive: &macos.archive,
            ..linux.package()
        };
        assert_eq!(
            verify_archived_pair(wrong_archive, macos.package())
                .unwrap_err()
                .to_string(),
            "archive SHA-256 differs from the authenticated publisher release"
        );
        let linux_archive = fs::read(&linux.archive)?;
        let macos_archive = fs::read(&macos.archive)?;
        fs::write(&macos.archive, b"tampered bytes")?;
        assert_eq!(
            verify_archived_pair(linux.package(), macos.package())
                .unwrap_err()
                .to_string(),
            "archive SHA-256 differs from the authenticated publisher release"
        );
        fs::write(&macos.archive, &macos_archive)?;

        let oversized_archive = root.path().join("oversized.tar.gz");
        fs::File::create_new(&oversized_archive)?.set_len(1024 * 1024 * 1024 + 1)?;
        let oversized = ArchivedPackage {
            archive: &oversized_archive,
            ..linux.package()
        };
        assert_eq!(
            verify_archived_pair(oversized, macos.package())
                .unwrap_err()
                .to_string(),
            "archived package exceeds its size limit"
        );
        let symlink_archive = root.path().join("symlink.tar.gz");
        symlink(&linux.archive, &symlink_archive)?;
        let linked = ArchivedPackage {
            archive: &symlink_archive,
            ..linux.package()
        };
        assert!(verify_archived_pair(linked, macos.package()).is_err());

        verify_archived_pair(linux.package(), macos.package())?;
        assert_eq!(fs::read(&linux.archive)?, linux_archive);
        assert_eq!(fs::read(&macos.archive)?, macos_archive);
        assert_eq!(
            fs::read(linux.directory.join("handoff.json"))?,
            linux.review.render()?
        );
        assert_eq!(
            fs::read(macos.directory.join("handoff.json"))?,
            macos.review.render()?
        );
        assert_eq!(fs::read_dir(&linux.directory)?.count(), 8);
        assert_eq!(fs::read_dir(&macos.directory)?.count(), 8);
        Ok(())
    }
}
