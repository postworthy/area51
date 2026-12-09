//! Controlled first-use selection for the built-in synthetic OCI probe.
//! The active pointer is evidence of checking a base, not Assignment authority.

use std::{
    fs::{self, File},
    io::{self, Write},
    os::{fd::AsRawFd, unix::fs::PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Serialize};

use crate::{
    Result,
    conformance::{self, VerifiedNativeInstallation},
    director::VerifiedStateLease,
    krun::OciDiskPin,
    ledger::Scope,
    oci_catalog, oci_layout, oci_materialize, oci_registry,
    package_release::{ReleasePurpose, digest_hex},
    research_reference::current_seconds,
};

const DIRECTORY: &str = "oci-default-v1";
const ACTIVE: &str = "active.json";
const REFRESH_SECONDS: i64 = 24 * 60 * 60;
pub(crate) const HELPER: &str = "umoci-0.4.7-noble.3";
pub(crate) const HELPER_PIN: &str =
    "sha256:1d322e1f1d8b5c23991b76c390fc35d1cabbbac06cd553d0a4eaf37510c75cb8";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Active {
    version: u8,
    director: String,
    installation: String,
    selector: String,
    disk_bytes: u64,
    disk_sha256: String,
    checked_at: i64,
}

pub(crate) struct CheckedCandidate {
    pub(crate) selector: String,
    pub(crate) disk_bytes: u64,
    pub(crate) disk_sha256: String,
}

/// Read checked preparation evidence only. It is never launch authority.
pub(crate) fn checked_candidate(
    lease: &VerifiedStateLease,
    installation: &str,
) -> Result<CheckedCandidate> {
    oci_registry::require_online(lease)?;
    let dir = lease.path.join(DIRECTORY);
    oci_layout::private_directory(&dir, false).map_err(|error| {
        if missing(error.as_ref()) {
            "prepare the default OCI base before reviewing its catalog selection".into()
        } else {
            error
        }
    })?;
    let image = open_active(&dir, lease.identity)?
        .ok_or("prepare the default OCI base before reviewing its catalog selection")?;
    if !image.current_installation(installation) {
        return Err(
            "the default OCI base must be checked on this installation before catalog review"
                .into(),
        );
    }
    allowed(&dir, image.manifest()?)?;
    Ok(CheckedCandidate {
        selector: image.selector,
        disk_bytes: image.disk_bytes,
        disk_sha256: image.disk_sha256,
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResearchRuntime {
    profile: String,
    pub(crate) installation: String,
    pub(crate) manifest: String,
    selector: String,
    disk_bytes: u64,
    disk_sha256: String,
}

pub(crate) fn research_snapshot(
    state: &Path,
    director: [u8; 16],
    scope: Scope<&str>,
) -> Result<ResearchRuntime> {
    let installation = conformance::installed_native()?;
    let generation = digest_hex(&installation.manifest_digest);
    let lease = authority(state, director, false)?;
    let dir = lease.path.join(DIRECTORY);
    oci_layout::private_directory(&dir, false)?;
    let image = open_active(&dir, director)?
        .ok_or("no qualified default OCI base; run the default image probe first")?;
    if !image.current_installation(&generation) {
        return Err(
            "the default OCI base must be checked on this installation before Research".into(),
        );
    }
    let manifest = image.manifest()?.to_owned();
    require_allowed(&lease, &manifest)?;
    let (pin, _) = oci_catalog::default_backing(&lease, scope, &image.selector)?;
    image.require_disk(pin)?;
    Ok(ResearchRuntime {
        profile: "synthetic-debian-stable-slim-amd64-research-v1".into(),
        installation: generation,
        manifest,
        selector: image.selector,
        disk_bytes: pin.bytes,
        disk_sha256: digest_hex(&pin.sha256),
    })
}

// The caller can run the fixed diagnostic in a child with discarded stdout,
// so the exact observation preview is the only object on its stdout.
pub(crate) fn research_base_needs_check(state: &Path, director: [u8; 16]) -> Result<bool> {
    let installation = conformance::installed_native()?;
    let generation = digest_hex(&installation.manifest_digest);
    let lease = authority(state, director, false)?;
    let directory = lease.path.join(DIRECTORY);
    if let Err(error) = oci_layout::private_directory(&directory, false) {
        if missing(error.as_ref()) {
            return Ok(true);
        }
        return Err(error);
    }
    let Some(active) = open_active(&directory, director)? else {
        return Ok(true);
    };
    Ok(!active.current_installation(&generation)
        || active.refresh_due(current_seconds()?)
        || allowed(&directory, active.manifest()?).is_err())
}

impl ResearchRuntime {
    pub(crate) fn open(
        &self,
        lease: &VerifiedStateLease,
        scope: Scope<&str>,
    ) -> Result<(OciDiskPin, File)> {
        require_allowed(lease, &self.manifest)?;
        if oci_layout::split_intake_selector(&self.selector)?.0 != self.manifest {
            return Err("Research runtime selector differs from the reviewed manifest".into());
        }
        let (pin, file) = oci_catalog::default_backing(lease, scope, &self.selector)?;
        if pin.bytes != self.disk_bytes || digest_hex(&pin.sha256) != self.disk_sha256 {
            return Err("Research OCI backing has changed since preview".into());
        }
        Ok((pin, file))
    }
}

impl Active {
    fn manifest(&self) -> Result<&str> {
        let (manifest, hub) = oci_layout::split_intake_selector(&self.selector)?;
        if hub.is_none() {
            return Err("default OCI cache is missing the exact public source".into());
        }
        Ok(manifest)
    }

    fn current_installation(&self, installation: &str) -> bool {
        self.installation == installation
    }

    fn refresh_due(&self, now: i64) -> bool {
        now < self.checked_at || now.saturating_sub(self.checked_at) >= REFRESH_SECONDS
    }

    fn require_disk(&self, pin: OciDiskPin) -> Result<()> {
        if self.disk_bytes != pin.bytes || self.disk_sha256 != digest_hex(&pin.sha256) {
            return Err("default OCI backing differs from the verified active generation".into());
        }
        Ok(())
    }
}

fn missing(error: &(dyn std::error::Error + 'static)) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() == io::ErrorKind::NotFound)
}

fn allowed(directory: &Path, manifest: &str) -> Result<()> {
    let name = format!("revoked-{}", oci_layout::sha256_component(manifest)?);
    match fs::symlink_metadata(directory.join(name)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
        Ok(_) => Err("default OCI manifest has been revoked".into()),
    }
}

pub(crate) fn require_allowed(lease: &VerifiedStateLease, manifest: &str) -> Result<()> {
    oci_registry::require_online(lease)?;
    let directory = lease.path.join(DIRECTORY);
    oci_layout::private_directory(&directory, false)?;
    allowed(&directory, manifest)
}

fn acquire(state: &Path) -> Result<(PathBuf, [u8; 16], File)> {
    let authority = VerifiedStateLease::acquire(state, true)?;
    oci_registry::require_online(&authority)?;
    let directory = authority.path.join(DIRECTORY);
    let lock = oci_layout::private_directory(&directory, true)?;
    let director = authority.identity;
    // Do not wait for the refresh lock while holding the Director state lock.
    drop(authority);
    // SAFETY: this is our owner-private cache directory on the local host.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok((directory, director, lock))
}

fn authority(state: &Path, director: [u8; 16], exclusive: bool) -> Result<VerifiedStateLease> {
    let lease = VerifiedStateLease::acquire(state, exclusive)?;
    if lease.identity != director {
        return Err("default OCI cache belongs to another Director".into());
    }
    oci_registry::require_online(&lease)?;
    Ok(lease)
}

fn open_active(directory: &Path, director: [u8; 16]) -> Result<Option<Active>> {
    let bytes = match crate::director_assignment::read_file(&directory.join(ACTIVE), 4096) {
        Ok(value) => value,
        Err(error) if missing(error.as_ref()) => return Ok(None),
        Err(error) => return Err(error),
    };
    let active: Active = serde_json::from_slice(&bytes)?;
    active.manifest()?;
    if active.version != 1 || active.director != digest_hex(&director) || active.checked_at <= 0 {
        return Err("invalid default OCI generation".into());
    }
    Ok(Some(active))
}

fn publish(directory: &Path, active: &Active) -> Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(directory)?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    serde_json::to_writer(&mut temp, active)?;
    temp.write_all(b"\n")?;
    temp.as_file().sync_all()?;
    temp.persist(directory.join(ACTIVE))?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

pub(crate) fn revoke(state: &Path, manifest: &str) -> Result<()> {
    let lease = VerifiedStateLease::acquire(state, true)?;
    let hex = oci_layout::sha256_component(manifest)?;
    let directory = lease.path.join(DIRECTORY);
    let handle = oci_layout::private_directory(&directory, true)?;
    oci_layout::write_new(&directory.join(format!("revoked-{hex}")), b"revoked\n")?;
    handle.sync_all()?;
    File::open(&lease.path)?.sync_all()?;
    Ok(())
}

fn ensure_backing(
    state: &Path,
    director: [u8; 16],
    scope: Scope<&str>,
    selector: &str,
    installation: &VerifiedNativeInstallation,
) -> Result<()> {
    let lease = authority(state, director, false)?;
    match oci_catalog::default_backing(&lease, scope, selector) {
        Ok(_) => return Ok(()),
        Err(error) if missing(error.as_ref()) => {}
        Err(error) => return Err(error),
    }
    drop(lease);
    oci_materialize::prepare(
        state,
        selector,
        "linux/amd64",
        &installation.path.join("runtime").join(HELPER),
        HELPER_PIN,
        &mut io::sink(),
    )
}

fn probe(
    lease: VerifiedStateLease,
    scope: Scope<&str>,
    selector: &str,
    expected: Option<&Active>,
) -> Result<(OciDiskPin, Duration)> {
    let manifest = oci_layout::split_intake_selector(selector)?.0;
    require_allowed(&lease, manifest)?;
    let (pin, file) = oci_catalog::default_backing(&lease, scope, selector)?;
    if let Some(expected) = expected {
        expected.require_disk(pin)?;
    }
    let state = lease.path.clone();
    let director = lease.identity;
    drop(lease);
    let elapsed = crate::poc::probe_default_oci(&state, director, scope, manifest, &file, pin)?;
    Ok((pin, elapsed))
}

fn activate_if_checked(
    directory: &Path,
    director: [u8; 16],
    installation: String,
    selector: String,
    verify: impl FnOnce(&str) -> Result<(VerifiedStateLease, OciDiskPin, Duration)>,
) -> Result<(Active, Duration)> {
    let manifest = oci_layout::split_intake_selector(&selector)?.0;
    let (lease, pin, elapsed) = verify(&selector)?;
    if lease.identity != director || directory != lease.path.join(DIRECTORY) {
        return Err("default OCI promotion crossed Director state".into());
    }
    oci_registry::require_online(&lease)?;
    allowed(directory, manifest)?;
    let active = Active {
        version: 1,
        director: digest_hex(&director),
        installation,
        selector,
        disk_bytes: pin.bytes,
        disk_sha256: digest_hex(&pin.sha256),
        checked_at: current_seconds()?,
    };
    publish(directory, &active)?;
    Ok((active, elapsed))
}

pub(crate) fn run(state: &Path, scope: Scope<&str>, out: &mut dyn Write) -> Result<()> {
    let installation = conformance::installed_native()?;
    if installation.purpose != ReleasePurpose::Synthetic {
        return Err("automatic OCI selection is only available for the synthetic probe".into());
    }
    let helper = installation.path.join("runtime").join(HELPER);
    if !fs::symlink_metadata(helper).is_ok_and(|file| file.is_file()) {
        return Err(
            "default OCI probe needs a synthetic installation with its pinned unpacker".into(),
        );
    }
    let generation = digest_hex(&installation.manifest_digest);
    let (directory, director, _serial) = acquire(state)?;
    {
        let lease = authority(state, director, false)?;
        crate::ledger::Ledger::open_director_read_only(&lease.path)?.require_cell(scope)?;
    }
    let now = current_seconds()?;
    let mut active = open_active(&directory, director)?;
    let usable = active.as_ref().filter(|image| {
        image.current_installation(&generation)
            && image
                .manifest()
                .is_ok_and(|manifest| allowed(&directory, manifest).is_ok())
    });
    if let Some(image) = usable.filter(|image| !image.refresh_due(now)) {
        let lease = authority(state, director, false)?;
        let (_, elapsed) = probe(lease, scope, &image.selector, Some(image))?;
        return report(out, image.manifest()?, elapsed, "verified-cache");
    }
    let refreshed = (|| -> Result<_> {
        let selected = oci_registry::fetch_default(
            state,
            usable.map(Active::manifest).transpose()?,
            |lease, manifest| {
                if lease.identity != director {
                    return Err("default OCI resolution crossed Director state".into());
                }
                allowed(&directory, manifest)
            },
        )?;
        let unchanged = selected.is_none();
        let selector = if let Some(selected) = selected {
            ensure_backing(state, director, scope, &selected, &installation)?;
            selected
        } else {
            usable
                .ok_or("default OCI resolver omitted the initial candidate")?
                .selector
                .clone()
        };
        let (result, elapsed) =
            activate_if_checked(&directory, director, generation, selector, |selector| {
                let lease = authority(state, director, false)?;
                let (pin, elapsed) = probe(lease, scope, selector, usable.filter(|_| unchanged))?;
                let lease = authority(state, director, true)?;
                installation.generation.require_current()?;
                // Re-bind the exact disk after reacquiring the writer lease.
                let (current, _) = oci_catalog::default_backing(&lease, scope, selector)?;
                if current.bytes != pin.bytes || current.sha256 != pin.sha256 {
                    return Err(
                        "default OCI candidate backing changed after its guest check".into(),
                    );
                }
                Ok((lease, pin, elapsed))
            })?;
        Ok((
            result,
            elapsed,
            if unchanged {
                "refresh-unchanged"
            } else {
                "verified-promotion"
            },
        ))
    })();
    match refreshed {
        Ok((image, elapsed, reason)) => report(out, image.manifest()?, elapsed, reason),
        Err(error) if usable.is_none() => Err(error),
        Err(_) => {
            let previous = active.take().ok_or("default OCI cache is empty")?;
            let lease = authority(state, director, false)?;
            let (_, elapsed) = probe(lease, scope, &previous.selector, Some(&previous))?;
            report(
                out,
                previous.manifest()?,
                elapsed,
                "refresh-failed-kept-cache",
            )
        }
    }
}

fn report(out: &mut dyn Write, manifest: &str, elapsed: Duration, source: &str) -> Result<()> {
    writeln!(
        out,
        "Official default OCI | {source} | image {manifest} | broker reply in {elapsed:?} | guest reaped"
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn active(director: [u8; 16], checked_at: i64) -> Active {
        Active {
            version: 1,
            director: digest_hex(&director),
            installation: "reviewed installation".into(),
            selector: format!("sha256:{}@hub:{}", "b".repeat(64), "e".repeat(64)),
            disk_bytes: 150 * 1024 * 1024,
            disk_sha256: "d".repeat(64),
            checked_at,
        }
    }

    #[test]
    fn changed_tag_candidate_does_not_replace_prior_generation_on_failed_check() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let state = temp.path().join("state");
        crate::director::report(Some(&state), true)?;
        let (directory, director, _guard) = acquire(&state)?;
        let previous = active(director, 100);
        publish(&directory, &previous)?;
        let exact = fs::read(directory.join(ACTIVE))?;
        let changed = format!("sha256:{}@hub:{}", "c".repeat(64), "f".repeat(64));
        let installed = previous.installation.clone();
        let attempted = activate_if_checked(
            &directory,
            director,
            installed.clone(),
            changed.clone(),
            |selector| {
                assert_ne!(
                    oci_layout::split_intake_selector(selector)?.0,
                    previous.manifest()?
                );
                Err("synthetic candidate guest did not answer its profile challenge".into())
            },
        );
        assert!(
            attempted
                .err()
                .is_some_and(|error| error.to_string().contains("profile challenge"))
        );
        assert_eq!(fs::read(directory.join(ACTIVE))?, exact);
        let (new, _) = activate_if_checked(&directory, director, installed, changed, |_| {
            Ok((
                authority(&state, director, true)?,
                OciDiskPin {
                    bytes: 160 * 1024 * 1024,
                    sha256: [0xcc; 32],
                },
                Duration::ZERO,
            ))
        })?;
        let current = open_active(&directory, director)?.unwrap();
        assert_ne!(current.manifest()?, previous.manifest()?);
        assert_eq!(current.manifest()?, new.manifest()?);
        Ok(())
    }

    #[test]
    fn freshness_binding_and_clock_rollback_are_deterministic() -> Result<()> {
        let image = active([0; 16], 100);
        assert!(!image.refresh_due(100 + REFRESH_SECONDS - 1));
        assert!(image.refresh_due(100 + REFRESH_SECONDS));
        assert!(image.refresh_due(99));
        assert!(image.current_installation("reviewed installation"));
        assert!(!image.current_installation("different package"));
        image.require_disk(OciDiskPin {
            bytes: image.disk_bytes,
            sha256: [0xdd; 32],
        })?;
        assert!(
            image
                .require_disk(OciDiskPin {
                    bytes: image.disk_bytes,
                    sha256: [0; 32]
                })
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn revoked_manifest_and_offline_policy_are_independent_of_pointer() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let state = temp.path().join("state");
        crate::director::report(Some(&state), true)?;
        let (directory, director, lock) = acquire(&state)?;
        let image = active(director, 100);
        let manifest = image.manifest()?;
        assert!(open_active(&directory, director)?.is_none());
        publish(&directory, &image)?;
        assert!(open_active(&directory, [1; 16]).is_err());
        allowed(&directory, manifest)?;
        revoke(&state, manifest)?;
        assert!(allowed(&directory, manifest).is_err());
        assert!(revoke(&state, manifest).is_err());
        let bytes = fs::read(directory.join(ACTIVE))?;
        assert_eq!(
            open_active(&directory, director)?.unwrap().manifest()?,
            manifest
        );
        drop(lock);
        oci_registry::policy(&state, Some("offline-only"), &mut io::sink())?;
        assert!(acquire(&state).is_err());
        assert_eq!(bytes, fs::read(directory.join(ACTIVE))?);
        Ok(())
    }

    #[test]
    fn checked_catalog_candidate_tracks_refresh_but_old_pin_keeps_its_own_revocation() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let state = temp.path().join("state");
        crate::director::report(Some(&state), true)?;
        let (directory, director, lock) = acquire(&state)?;
        let old = active(director, 100);
        let mut new = active(director, 200);
        new.selector = format!("sha256:{}@hub:{}", "c".repeat(64), "f".repeat(64));
        {
            let lease = authority(&state, director, false)?;
            assert!(checked_candidate(&lease, &old.installation).is_err());
            publish(&directory, &old)?;
            assert!(checked_candidate(&lease, "another installation").is_err());
            let checked = checked_candidate(&lease, &old.installation)?;
            assert_eq!(checked.selector, old.selector);
            assert_eq!(checked.disk_sha256, old.disk_sha256);
            assert_eq!(checked.disk_bytes, old.disk_bytes);
            publish(&directory, &new)?;
            assert_eq!(
                checked_candidate(&lease, &old.installation)?.selector,
                new.selector
            );
            require_allowed(&lease, old.manifest()?)?;
        }
        revoke(&state, old.manifest()?)?;
        {
            let lease = authority(&state, director, false)?;
            assert!(require_allowed(&lease, old.manifest()?).is_err());
            require_allowed(&lease, new.manifest()?)?;
            publish(&directory, &old)?;
            assert!(checked_candidate(&lease, &old.installation).is_err());
        }
        drop(lock);
        oci_registry::policy(&state, Some("offline-only"), &mut io::sink())?;
        let lease = VerifiedStateLease::acquire(&state, false)?;
        assert!(checked_candidate(&lease, &old.installation).is_err());
        assert!(require_allowed(&lease, new.manifest()?).is_err());
        Ok(())
    }
}
