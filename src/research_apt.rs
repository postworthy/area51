//! Attendable Debian policy and acquisition for a previously approved Research
//! input. APT verifies the archive and selects package versions. The host
//! fetches only typed, pinned package objects from the approved origin.

use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, Read, Seek, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use area51::research_packages::{MAX_PACKAGE_BYTES, MAX_PACKAGES, MAX_TOTAL_BYTES};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ureq::http::Uri;

use crate::{
    Result,
    director::VerifiedStateLease,
    director_assignment::read_file,
    oci_catalog::LaunchGate,
    oci_layout::{private_directory, write_new},
    oci_registry,
    package_release::{digest_hex, publish_new_directory, valid_digest},
    research_reference::{ReferenceBinding, current_seconds},
};

pub(crate) const PROFILE: &str = "debian-trixie-main-amd64-v1";
const ORIGIN: &str = "https://deb.debian.org/debian";
const DIRECTORY: &str = "research-apt-v1";
const LIMIT_JSON: usize = 32 * 1024;
const KEY_ID: [&str; 2] = [
    "04B54C3CDCA79751B16BC6B5225629DF75B188BD",
    "41587F7DB8C774BCCF131416762F67A0B2C39DE4",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    expires_at: i64,
    allow: Vec<String>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
enum Identity {
    Reference(ReferenceIdentity),
    Catalog(CatalogIdentity),
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ReferenceIdentity {
    director: String,
    program: String,
    cell: String,
    assignment: u32,
    reference: String,
    reference_revision: u32,
    reference_sha256: String,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CatalogIdentity {
    director: String,
    program: String,
    cell: String,
    parent_review: String,
}

#[derive(Clone, Copy)]
pub(crate) enum Subject<'a> {
    Reference(ReferenceBinding<'a>),
    Catalog(LaunchGate<'a>),
}

impl Subject<'_> {
    fn director(self) -> [u8; 16] {
        match self {
            Self::Reference(binding) => binding.director,
            Self::Catalog(gate) => gate.director,
        }
    }

    fn expires_at(self) -> i64 {
        match self {
            Self::Reference(binding) => binding.expires_at,
            Self::Catalog(gate) => gate.expires_at,
        }
    }

    fn require_current(self, lease: &VerifiedStateLease) -> Result<()> {
        if self.director() != lease.identity {
            return Err("Debian package request crossed Director state".into());
        }
        match self {
            Self::Reference(binding) => {
                binding.validate_time(current_seconds()?)?;
                crate::ledger::Ledger::open_director_read_only(&lease.path)?
                    .require_cell(binding.scope)?;
            }
            Self::Catalog(gate) => {
                gate.require_package_parent(lease)?;
            }
        }
        Ok(())
    }
}

impl Identity {
    fn director(&self) -> &str {
        match self {
            Self::Reference(identity) => &identity.director,
            Self::Catalog(identity) => &identity.director,
        }
    }
}

impl From<Subject<'_>> for Identity {
    fn from(subject: Subject<'_>) -> Self {
        match subject {
            Subject::Reference(binding) => Self::Reference(ReferenceIdentity {
                director: digest_hex(&binding.director),
                program: binding.scope.program.to_owned(),
                cell: binding.scope.cell.to_owned(),
                assignment: binding.assignment,
                reference: binding.reference.name().to_owned(),
                reference_revision: binding.reference.revision(),
                reference_sha256: digest_hex(&binding.digest),
            }),
            Subject::Catalog(gate) => Self::Catalog(CatalogIdentity {
                director: digest_hex(&gate.director),
                program: gate.scope.program.to_owned(),
                cell: gate.scope.cell.to_owned(),
                parent_review: digest_hex(&gate.hash),
            }),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u8,
    source: String,
    identity: Identity,
    expires_at: i64,
    allow: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    packages: Vec<String>,
    justification: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Package {
    pub(crate) name: String,
    pub(crate) archive: String,
    pub(crate) bytes: usize,
    pub(crate) sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Receipt {
    version: u8,
    source: String,
    identity: Identity,
    pub(crate) policy_sha256: String,
    pub(crate) release_sha256: String,
    pub(crate) justification: String,
    pub(crate) packages: Vec<Package>,
}

pub(crate) fn sorted_names(mut names: Vec<String>) -> Result<Vec<String>> {
    if !(1..=MAX_PACKAGES).contains(&names.len())
        || names.iter().any(|n| {
            !(2..=100).contains(&n.len())
                || !n.as_bytes()[0].is_ascii_alphanumeric()
                || !n
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b))
        })
    {
        return Err("Debian policy only accepts bounded, literal package names".into());
    }
    names.sort_unstable();
    if names.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err("Debian package names must be unique".into());
    }
    Ok(names)
}

fn canonical(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(crate) fn review(
    state: &Path,
    subject: Subject<'_>,
    draft: &Path,
    exact: Option<&Path>,
    out: &mut dyn Write,
) -> Result<()> {
    let draft: Draft = serde_json::from_slice(&read_file(draft, LIMIT_JSON)?)?;
    let authority = scoped(state, subject, exact.is_some())?;
    if draft.expires_at <= current_seconds()? || draft.expires_at > subject.expires_at() {
        return Err("Debian package policy must expire within the approved package scope".into());
    }
    let policy = Policy {
        version: 1,
        source: PROFILE.into(),
        identity: subject.into(),
        expires_at: draft.expires_at,
        allow: sorted_names(draft.allow)?,
    };
    let bytes = canonical(&policy)?;
    if let Some(exact) = exact {
        if read_file(exact, LIMIT_JSON)? != bytes {
            return Err("Debian package policy differs from exact Director review".into());
        }
        let root = authority.path.join(DIRECTORY);
        let handle = private_directory(&root, true)?;
        let hash = digest_hex(&Sha256::digest(&bytes));
        write_new(&root.join(format!("policy-{hash}.json")), &bytes)?;
        handle.sync_all()?;
        File::open(&authority.path)?.sync_all()?;
        writeln!(out, "{hash}")?;
    } else {
        out.write_all(&bytes)?;
    }
    Ok(())
}

fn scoped(state: &Path, subject: Subject<'_>, write: bool) -> Result<VerifiedStateLease> {
    let lease = VerifiedStateLease::acquire(state, write)?;
    if lease.identity != subject.director() {
        return Err("Debian package request crossed Director state".into());
    }
    subject.require_current(&lease)?;
    oci_registry::require_online(&lease)?;
    Ok(lease)
}

pub(crate) fn catalog_command(
    state: &Path,
    scope: crate::ledger::Scope<&str>,
    parent: [u8; 32],
    command: CatalogCommand<'_>,
    out: &mut dyn Write,
) -> Result<()> {
    let lease = VerifiedStateLease::acquire(state, false)?;
    let state = lease.path.clone();
    let disk = crate::oci_catalog::authorize(&lease, scope, parent)?;
    disk.gate.require_package_parent(&lease)?;
    drop(lease);
    let subject = Subject::Catalog(disk.gate);
    match command {
        CatalogCommand::Policy(draft, exact) => review(&state, subject, draft, exact, out),
        CatalogCommand::Acquire(policy, request) => acquire(&state, subject, policy, request, out),
    }
}

pub(crate) enum CatalogCommand<'a> {
    Policy(&'a Path, Option<&'a Path>),
    Acquire(&'a str, &'a Path),
}

pub(crate) fn revoke(state: &Path, id: &str) -> Result<()> {
    if !valid_digest(id) {
        return Err("invalid Debian policy SHA-256".into());
    }
    let lease = VerifiedStateLease::acquire(state, true)?;
    let root = lease.path.join(DIRECTORY);
    let dir = private_directory(&root, false)?;
    let policy: Policy = serde_json::from_slice(&read_file(
        &root.join(format!("policy-{id}.json")),
        LIMIT_JSON,
    )?)?;
    if policy.identity.director() != digest_hex(&lease.identity) {
        return Err("Debian policy belongs to another Director".into());
    }
    write_new(&root.join(format!("revoked-{id}")), b"revoked\n")?;
    dir.sync_all()?;
    Ok(())
}

fn read_policy(root: &Path, subject: Subject<'_>, id: &str) -> Result<Policy> {
    if !valid_digest(id) {
        return Err("invalid Debian policy SHA-256".into());
    }
    private_directory(root, false)?;
    match fs::symlink_metadata(root.join(format!("revoked-{id}"))) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
        Ok(_) => return Err("Debian package policy has been revoked".into()),
    }
    let bytes = read_file(&root.join(format!("policy-{id}.json")), LIMIT_JSON)?;
    let policy: Policy = serde_json::from_slice(&bytes)?;
    if digest_hex(&Sha256::digest(&bytes)) != id
        || policy.version != 1
        || policy.source != PROFILE
        || policy.identity != subject.into()
        || policy.expires_at <= current_seconds()?
        || policy.expires_at > subject.expires_at()
    {
        return Err("no current Debian policy for this exact package scope".into());
    }
    Ok(policy)
}

pub(crate) fn require_current(
    lease: &VerifiedStateLease,
    subject: Subject<'_>,
    id: &str,
) -> Result<()> {
    subject.require_current(lease)?;
    oci_registry::require_online(lease)?;
    read_policy(&lease.path.join(DIRECTORY), subject, id)?;
    Ok(())
}

pub(crate) fn load_catalog(
    lease: &VerifiedStateLease,
    gate: LaunchGate<'_>,
    id: &str,
) -> Result<(Receipt, Vec<Vec<u8>>, i64)> {
    gate.require_package_preparation(lease)?;
    let subject = Subject::Catalog(gate);
    let (receipt, packages) = read_receipt(lease, subject, id)?;
    let expires = require_catalog_policy(lease, gate, &receipt.policy_sha256)?;
    Ok((receipt, packages, expires))
}

pub(crate) fn require_catalog_policy(
    lease: &VerifiedStateLease,
    gate: LaunchGate<'_>,
    id: &str,
) -> Result<i64> {
    gate.require_package_preparation(lease)?;
    let subject = Subject::Catalog(gate);
    Ok(read_policy(&lease.path.join(DIRECTORY), subject, id)?.expires_at)
}

pub(crate) fn acquire(
    state: &Path,
    subject: Subject<'_>,
    id: &str,
    request: &Path,
    out: &mut dyn Write,
) -> Result<()> {
    let request: Request = serde_json::from_slice(&read_file(request, LIMIT_JSON)?)?;
    let names = sorted_names(request.packages)?;
    if request.justification.trim().is_empty()
        || request.justification.len() > 512
        || request.justification.chars().any(char::is_control)
    {
        return Err("Debian package request requires a bounded job-related justification".into());
    }
    let lease = scoped(state, subject, true)?;
    let root = lease.path.join(DIRECTORY);
    let policy = read_policy(&root, subject, id)?;
    if !names.iter().all(|name| policy.allow.contains(name)) {
        return Err("requested Debian package is outside the exact Director allowlist".into());
    }

    // Nothing in the APT namespace or HTTPS client sees a policy draft, a
    // reference, an Assignment identifier, or the justification.
    let apt = apt_work(&root)?;
    let limit = Instant::now() + Duration::from_secs(90);
    apt_run(
        apt.path(),
        &["-o", "APT::Update::Error-Mode=any", "update"],
        limit,
    )?;
    let release = read_file(
        &apt.path()
            .join("lists/deb.debian.org_debian_dists_trixie_InRelease"),
        1024 * 1024,
    )?;
    let release_sha256 = digest_hex(&Sha256::digest(&release));
    let mut args = vec!["--print-uris", "download"];
    args.extend(names.iter().map(String::as_str));
    let listing = apt_run(apt.path(), &args, limit)?;
    let resolved = parse_listing(&listing, &names)?;

    let pending = tempfile::Builder::new()
        .prefix(".packages-")
        .tempdir_in(&root)?;
    // tempfile uses a conservative mode. Keep it explicit and reviewable.
    fs::set_permissions(pending.path(), fs::Permissions::from_mode(0o700))?;
    let client = oci_registry::client();
    let mut records = Vec::new();
    for (uri, pin) in resolved {
        if Instant::now() >= limit {
            return Err("Debian acquisition deadline reached".into());
        }
        let mut response = client.get(uri).call()?;
        if response.status().as_u16() != 200 {
            return Err("pinned Debian archive request failed".into());
        }
        let mut data = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take((pin.bytes + 1) as u64)
            .read_to_end(&mut data)?;
        if !matches_pin(&data, &pin) {
            return Err("Debian archive disagrees with signed APT package metadata".into());
        }
        write_new(&pending.path().join(&pin.sha256), &data)?;
        records.push(pin);
    }
    let receipt = Receipt {
        version: 1,
        source: PROFILE.into(),
        identity: subject.into(),
        policy_sha256: id.into(),
        release_sha256,
        justification: request.justification,
        packages: records,
    };
    let receipt_bytes = canonical(&receipt)?;
    let hash = digest_hex(&Sha256::digest(&receipt_bytes));
    write_new(&pending.path().join("receipt.json"), &receipt_bytes)?;
    File::open(pending.path())?.sync_all()?;
    lease.require_current()?;
    read_policy(&root, subject, id)?;
    let destination = root.join(format!("receipt-{hash}"));
    match publish_new_directory(pending.path(), &destination) {
        Ok(()) => {
            let _ = pending.keep();
            File::open(&root)?.sync_all()?;
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let _ = read_receipt(&lease, subject, &hash)?;
        }
        Err(error) => return Err(error.into()),
    }
    writeln!(out, "{hash}")?;
    Ok(())
}

pub(crate) fn load(
    state: &Path,
    subject: Subject<'_>,
    id: &str,
) -> Result<(Receipt, Vec<Vec<u8>>)> {
    let lease = scoped(state, subject, false)?;
    read_receipt(&lease, subject, id)
}

fn read_receipt(
    lease: &VerifiedStateLease,
    subject: Subject<'_>,
    id: &str,
) -> Result<(Receipt, Vec<Vec<u8>>)> {
    if !valid_digest(id) {
        return Err("invalid Debian acquisition receipt SHA-256".into());
    }
    let root = lease.path.join(DIRECTORY);
    let dir = root.join(format!("receipt-{id}"));
    private_directory(&root, false)?;
    private_directory(&dir, false)?;
    let bytes = read_file(&dir.join("receipt.json"), LIMIT_JSON)?;
    let receipt: Receipt = serde_json::from_slice(&bytes)?;
    if digest_hex(&Sha256::digest(&bytes)) != id
        || receipt.version != 1
        || receipt.source != PROFILE
        || receipt.identity != subject.into()
        || !valid_digest(&receipt.release_sha256)
    {
        return Err("Debian receipt differs from the current package scope".into());
    }
    let policy = read_policy(&root, subject, &receipt.policy_sha256)?;
    let names = sorted_names(
        receipt
            .packages
            .iter()
            .map(|pin| pin.name.clone())
            .collect(),
    )?;
    if !names.iter().all(|name| policy.allow.contains(name)) {
        return Err("Debian receipt is outside the current package policy".into());
    }
    let mut packages = Vec::new();
    let mut total = 0;
    for pin in &receipt.packages {
        if !valid_digest(&pin.sha256) {
            return Err("invalid Debian archive digest in receipt".into());
        }
        let data = read_file(&dir.join(&pin.sha256), MAX_PACKAGE_BYTES)?;
        total += data.len();
        if total > MAX_TOTAL_BYTES || !matches_pin(&data, pin) {
            return Err("cached Debian archive differs from exact review".into());
        }
        packages.push(data);
    }
    Ok((receipt, packages))
}

fn matches_pin(bytes: &[u8], pin: &Package) -> bool {
    bytes.len() == pin.bytes
        && bytes.starts_with(b"!<arch>\n")
        && digest_hex(&Sha256::digest(bytes)) == pin.sha256
}

fn parse_listing<'a>(listing: &'a str, names: &[String]) -> Result<Vec<(&'a str, Package)>> {
    let mut parsed = Vec::new();
    let mut seen = BTreeSet::new();
    let mut hashes = BTreeSet::new();
    let mut total = 0usize;
    for line in listing.lines() {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let [raw, archive, size, hash] = fields.as_slice() else {
            return Err("unexpected APT package response".into());
        };
        let name = archive
            .split_once('_')
            .ok_or("APT output has no package name")?
            .0;
        let url = raw
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .ok_or("malformed APT URI")?;
        let uri = url.parse::<Uri>()?;
        let path = uri
            .path()
            .strip_prefix("/debian/pool/main/")
            .ok_or("unapproved Debian archive path")?;
        let bytes: usize = size.parse()?;
        let sha256 = hash
            .strip_prefix("SHA256:")
            .ok_or("APT did not supply a SHA-256 package digest")?;
        if uri.scheme_str() != Some("https")
            || uri.authority().map(|host| host.as_str()) != Some("deb.debian.org")
            || uri.query().is_some()
            || url.len() > 512
            || path
                .split('/')
                .any(|part| part.is_empty() || matches!(part, "." | ".."))
            || !path
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/+._-~%".contains(&c))
            || path
                .split('%')
                .skip(1)
                .any(|escape| !matches!(escape.get(..2), Some("2b" | "2B" | "7e" | "7E")))
            || !path
                .rsplit('/')
                .next()
                .is_some_and(|file| file.starts_with(&format!("{name}_")) && file.ends_with(".deb"))
            || !names.iter().any(|expected| expected == name)
            || !seen.insert(name)
            || archive.len() > 256
            || !archive
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+._-~%".contains(&c))
            || !(archive.ends_with("_amd64.deb") || archive.ends_with("_all.deb"))
            || !(8..=MAX_PACKAGE_BYTES).contains(&bytes)
            || !valid_digest(sha256)
            || !hashes.insert(sha256)
        {
            return Err("APT resolution exceeded the approved Debian source or package set".into());
        }
        total += bytes;
        if total > MAX_TOTAL_BYTES {
            return Err("APT package set exceeds its total byte bound".into());
        }
        parsed.push((
            url,
            Package {
                name: name.into(),
                archive: (*archive).into(),
                bytes,
                sha256: sha256.into(),
            },
        ));
    }
    if parsed.len() != names.len() {
        return Err("APT resolution did not name each requested package exactly once".into());
    }
    parsed.sort_unstable_by(|a, b| a.1.name.cmp(&b.1.name));
    Ok(parsed)
}

fn apt_work(parent: &Path) -> Result<tempfile::TempDir> {
    let work = tempfile::Builder::new()
        .prefix(".apt-")
        .tempdir_in(parent)?;
    fs::set_permissions(work.path(), fs::Permissions::from_mode(0o700))?;
    for directory in [
        "lists",
        "lists/partial",
        "cache",
        "cache/archives",
        "cache/archives/partial",
        "empty",
    ] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(work.path().join(directory))?;
    }
    for (name, key, pin) in [
        (
            "archive.gpg",
            include_str!("apt_keys/archive-key-13.asc"),
            "8dbd0029697f8c9b009eeb9a153c6536b62ca031fa0a5b4cec74e8d718fccef6",
        ),
        (
            "stable.gpg",
            include_str!("apt_keys/release-13.asc"),
            "abced156a22aa8683b228299ac35c1ea51515eef900cec0e562f56716dfe3915",
        ),
    ] {
        // The version-pinned inputs have a fixed ASCII armor layout. APT
        // receives the exact reviewed packet bytes, not a shell conversion.
        let armor = key
            .split_once("\n\n")
            .ok_or("invalid embedded Debian key")?
            .1;
        let base64: String = armor
            .lines()
            .take_while(|line| !line.starts_with('='))
            .collect();
        let decoded = STANDARD.decode(base64)?;
        if digest_hex(&Sha256::digest(&decoded)) != pin {
            return Err("embedded Debian signing key differs from its reviewed bytes".into());
        }
        write_new(&work.path().join(name), &decoded)?;
    }
    let sources = format!(
        "Types: deb\nURIs: {ORIGIN}\nSuites: trixie\nComponents: main\nArchitectures: amd64\nSigned-By: /work/archive.gpg /work/stable.gpg {} {}\n",
        KEY_ID[0], KEY_ID[1]
    );
    write_new(&work.path().join("sources.sources"), sources.as_bytes())?;
    write_new(&work.path().join("status"), b"")?;
    write_new(
        &work.path().join("apt.conf"),
        br#"
Dir::Etc::Parts "/work/empty";
Dir::Etc::Main "/dev/null";
Dir::Etc::SourceList "/work/sources.sources";
Dir::Etc::SourceParts "/work/empty";
Dir::Etc::Trusted "/dev/null";
Dir::Etc::TrustedParts "/work/empty";
Dir::State::Lists "/work/lists";
Dir::State::status "/work/status";
Dir::Cache "/work/cache";
APT::Architecture "amd64";
APT::Get::AllowUnauthenticated "false";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";
Acquire::Check-Valid-Until "true";
Acquire::Max-ValidTime "7776000";
Acquire::Languages "none";
Acquire::https::AllowRedirect "false";
Acquire::https::Proxy "DIRECT";
Acquire::https::Timeout "15";
Acquire::Retries "0";
"#,
    )?;
    Ok(work)
}

fn apt_run(work: &Path, args: &[&str], deadline: Instant) -> Result<String> {
    let output = tempfile::tempfile_in(work)?;
    let errors = tempfile::tempfile_in(work)?;
    let resolver = PathBuf::from("/etc/resolv.conf").canonicalize()?;
    let mut command = Command::new("/usr/bin/bwrap");
    for file in ["/usr/bin/bwrap", "/usr/bin/apt-get"] {
        let metadata = fs::metadata(file)?;
        if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o7022 != 0 {
            return Err(
                "APT acquisition needs trusted root-owned APT and Bubblewrap binaries".into(),
            );
        }
    }
    command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::from(output.try_clone()?))
        .stderr(Stdio::from(errors.try_clone()?))
        .args([
            "--unshare-all",
            "--share-net",
            "--unshare-user",
            "--disable-userns",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "LC_ALL",
            "C",
            "--setenv",
            "APT_CONFIG",
            "/work/apt.conf",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--size",
            "16777216",
            "--tmpfs",
            "/tmp",
            "--ro-bind",
            "/usr/bin",
            "/usr/bin",
            "--ro-bind",
            "/usr/lib",
            "/usr/lib",
            "--ro-bind-try",
            "/usr/lib64",
            "/usr/lib64",
            "--ro-bind",
            "/usr/share/dpkg",
            "/usr/share/dpkg",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--ro-bind",
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/ssl/certs/ca-certificates.crt",
            "--ro-bind",
        ])
        .arg(resolver)
        .args(["/etc/resolv.conf", "--bind"])
        .arg(work)
        .args(["/work", "--chdir", "/work", "--", "/usr/bin/apt-get"])
        .args(args);
    // SAFETY: resource limits are set in the forked subprocess only.
    unsafe {
        command.pre_exec(|| {
            for (kind, value) in [
                (libc::RLIMIT_FSIZE, 64 * 1024 * 1024),
                (libc::RLIMIT_CPU, 30),
                (libc::RLIMIT_AS, 1024 * 1024 * 1024),
                (libc::RLIMIT_CORE, 0),
            ] {
                if libc::setrlimit(
                    kind,
                    &libc::rlimit {
                        rlim_cur: value,
                        rlim_max: value,
                    },
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                let mut errors = errors;
                errors.rewind()?;
                let mut details = Vec::new();
                errors.take(2048).read_to_end(&mut details)?;
                let details = String::from_utf8_lossy(&details);
                let details: String = details
                    .chars()
                    .filter(|c| !c.is_control() || *c == '\n')
                    .collect();
                return Err(format!(
                    "confined Debian APT {} failed ({status})\n{}",
                    args.last()
                        .filter(|&&arg| arg == "update")
                        .copied()
                        .unwrap_or("resolution"),
                    details.trim(),
                )
                .into());
            }
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait()?;
            return Err("confined Debian APT acquisition timed out".into());
        }
        thread::sleep(Duration::from_millis(20));
    }
    let mut output = output;
    output.rewind()?;
    let mut listing = String::new();
    output
        .take((LIMIT_JSON + 1) as u64)
        .read_to_string(&mut listing)?;
    if listing.len() > LIMIT_JSON {
        return Err("APT response exceeds its bound".into());
    }
    Ok(listing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_policy_binds_only_exact_parent_and_cell_and_retains_legacy_shape() -> Result<()> {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let gate = LaunchGate {
            director: [7; 16],
            scope: crate::ledger::Scope {
                program: "Synthetic",
                cell: "Build",
            },
            hash: [8; 32],
            expires_at: current_seconds()? + 600,
        };
        let subject = Subject::Catalog(gate);
        let policy = Policy {
            version: 1,
            source: PROFILE.into(),
            identity: subject.into(),
            expires_at: gate.expires_at,
            allow: vec!["hello".into()],
        };
        let bytes = canonical(&policy)?;
        let identity = &serde_json::from_slice::<serde_json::Value>(&bytes)?["identity"];
        assert_eq!(identity.as_object().map(|entry| entry.len()), Some(4));
        assert!(identity.get("reference").is_none() && identity.get("assignment").is_none());
        let hash = digest_hex(&Sha256::digest(&bytes));
        write_new(&root.path().join(format!("policy-{hash}.json")), &bytes)?;
        assert_eq!(read_policy(root.path(), subject, &hash)?.allow, ["hello"]);
        let sibling = LaunchGate {
            scope: crate::ledger::Scope {
                cell: "Sibling",
                ..gate.scope
            },
            ..gate
        };
        for altered in [
            sibling,
            LaunchGate {
                hash: [9; 32],
                ..gate
            },
            LaunchGate {
                director: [9; 16],
                ..gate
            },
            LaunchGate {
                expires_at: gate.expires_at - 1,
                ..gate
            },
        ] {
            assert!(read_policy(root.path(), Subject::Catalog(altered), &hash).is_err());
        }
        let named = area51::source_bundle::NamedSourceRevision::new("reference", 2)?;
        let reference = Subject::Reference(ReferenceBinding {
            director: gate.director,
            scope: gate.scope,
            reference: &named,
            assignment: 21,
            expires_at: gate.expires_at,
            digest: [6; 32],
        });
        let value = serde_json::to_value(Identity::from(reference))?;
        assert_eq!(value["assignment"], 21);
        assert_eq!(value["reference_revision"], 2);
        assert!(value.get("parent_review").is_none());
        assert!(read_policy(root.path(), reference, &hash).is_err());
        write_new(&root.path().join(format!("revoked-{hash}")), b"revoked\n")?;
        assert!(read_policy(root.path(), subject, &hash).is_err());
        Ok(())
    }

    #[test]
    fn literal_requests_and_pinned_archive_paths_fail_closed() -> Result<()> {
        for value in [
            "--option",
            "libx=7",
            "libx:arm64",
            "https://example.test/x",
            "lib*",
        ] {
            assert!(sorted_names(vec![value.into()]).is_err(), "{value}");
        }
        assert!(sorted_names(vec!["libx".into(), "libx".into()]).is_err());
        let names = sorted_names(vec!["libpopt0".into()])?;
        let row = format!(
            "'https://deb.debian.org/debian/pool/main/p/popt/libpopt0_1.19%2bdfsg-2_amd64.deb' libpopt0_1.19+dfsg-2_amd64.deb 43844 SHA256:{}",
            "f".repeat(64)
        );
        assert_eq!(parse_listing(&row, &names)?.len(), 1);
        assert_eq!(parse_listing(&row.replace("%2b", "%7e"), &names)?.len(), 1);
        for changed in [
            row.replace("deb.debian.org", "deb.debian.org.evil.test"),
            row.replace("popt/lib", "popt/../lib"),
            row.replace("popt/lib", "popt/%2e%2e/lib"),
            row.replace("popt/lib", "popt/%2flib"),
            row.replace("%2b", "%7f"),
            row.replace("SHA256:", "MD5Sum:"),
            row.replace("43844", "999999999"),
            row.replace("libpopt0", "libother"),
            format!("{row}\n{row}"),
        ] {
            assert!(parse_listing(&changed, &names).is_err(), "{changed}");
        }
        Ok(())
    }
}
