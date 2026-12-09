//! Daemonless public Docker Hub discovery and content-addressed acquisition.
//! Only the Director side uses this transport. It cannot admit or run images.

use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ureq::{
    Agent, Body,
    http::{Response, Uri},
    tls::{RootCerts, TlsConfig},
};
use zeroize::Zeroizing;

use crate::{
    Result,
    director::VerifiedStateLease,
    oci_layout::{
        self, Blob, DOCKER_INDEX, DOCKER_MANIFEST, HubOrigin, INDEX, LinuxPlatform, MANIFEST,
        MAX_METADATA_BYTES, sha256_component,
    },
    package_release::digest_hex,
};

const HUB: &str = "https://hub.docker.com";
const REGISTRY: &str = "https://registry-1.docker.io";
const AUTH: &str = "https://auth.docker.io/token";
const DOCKER_CDN: &str = "production.cloudfront.docker.com";
const POLICY: &str = "oci-source-policy-v1.json";
const PAGE_SIZE: usize = 20;
const MAX_PAGE: u16 = 100;
const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";

/// Shared, metadata-only entry point for the CLI, Director console and its
/// local assistant. None of these operations can pull a layer or grant access.
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Discovery {
    Search {
        namespace: String,
        name: String,
        page: Option<u16>,
    },
    Tags {
        repository: String,
        page: Option<u16>,
    },
    Resolve {
        repository_tag: String,
        platform: String,
    },
    Review {
        repository_tag: String,
        platform: String,
    },
}

impl Discovery {
    pub(crate) fn parse(verb: &str, args: &[&str]) -> Result<Self> {
        let page = |value: Option<&&str>| -> Result<Option<u16>> {
            value.map(|value| Ok(value.parse()?)).transpose()
        };
        match (verb, args) {
            ("search", [namespace, query, rest @ ..]) if rest.len() <= 1 => Ok(Self::Search {
                namespace: (*namespace).into(), name: (*query).into(), page: page(rest.first())?,
            }),
            ("tags", [repository, rest @ ..]) if rest.len() <= 1 => Ok(Self::Tags {
                repository: (*repository).into(), page: page(rest.first())?,
            }),
            ("resolve", [reference, platform]) => Ok(Self::Resolve {
                repository_tag: (*reference).into(), platform: (*platform).into(),
            }),
            ("review", [reference, platform]) => Ok(Self::Review {
                repository_tag: (*reference).into(), platform: (*platform).into(),
            }),
            _ => Err("Use search NAMESPACE NAME [PAGE], tags REPOSITORY [PAGE], resolve REPOSITORY:TAG PLATFORM, or review REPOSITORY:TAG PLATFORM.".into()),
        }
    }

    pub(crate) fn required_public_literals(&self) -> Vec<&str> {
        match self {
            Self::Search {
                namespace, name, ..
            } => vec![namespace, name],
            Self::Tags { repository, .. } => vec![repository],
            Self::Resolve { repository_tag, .. } | Self::Review { repository_tag, .. } => {
                vec![repository_tag]
            }
        }
    }

    pub(crate) fn write(&self, state: &Path, out: &mut dyn Write) -> Result<()> {
        match self {
            Self::Search {
                namespace,
                name,
                page,
            } => search(state, namespace, name, page.unwrap_or(1), out),
            Self::Tags { repository, page } => tags(state, repository, page.unwrap_or(1), out),
            Self::Resolve {
                repository_tag,
                platform,
            } => resolve(state, repository_tag, platform, out),
            Self::Review {
                repository_tag,
                platform,
            } => {
                let mut metadata = Vec::new();
                resolve(state, repository_tag, platform, &mut metadata)?;
                let mut review: serde_json::Value = serde_json::from_slice(&metadata)?;
                review["kind"] = "public OCI acquisition preview".into();
                review["publisher_signature_verified"] = false.into();
                review["pull_authorized"] = false.into();
                review["next"] = "The Director can explicitly use image pull-hub with this platform manifest SHA-256. A tag change is rejected. Catalog approval is separate.".into();
                json(out, &review)
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Policy {
    PublicDockerHub,
    OfflineOnly,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyRecord {
    director: String,
    policy: Policy,
}

pub(crate) fn policy(state: &Path, value: Option<&str>, out: &mut dyn Write) -> Result<()> {
    let authority = VerifiedStateLease::acquire(state, value.is_some())?;
    let record = if let Some(value) = value {
        let policy = match value {
            "public-docker-hub" => Policy::PublicDockerHub,
            "offline-only" => Policy::OfflineOnly,
            _ => return Err("OCI source policy must be public-docker-hub or offline-only".into()),
        };
        let record = PolicyRecord {
            director: digest_hex(&authority.identity),
            policy,
        };
        let mut temp = tempfile::NamedTempFile::new_in(&authority.path)?;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        serde_json::to_writer(&mut temp, &record)?;
        temp.write_all(b"\n")?;
        temp.as_file().sync_all()?;
        authority.require_current()?;
        temp.persist(authority.path.join(POLICY))?;
        File::open(&authority.path)?.sync_all()?;
        record
    } else {
        read_policy(&authority)?
    };
    json(out, &record)
}

fn read_policy(authority: &VerifiedStateLease) -> Result<PolicyRecord> {
    let path = authority.path.join(POLICY);
    let director = digest_hex(&authority.identity);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(PolicyRecord {
            director,
            policy: Policy::PublicDockerHub,
        }),
        Err(error) => Err(error.into()),
        Ok(_) => {
            let record: PolicyRecord =
                serde_json::from_slice(&crate::director_assignment::read_file(&path, 1024)?)?;
            if record.director != director {
                return Err("OCI source policy belongs to another Director".into());
            }
            Ok(record)
        }
    }
}

pub(crate) fn require_online(authority: &VerifiedStateLease) -> Result<()> {
    if read_policy(authority)?.policy == Policy::OfflineOnly {
        return Err("OCI source policy is offline-only; public requests and cached public images are disabled".into());
    }
    authority.require_current()
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(crate) fn require_offline(authority: &VerifiedStateLease) -> Result<()> {
    if read_policy(authority)?.policy != Policy::OfflineOnly {
        return Err("this OCI preparation route requires the offline-only source policy".into());
    }
    authority.require_current()
}

pub(crate) fn client() -> Agent {
    Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .max_response_header_size(16 * 1024)
        .timeout_global(Some(Duration::from_secs(45)))
        .tls_config(
            TlsConfig::builder()
                .root_certs(RootCerts::WebPki)
                .unversioned_rustls_crypto_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .build(),
        )
        .build()
        .new_agent()
}

fn public_name(value: &str) -> Result<&str> {
    if value.is_empty()
        || value.len() > 100
        || !value.as_bytes()[0].is_ascii_alphanumeric()
        || !value
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
    {
        return Err("use a single lowercase public Docker Hub name or name fragment".into());
    }
    Ok(value)
}

fn repository(value: &str) -> Result<String> {
    let (namespace, name) = value.split_once('/').unwrap_or(("library", value));
    Ok(format!(
        "{}/{}",
        public_name(namespace)?,
        public_name(name)?
    ))
}

fn reference(value: &str) -> Result<(String, &str)> {
    let (name, tag) = value
        .split_once(':')
        .ok_or("name an explicit Docker Hub tag")?;
    if tag.is_empty()
        || tag.len() > 128
        || tag.starts_with(['.', '-'])
        || !tag
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        return Err("invalid Docker Hub tag".into());
    }
    Ok((repository(name)?, tag))
}

fn page_arg(page: u16) -> Result<u16> {
    if !(1..=MAX_PAGE).contains(&page) {
        return Err("Docker Hub page must be between 1 and 100".into());
    }
    Ok(page)
}

#[derive(Deserialize)]
struct Page<T> {
    next: Option<String>,
    results: Vec<T>,
}

#[derive(Deserialize)]
struct RepositoryEntry {
    namespace: String,
    name: String,
    is_private: bool,
}

#[derive(Deserialize)]
struct TagEntry {
    name: String,
}

pub(crate) fn search(
    state: &Path,
    namespace: &str,
    query: &str,
    page: u16,
    out: &mut dyn Write,
) -> Result<()> {
    let query = public_name(query)?;
    let namespace = public_name(namespace)?;
    let page = page_arg(page)?;
    let authority = VerifiedStateLease::acquire(state, false)?;
    require_online(&authority)?;
    let url = format!(
        "{HUB}/v2/namespaces/{namespace}/repositories?name={query}&page={page}&page_size={PAGE_SIZE}"
    );
    let result: Page<RepositoryEntry> =
        serde_json::from_slice(&metadata(get(&client(), &url, None, None)?)?)?;
    if result.results.len() > PAGE_SIZE {
        return Err("Docker Hub exceeded the bounded repository page".into());
    }
    let mut images = Vec::new();
    for entry in result.results {
        if !entry.is_private && entry.namespace == namespace {
            images.push(format!("{}/{}", namespace, public_name(&entry.name)?));
        }
    }
    json(
        out,
        &serde_json::json!({
            "source":"Docker Hub", "namespace":namespace, "page":page,
            "next_page_available":result.next.is_some() && page < MAX_PAGE,
            "repositories":images, "launch_authorized":false
        }),
    )
}

pub(crate) fn tags(state: &Path, name: &str, page: u16, out: &mut dyn Write) -> Result<()> {
    let repository = repository(name)?;
    let page = page_arg(page)?;
    let authority = VerifiedStateLease::acquire(state, false)?;
    require_online(&authority)?;
    let url = tags_url(&repository, page)?;
    let result: Page<TagEntry> =
        serde_json::from_slice(&metadata(get(&client(), &url, None, None)?)?)?;
    if result.results.len() > PAGE_SIZE {
        return Err("Docker Hub exceeded the bounded tag page".into());
    }
    let names: Vec<_> = result
        .results
        .iter()
        .filter_map(|tag| {
            reference(&format!("{repository}:{}", tag.name))
                .ok()
                .map(|_| tag.name.as_str())
        })
        .collect();
    json(
        out,
        &serde_json::json!({
            "source":"Docker Hub", "repository":repository, "page":page,
            "next_page_available":result.next.is_some() && page < MAX_PAGE,
            "tags":names, "launch_authorized":false
        }),
    )
}

fn tags_url(repository: &str, page: u16) -> Result<String> {
    let (ns, name) = repository
        .split_once('/')
        .ok_or("missing Docker Hub namespace")?;
    Ok(format!(
        "{HUB}/v2/namespaces/{ns}/repositories/{name}/tags?page={page}&page_size={PAGE_SIZE}"
    ))
}

struct Resolved {
    tag_digest: String,
    manifest: Blob,
    manifest_bytes: Vec<u8>,
    token: Zeroizing<String>,
}

fn resolve_image(
    agent: &Agent,
    repo: &str,
    tag: &str,
    platform: LinuxPlatform,
) -> Result<Resolved> {
    #[derive(Deserialize)]
    struct PullToken {
        token: String,
    }
    let token_url = format!(
        "{AUTH}?service=registry.docker.io&scope=repository%3A{}%3Apull",
        repo.replace('/', "%2F")
    );
    let token: PullToken = serde_json::from_slice(&metadata(get(agent, &token_url, None, None)?)?)?;
    let token = Zeroizing::new(token.token);
    if token.is_empty() || token.len() > 8192 || token.bytes().any(|b| !b.is_ascii_graphic()) {
        return Err("Docker Hub did not return a bounded anonymous pull token".into());
    }
    let (body, tag_digest, media) = manifest(agent, repo, tag, &token)?;
    let (manifest, manifest_bytes) = if [INDEX, DOCKER_INDEX].contains(&media.as_str()) {
        let pin = oci_layout::select_registry_platform(&body, platform)?;
        let (bytes, digest, media) = manifest(agent, repo, &pin.digest, &token)?;
        if digest != pin.digest || bytes.len() as u64 != pin.bytes || media != pin.media_type {
            return Err("Docker Hub manifest differs from the platform index descriptor".into());
        }
        (pin, bytes)
    } else {
        let blobs = oci_layout::registry_manifest_blobs(&body, &media)?;
        let config = &blobs[0];
        let bytes = metadata(blob_response(agent, repo, &token, &config.digest)?)?;
        if bytes.len() as u64 != config.bytes
            || format!("sha256:{}", digest_hex(&Sha256::digest(&bytes))) != config.digest
        {
            return Err("Docker Hub single-platform config does not match its descriptor".into());
        }
        oci_layout::verified_config(&bytes, platform, blobs.len() - 1)?;
        (
            Blob {
                digest: tag_digest.clone(),
                bytes: body.len() as u64,
                media_type: media,
            },
            body,
        )
    };
    oci_layout::registry_manifest_blobs(&manifest_bytes, &manifest.media_type)?;
    Ok(Resolved {
        tag_digest,
        manifest,
        manifest_bytes,
        token,
    })
}

fn manifest(
    agent: &Agent,
    repo: &str,
    reference: &str,
    token: &str,
) -> Result<(Vec<u8>, String, String)> {
    let url = format!("{REGISTRY}/v2/{repo}/manifests/{reference}");
    let response = get(agent, &url, Some(token), Some(ACCEPT))?;
    let headers = response.headers();
    let digest = headers
        .get("docker-content-digest")
        .ok_or("Docker Hub omitted the manifest digest")?
        .to_str()?
        .to_owned();
    sha256_component(&digest)?;
    let media = headers
        .get("content-type")
        .ok_or("Docker Hub omitted the manifest media type")?
        .to_str()?
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_owned();
    if ![INDEX, DOCKER_INDEX, MANIFEST, DOCKER_MANIFEST].contains(&media.as_str()) {
        return Err("Docker Hub returned an unsupported manifest type".into());
    }
    let bytes = metadata(response)?;
    if format!("sha256:{}", digest_hex(&Sha256::digest(&bytes))) != digest {
        return Err("Docker Hub manifest bytes do not match their digest header".into());
    }
    Ok((bytes, digest, media))
}

pub(crate) fn resolve(
    state: &Path,
    address: &str,
    platform: &str,
    out: &mut dyn Write,
) -> Result<()> {
    let (repo, tag) = reference(address)?;
    let platform = LinuxPlatform::parse(platform)?;
    let authority = VerifiedStateLease::acquire(state, false)?;
    require_online(&authority)?;
    let resolved = resolve_image(&client(), &repo, tag, platform)?;
    json(
        out,
        &serde_json::json!({
            "source":"Docker Hub", "repository":repo, "tag":tag,
            "tag_digest":resolved.tag_digest, "platform":format!("linux/{}",platform.arch()),
            "manifest":resolved.manifest, "launch_authorized":false
        }),
    )
}

pub(crate) fn pull(
    state: &Path,
    address: &str,
    platform: &str,
    expected: &str,
    out: &mut dyn Write,
) -> Result<()> {
    sha256_component(expected)?;
    let platform = LinuxPlatform::parse(platform)?;
    let (repo, tag) = reference(address)?;
    let authority = VerifiedStateLease::acquire(state, true)?;
    require_online(&authority)?;
    let agent = client();
    let resolved = resolve_image(&agent, &repo, tag, platform)?;
    require_selected(expected, &resolved.manifest.digest)?;
    store_resolved(&authority, &agent, &repo, tag, platform, resolved, out)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) const DEFAULT_REPOSITORY: &str = "library/debian";
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) const DEFAULT_TAG: &str = "stable-slim";

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn fetch_default(
    state: &Path,
    active_manifest: Option<&str>,
    check_allowed: impl FnOnce(&VerifiedStateLease, &str) -> Result<()>,
) -> Result<Option<String>> {
    let authority = VerifiedStateLease::acquire(state, true)?;
    require_online(&authority)?;
    let agent = client();
    let platform = LinuxPlatform::Amd64;
    let resolved = resolve_image(&agent, DEFAULT_REPOSITORY, DEFAULT_TAG, platform)?;
    let manifest = &resolved.manifest.digest;
    check_allowed(&authority, manifest)?;
    if Some(manifest.as_str()) == active_manifest {
        return Ok(None);
    }
    let key = HubOrigin {
        repository: DEFAULT_REPOSITORY,
        tag: DEFAULT_TAG,
        tag_digest: &resolved.tag_digest,
    }
    .key()?;
    let selector = format!("{manifest}@hub:{key}");
    if let Err(error) = oci_layout::open_quarantined(&authority, &selector, platform) {
        if error
            .downcast_ref::<io::Error>()
            .is_none_or(|e| e.kind() != io::ErrorKind::NotFound)
        {
            return Err(error);
        }
        store_resolved(
            &authority,
            &agent,
            DEFAULT_REPOSITORY,
            DEFAULT_TAG,
            platform,
            resolved,
            &mut io::sink(),
        )?;
    }
    Ok(Some(selector))
}

fn store_resolved(
    authority: &VerifiedStateLease,
    agent: &Agent,
    repo: &str,
    tag: &str,
    platform: LinuxPlatform,
    resolved: Resolved,
    out: &mut dyn Write,
) -> Result<()> {
    let incoming = tempfile::Builder::new()
        .prefix(".oci-download-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(&authority.path)?;
    let blobs = incoming.path().join("blobs");
    let hashes = blobs.join("sha256");
    for dir in [&blobs, &hashes] {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    oci_layout::write_new(
        &hashes.join(sha256_component(&resolved.manifest.digest)?),
        &resolved.manifest_bytes,
    )?;
    for blob in oci_layout::registry_manifest_blobs(
        &resolved.manifest_bytes,
        &resolved.manifest.media_type,
    )? {
        let path = hashes.join(sha256_component(&blob.digest)?);
        if !path.exists() {
            download_blob(agent, repo, &resolved.token, &blob, &path)?;
        }
    }
    oci_layout::write_new(
        &incoming.path().join("oci-layout"),
        b"{\"imageLayoutVersion\":\"1.0.0\"}\n",
    )?;
    let index = serde_json::json!({"schemaVersion":2,"manifests":[{
        "digest":resolved.manifest.digest,"size":resolved.manifest.bytes,"mediaType":resolved.manifest.media_type,
        "platform":{"os":"linux","architecture":platform.arch()}
    }]});
    oci_layout::write_new(
        &incoming.path().join("index.json"),
        &serde_json::to_vec(&index)?,
    )?;
    oci_layout::store_layout(
        authority,
        incoming.path(),
        &resolved.manifest.digest,
        platform,
        Some(HubOrigin {
            repository: repo,
            tag,
            tag_digest: &resolved.tag_digest,
        }),
        out,
    )
}

fn require_selected(expected: &str, observed: &str) -> Result<()> {
    if observed != expected {
        return Err("Docker Hub tag no longer resolves to the explicitly selected manifest".into());
    }
    Ok(())
}

fn redirect_uri(location: &str) -> Result<Uri> {
    let uri = location.parse::<Uri>()?;
    if uri.scheme_str() != Some("https")
        || uri.authority().map(|part| part.as_str()) != Some(DOCKER_CDN)
        || uri.path() == "/"
    {
        return Err("Docker Hub blob redirect destination is not permitted".into());
    }
    Ok(uri)
}

fn blob_response(agent: &Agent, repo: &str, token: &str, digest: &str) -> Result<Response<Body>> {
    let mut response = get(
        agent,
        &format!("{REGISTRY}/v2/{repo}/blobs/{digest}"),
        Some(token),
        None,
    )?;
    if matches!(response.status().as_u16(), 302 | 307) {
        let uri = redirect_uri(
            response
                .headers()
                .get("location")
                .ok_or("Docker Hub omitted the blob redirect")?
                .to_str()?,
        )?;
        // Never forward the registry bearer token to the CDN.
        response = get(agent, &uri.to_string(), None, None)?;
    }
    Ok(response)
}

fn download_blob(agent: &Agent, repo: &str, token: &str, blob: &Blob, path: &Path) -> Result<()> {
    let mut response = blob_response(agent, repo, token, &blob.digest)?;
    require_ok(&response)?;
    let mut reader = response.body_mut().as_reader().take(blob.bytes + 1);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(path)?;
    let mut hash = Sha256::new();
    let mut count = 0u64;
    let mut buffer = [0; 64 * 1024];
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        count += n as u64;
        if count > blob.bytes {
            return Err("Docker Hub blob exceeds its selected descriptor".into());
        }
        file.write_all(&buffer[..n])?;
        hash.update(&buffer[..n]);
    }
    if count != blob.bytes || format!("sha256:{}", digest_hex(&hash.finalize())) != blob.digest {
        return Err(
            "Docker Hub blob size or content does not match its selected descriptor".into(),
        );
    }
    Ok(())
}

fn get(
    agent: &Agent,
    url: &str,
    token: Option<&str>,
    accept: Option<&str>,
) -> Result<Response<Body>> {
    let mut request = agent.get(url).header("Accept-Encoding", "identity");
    if let Some(token) = token {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    if let Some(media) = accept {
        request = request.header("Accept", media);
    }
    request
        .call()
        .map_err(|_| "Docker Hub HTTPS request failed".into())
}

fn require_ok(response: &Response<Body>) -> Result<()> {
    let status = response.status().as_u16();
    if status != 200 {
        return Err(
            format!("Docker Hub replied with HTTP {status}; no fallback source was used").into(),
        );
    }
    Ok(())
}

fn metadata(mut response: Response<Body>) -> Result<Vec<u8>> {
    require_ok(&response)?;
    let mut bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(MAX_METADATA_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_METADATA_BYTES {
        return Err("Docker Hub metadata exceeds the response limit".into());
    }
    Ok(bytes)
}

fn json(out: &mut dyn Write, value: &impl Serialize) -> Result<()> {
    serde_json::to_writer_pretty(&mut *out, value)?;
    writeln!(out).map_err(io::Error::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_selectors_are_not_urls_or_free_text() -> Result<()> {
        assert_eq!(
            reference("debian:stable-slim")?,
            ("library/debian".into(), "stable-slim")
        );
        assert_eq!(reference("vendor/tool:V1")?, ("vendor/tool".into(), "V1"));
        for bad in [
            "docker.io/library/debian:stable-slim",
            "https://other/tool:latest",
            "vendor/../tool:latest",
            "vendor/tool:foo?bar",
            "debian",
        ] {
            assert!(reference(bad).is_err());
        }
        assert!(public_name("my private mission").is_err());
        assert!(public_name("deb&other=secret").is_err());
        assert!(page_arg(0).is_err());
        Ok(())
    }

    #[test]
    fn redirected_blob_is_limited_to_exact_docker_cdn_origin() {
        assert!(redirect_uri("https://production.cloudfront.docker.com/path?key=opaque").is_ok());
        for bad in [
            "http://production.cloudfront.docker.com/path",
            "https://production.cloudfront.docker.com:443/path",
            "https://production.cloudfront.docker.com.bad.invalid/path",
            "https://production.cloudfront.docker.com@host.invalid/path",
            "https://169.254.169.254/path",
        ] {
            assert!(redirect_uri(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn changing_tag_cannot_replace_reviewed_manifest() {
        let a = format!("sha256:{}", "a".repeat(64));
        let b = format!("sha256:{}", "b".repeat(64));
        assert!(require_selected(&a, &a).is_ok());
        assert!(require_selected(&a, &b).is_err());
    }

    #[test]
    fn tag_listing_uses_the_documented_repository_route() -> Result<()> {
        assert_eq!(
            tags_url("library/debian", 1)?,
            "https://hub.docker.com/v2/namespaces/library/repositories/debian/tags?page=1&page_size=20",
        );
        Ok(())
    }

    #[test]
    fn offline_source_policy_blocks_all_public_operations() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let state = temp.path().join("state");
        crate::director::report(Some(&state), true)?;
        policy(&state, Some("offline-only"), &mut io::sink())?;
        let pin = format!("sha256:{}", "a".repeat(64));
        for denied in [
            search(&state, "library", "debian", 1, &mut io::sink()),
            tags(&state, "debian", 1, &mut io::sink()),
            resolve(&state, "debian:stable-slim", "linux/amd64", &mut io::sink()),
            pull(
                &state,
                "debian:stable-slim",
                "linux/amd64",
                &pin,
                &mut io::sink(),
            ),
        ] {
            assert!(denied.unwrap_err().to_string().contains("offline-only"));
        }
        assert!(!state.join("oci-docker-hub-intake-v1").exists());
        assert!(fs::read_dir(&state)?.all(|item| {
            !item
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".oci-download-")
        }));
        Ok(())
    }
}
