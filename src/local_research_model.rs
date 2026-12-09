//! One-shot CPU inference with a fresh filesystem, process and network
//! namespace. Neither the existing host service nor its account is used.

use std::{
    ffi::OsStr,
    fs,
    io::{self, BufReader, Read, Write},
    net::{Ipv4Addr, Ipv6Addr, UdpSocket},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{Result, package_release::valid_digest};

const BWRAP: &str = "/usr/bin/bwrap";
const OLLAMA: &str = "/usr/local/bin/ollama";
const READY: &[u8] = b"AREA51-OFFLINE-MODEL-V1\n";
const ENDPOINT: &str = "http://127.0.0.1:11434";
pub(crate) const MAX_PROMPT_BYTES: u64 = 24 * 1024;
const MAX_RESPONSE_BYTES: u64 = 128 * 1024;
pub(crate) const TOKEN_BUDGET: u64 = 8192;
const DEFAULT_MODEL_SECONDS: u64 = 240;
const MAX_MODEL_SECONDS: u64 = 900;
const STARTUP_SECONDS: u64 = 20;
const COMPLETE: u8 = 1;
const TIMED_OUT: u8 = 2;
const INFERENCE_FAILED: u8 = 3;
const NETWORK_NAMESPACE: &str = "/proc/self/ns/net";
const PID_NAMESPACE: &str = "/proc/self/ns/pid";
const QUALIFICATION_PROMPT: &str = "Reply with exactly AREA51_LOCAL_OK and no other words.";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ModelReceipt {
    pub(crate) model: String,
    pub(crate) manifest_sha256: String,
    pub(crate) endpoint: String,
    pub(crate) server_version: String,
    pub(crate) network_scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) think_requested: Option<bool>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    json_requested: bool,
    pub(crate) prompt_tokens: u64,
    pub(crate) output_tokens: u64,
    pub(crate) output: String,
}

pub(crate) struct Route<'a> {
    models: PathBuf,
    model: &'a str,
    digest: &'a str,
    timeout: u64,
    think: Option<bool>,
    json: bool,
}

impl<'a> Route<'a> {
    pub(crate) fn review(&self) -> Value {
        let mut review = json!({
            "runtime": "private Linux Ollama namespace",
            "model": self.model,
            "manifest_sha256": self.digest,
            "store": self.models,
            "timeout_seconds": self.timeout,
        });
        if let Some(think) = self.think {
            review["think_requested"] = json!(think);
        }
        if self.json {
            review["format"] = json!("json");
        }
        review
    }

    pub(crate) fn new(models: &Path, model: &'a OsStr, digest: &'a OsStr) -> Result<Self> {
        let (model, digest) = selection(model, digest)?;
        if !models.is_absolute() {
            return Err("local model store path must be absolute".into());
        }
        let models = fs::canonicalize(models)?;
        if !fs::symlink_metadata(models.join("blobs"))?.is_dir()
            || !fs::symlink_metadata(models.join("manifests"))?.is_dir()
        {
            return Err("select an Ollama model store, not an account or home directory".into());
        }
        Ok(Self {
            models,
            model,
            digest,
            timeout: DEFAULT_MODEL_SECONDS,
            think: None,
            json: false,
        })
    }

    pub(crate) fn with_timeout(mut self, seconds: Option<u64>) -> Result<Self> {
        self.timeout = model_timeout(seconds.unwrap_or(DEFAULT_MODEL_SECONDS))?;
        Ok(self)
    }

    pub(crate) fn with_thinking(mut self, think: Option<bool>) -> Self {
        self.think = think;
        self
    }

    pub(crate) fn with_json_output(mut self) -> Self {
        self.json = true;
        self
    }

    pub(crate) fn infer_until(&self, prompt: &str, expires_at: i64) -> Result<ModelReceipt> {
        self.infer_until_authorized(prompt, expires_at, || Ok(()))
    }

    /// Revalidate after the recipient proves readiness and keep the returned
    /// authority guard alive until the prompt channel has been closed.
    pub(crate) fn infer_until_authorized<A>(
        &self,
        prompt: &str,
        expires_at: i64,
        authorize: impl FnOnce() -> Result<A>,
    ) -> Result<ModelReceipt> {
        let available = expires_at
            .saturating_sub(crate::research_reference::current_seconds()?)
            .saturating_sub(STARTUP_SECONDS as i64);
        if available <= 0 {
            return Err("review expiry leaves no time for offline model readiness".into());
        }
        self.infer_with_limit(prompt, self.timeout.min(available as u64), || {
            if crate::research_reference::current_seconds()? >= expires_at {
                return Err(
                    "local recipient review expired while starting the model; no prompt sent"
                        .into(),
                );
            }
            authorize()
        })
    }

    pub(crate) fn infer(&self, prompt: &str) -> Result<ModelReceipt> {
        self.infer_with_limit(prompt, self.timeout, || Ok(()))
    }

    fn infer_with_limit<A>(
        &self,
        prompt: &str,
        timeout_seconds: u64,
        authorize: impl FnOnce() -> Result<A>,
    ) -> Result<ModelReceipt> {
        if prompt.is_empty() || prompt.len() as u64 > MAX_PROMPT_BYTES || prompt.contains('\0') {
            return Err("local Research prompt is empty, oversized or contains NUL".into());
        }
        for executable in [BWRAP, OLLAMA] {
            require_system_executable(executable)?;
        }
        let manifest = self.models.join(manifest_path(self.model)?);
        if !fs::symlink_metadata(&manifest)?.is_file() || manifest.canonicalize()? != manifest {
            return Err("local model manifest must be a regular file in the selected store".into());
        }
        let cli = std::env::current_exe()?.canonicalize()?;
        let host_namespaces = format!(
            "{}:{}",
            fs::metadata(NETWORK_NAMESPACE)?.ino(),
            fs::metadata(PID_NAMESPACE)?.ino()
        );
        let mut command = Command::new(BWRAP);
        command
            .env_clear()
            .args([
                "--unshare-user",
                "--disable-userns",
                "--unshare-net",
                "--unshare-pid",
                "--unshare-ipc",
                "--unshare-uts",
                "--die-with-parent",
                "--new-session",
                "--clearenv",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--ro-bind",
                "/lib",
                "/lib",
                "--ro-bind",
                "/lib64",
                "/lib64",
                "--ro-bind",
                "/usr/lib",
                "/usr/lib",
                "--ro-bind",
                "/usr/local/lib/ollama",
                "/usr/local/lib/ollama",
                "--ro-bind",
                OLLAMA,
                OLLAMA,
                "--dir",
                "/tmp/home",
                "--dir",
                "/tmp/home/.ollama",
                "--setenv",
                "HOME",
                "/tmp/home",
                "--setenv",
                "TMPDIR",
                "/tmp",
                "--setenv",
                "OLLAMA_HOST",
                "127.0.0.1:11434",
                "--setenv",
                "OLLAMA_NO_CLOUD",
                "1",
                "--setenv",
                "OLLAMA_MODELS",
                "/models",
                "--setenv",
                "CUDA_VISIBLE_DEVICES",
                "-1",
                "--setenv",
                "ROCR_VISIBLE_DEVICES",
                "-1",
                "--setenv",
                "OLLAMA_NUM_PARALLEL",
                "1",
                "--setenv",
                "OLLAMA_NOPRUNE",
                "1",
                "--tmpfs",
                "/models",
            ])
            .arg("--ro-bind")
            .arg(self.models.join("blobs"))
            .arg("/models/blobs")
            .arg("--ro-bind")
            .arg(manifest)
            .arg("/approved-model-manifest")
            .arg("--ro-bind")
            .arg(cli)
            .arg("/area51")
            .args([
                "--chdir",
                "/tmp",
                "--",
                "/area51",
                "--local-research-model-helper",
            ])
            .args([host_namespaces.as_str(), self.model, self.digest])
            .arg(timeout_seconds.to_string())
            .arg(match self.think {
                None => "default",
                Some(true) => "true",
                Some(false) => "false",
            })
            .arg(if self.json { "json" } else { "text" })
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = Guard(command.spawn()?);
        let mut reader =
            BufReader::new(child.0.stdout.take().ok_or("local helper stdout missing")?);
        let mut ready = vec![0; READY.len()];
        reader
            .read_exact(&mut ready)
            .map_err(|_| "local model sandbox could not prove readiness. No prompt was sent.")?;
        if ready != READY {
            return Err("invalid local model sandbox handshake".into());
        }
        let mut input = child.0.stdin.take().ok_or("local helper stdin missing")?;
        let authority = authorize()?;
        input.write_all(prompt.as_bytes())?;
        drop(input);
        drop(authority);
        let mut status = [0];
        reader.read_exact(&mut status)
            .map_err(|_| "offline inference ended without a terminal result. The review was spent; no fallback was attempted.")?;
        match status[0] {
            COMPLETE => {}
            TIMED_OUT => return Err("offline inference reached the reviewed time limit. The review was spent; no fallback was attempted.".into()),
            _ => return Err("offline inference failed to return a usable completion. The review was spent; no fallback was attempted.".into()),
        }
        let receipt: ModelReceipt = read_json(reader, MAX_RESPONSE_BYTES)?;
        if !child.0.wait()?.success()
            || receipt.model != self.model
            || receipt.manifest_sha256 != self.digest
            || receipt.endpoint != ENDPOINT
            || receipt.network_scope != "private loopback only"
            || receipt.think_requested != self.think
            || receipt.json_requested != self.json
        {
            return Err("local Research model returned a mismatched receipt".into());
        }
        Ok(receipt)
    }
}

pub(crate) fn qualify(
    models: &Path,
    model: &OsStr,
    digest: &OsStr,
    timeout: Option<&OsStr>,
    thinking: Option<&OsStr>,
) -> Result<()> {
    let timeout = timeout
        .map(|text| -> Result<u64> { Ok(text.to_str().ok_or("invalid offline timeout")?.parse()?) })
        .transpose()?;
    let receipt = Route::new(models, model, digest)?
        .with_timeout(timeout)?
        .with_thinking(parse_thinking(thinking.unwrap_or(OsStr::new("default")))?)
        .infer(QUALIFICATION_PROMPT)?;
    if receipt.output.trim() != "AREA51_LOCAL_OK" {
        return Err("local inference completed but did not return the qualification token".into());
    }
    serde_json::to_writer_pretty(io::stdout().lock(), &receipt)?;
    println!();
    Ok(())
}

fn parse_thinking(value: &OsStr) -> Result<Option<bool>> {
    match value.to_str() {
        Some("default") => Ok(None),
        Some("true") => Ok(Some(true)),
        Some("false") => Ok(Some(false)),
        _ => Err("offline model thinking must be default, true, or false".into()),
    }
}

fn selection<'a>(model: &'a OsStr, digest: &'a OsStr) -> Result<(&'a str, &'a str)> {
    let model = model.to_str().ok_or("invalid local model name")?;
    let digest = digest.to_str().ok_or("invalid local model digest")?;
    if model.is_empty()
        || model.len() > 160
        || !model.contains(':')
        || !model
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/:".contains(&b))
        || !valid_digest(digest)
    {
        return Err(
            "local model requires an explicit model tag and SHA-256 manifest digest".into(),
        );
    }
    manifest_path(model)?;
    Ok((model, digest))
}

fn manifest_path(name: &str) -> Result<PathBuf> {
    let (entry, tag) = name
        .split_once(':')
        .ok_or("local model must include a tag")?;
    let (owner, model) = entry.split_once('/').unwrap_or(("library", entry));
    for part in [owner, model, tag] {
        if part.is_empty()
            || part == "."
            || part == ".."
            || !part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err("invalid local registry model tag".into());
        }
    }
    Ok(PathBuf::from("manifests")
        .join("registry.ollama.ai")
        .join(owner)
        .join(model)
        .join(tag))
}

fn require_system_executable(path: &str) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no arguments or memory effects.
    let uid = unsafe { libc::geteuid() };
    if !meta.is_file() || meta.uid() == uid || meta.permissions().mode() & 0o6022 != 0 {
        return Err(
            "local inference requires system-installed unprivileged runtime executables".into(),
        );
    }
    Ok(())
}

struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn model_timeout(seconds: u64) -> Result<u64> {
    if !(1..=MAX_MODEL_SECONDS).contains(&seconds) {
        return Err("offline model timeout must be between 1 and 900 seconds".into());
    }
    Ok(seconds)
}

pub(crate) fn helper(
    namespaces: &OsStr,
    model: &OsStr,
    digest: &OsStr,
    seconds: &OsStr,
    thinking: &OsStr,
    format: &OsStr,
) -> Result<()> {
    let (model, digest) = selection(model, digest)?;
    let thinking = parse_thinking(thinking)?;
    let json = match format.to_str() {
        Some("json") => true,
        Some("text") => false,
        _ => return Err("unrecognized private local model response format".into()),
    };
    let duration = Duration::from_secs(model_timeout(
        seconds.to_str().ok_or("invalid offline timeout")?.parse()?,
    )?);
    require_private_network(namespaces)?;
    let mut manifest = Vec::new();
    fs::File::open("/approved-model-manifest")?
        .take(MAX_RESPONSE_BYTES + 1)
        .read_to_end(&mut manifest)?;
    if manifest.len() as u64 > MAX_RESPONSE_BYTES
        || crate::package_release::digest_hex(&Sha256::digest(&manifest)) != digest
    {
        return Err("private model manifest bytes differ from the reviewed digest".into());
    }
    let target = Path::new("/models").join(manifest_path(model)?);
    fs::create_dir_all(target.parent().ok_or("local manifest has no parent")?)?;
    fs::write(target, manifest)?;
    let mut server = Guard(
        Command::new(OLLAMA)
            .arg("serve")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let ready = client(Duration::from_secs(2));
    let cutoff = Instant::now() + Duration::from_secs(STARTUP_SECONDS);
    let version = loop {
        if let Ok(mut response) = ready.get(format!("{ENDPOINT}/api/version")).call() {
            let body: Value = read_json(response.body_mut().as_reader(), 8192)?;
            let version = body["version"]
                .as_str()
                .filter(|v| {
                    !v.is_empty() && v.len() <= 64 && v.bytes().all(|b| b.is_ascii_graphic())
                })
                .ok_or("local server did not report a version")?;
            break version.to_owned();
        }
        if Instant::now() >= cutoff || server.0.try_wait()?.is_some() {
            return Err("private Ollama service did not start".into());
        }
        thread::sleep(Duration::from_millis(100));
    };
    let mut response = ready.get(format!("{ENDPOINT}/api/tags")).call()?;
    let body: Value = read_json(response.body_mut().as_reader(), MAX_RESPONSE_BYTES)?;
    if !body["models"].as_array().is_some_and(|models| {
        models.iter().any(|entry| {
            entry["name"].as_str() == Some(model)
                && entry["digest"].as_str() == Some(digest)
                && entry["size"].as_u64().is_some_and(|size| size > 0)
        })
    }) {
        return Err("selected model and manifest digest not found in the private runtime".into());
    }
    let mut out = io::stdout().lock();
    out.write_all(READY)?;
    out.flush()?;
    let mut prompt = String::new();
    io::stdin()
        .lock()
        .take(MAX_PROMPT_BYTES + 1)
        .read_to_string(&mut prompt)?;
    if prompt.is_empty() || prompt.len() as u64 > MAX_PROMPT_BYTES || prompt.contains('\0') {
        return Err("invalid private model request".into());
    }
    let payload = chat_payload(model, &prompt, thinking, json);
    let started = Instant::now();
    let result = infer_local(model, digest, version, payload, duration);
    let receipt = match result {
        Ok(receipt) => receipt,
        Err(error) => {
            let timed_out = started.elapsed() >= duration
                || matches!(
                    error.downcast_ref::<ureq::Error>(),
                    Some(ureq::Error::Timeout(_))
                )
                || error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.kind() == io::ErrorKind::TimedOut);
            out.write_all(&[if timed_out {
                TIMED_OUT
            } else {
                INFERENCE_FAILED
            }])?;
            out.flush()?;
            return Err(error);
        }
    };
    out.write_all(&[COMPLETE])?;
    serde_json::to_writer(&mut out, &receipt)?;
    out.flush()?;
    Ok(())
}

fn chat_payload(model: &str, prompt: &str, thinking: Option<bool>, json: bool) -> Value {
    let mut payload = json!({
        "model": model, "stream": false, "keep_alive": 0,
        "messages": [{"role": "user", "content": prompt}],
        "options": {"num_ctx": TOKEN_BUDGET * 2, "num_predict": TOKEN_BUDGET, "temperature": 0},
    });
    if let Some(think) = thinking {
        payload["think"] = json!(think);
    }
    if json {
        payload["format"] = json!("json");
    }
    payload
}

fn infer_local(
    model: &str,
    digest: &str,
    version: String,
    payload: Value,
    duration: Duration,
) -> Result<ModelReceipt> {
    let mut reply = client(duration)
        .post(format!("{ENDPOINT}/api/chat"))
        .header("Content-Type", "application/json")
        .send(serde_json::to_vec(&payload)?)?;
    let response: Value = read_json(reply.body_mut().as_reader(), MAX_RESPONSE_BYTES)?;
    if response["model"].as_str() != Some(model)
        || response["done"].as_bool() != Some(true)
        || response["message"]["tool_calls"]
            .as_array()
            .is_some_and(|calls| !calls.is_empty())
    {
        return Err("private model returned an unexpected completion".into());
    }
    let prompt_tokens = response["prompt_eval_count"]
        .as_u64()
        .ok_or("missing prompt usage")?;
    let output_tokens = response["eval_count"]
        .as_u64()
        .filter(|count| *count <= TOKEN_BUDGET)
        .ok_or("missing or invalid generation usage")?;
    let output = response["message"]["content"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or("private model returned no text")?
        .to_owned();
    Ok(ModelReceipt {
        model: model.to_owned(),
        manifest_sha256: digest.to_owned(),
        endpoint: ENDPOINT.to_owned(),
        server_version: version,
        network_scope: "private loopback only".to_owned(),
        think_requested: payload["think"].as_bool(),
        json_requested: payload["format"] == "json",
        prompt_tokens,
        output_tokens,
        output,
    })
}

fn require_private_network(expected_host: &OsStr) -> Result<()> {
    let (net, pid) = expected_host
        .to_str()
        .and_then(|text| text.split_once(':'))
        .ok_or("missing host namespace evidence")?;
    let net: u64 = net.parse()?;
    let pid: u64 = pid.parse()?;
    if fs::metadata(NETWORK_NAMESPACE)?.ino() == net || fs::metadata(PID_NAMESPACE)?.ino() == pid {
        return Err("private model helper is still in a host namespace".into());
    }
    let interfaces = fs::read_to_string("/proc/net/dev")?;
    if interfaces
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, _)| name.trim())
        .collect::<Vec<_>>()
        != ["lo"]
    {
        return Err("private model namespace includes a non-loopback interface".into());
    }
    for (local, remote) in [
        (Ipv4Addr::UNSPECIFIED.to_string(), "192.0.2.1:9"),
        (Ipv6Addr::UNSPECIFIED.to_string(), "[2001:db8::1]:9"),
    ] {
        let socket = UdpSocket::bind((local.as_str(), 0))?;
        if !matches!(socket.connect(remote), Err(error) if error.raw_os_error() == Some(libc::ENETUNREACH))
        {
            return Err("private model namespace did not prove non-loopback route denial".into());
        }
    }
    Ok(())
}

fn client(deadline: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_global(Some(deadline))
        .build()
        .new_agent()
}

fn read_json<T: serde::de::DeserializeOwned>(reader: impl Read, limit: u64) -> Result<T> {
    let mut body = Vec::new();
    reader.take(limit + 1).read_to_end(&mut body)?;
    if body.len() as u64 > limit {
        return Err("private model response exceeded its wire limit".into());
    }
    Ok(serde_json::from_slice(&body)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_model_thinking_is_reviewed_without_changing_the_default() -> Result<()> {
        let route = Route {
            models: "/synthetic/models".into(),
            model: "fixture:1",
            digest: "fixture-digest",
            timeout: 120,
            think: None,
            json: false,
        };
        let default = route.review();
        assert!(default.get("think_requested").is_none());
        let request = chat_payload(route.model, "fixture prompt", route.think, route.json);
        assert!(request.get("think").is_none());
        assert!(request.get("format").is_none());
        assert_eq!(request["options"]["num_predict"], TOKEN_BUDGET);

        let route = route.with_thinking(parse_thinking(OsStr::new("false"))?);
        let changed = route.review();
        let mut expected = default;
        expected["think_requested"] = json!(false);
        assert_eq!(changed, expected);
        let mut expected = request;
        expected["think"] = json!(false);
        assert_eq!(
            chat_payload(route.model, "fixture prompt", route.think, route.json),
            expected
        );
        let route = route.with_json_output();
        assert_eq!(route.review()["format"], "json");
        assert_eq!(
            chat_payload(route.model, "fixture prompt", route.think, route.json)["format"],
            "json"
        );
        assert_eq!(parse_thinking(OsStr::new("default"))?, None);
        assert_eq!(parse_thinking(OsStr::new("true"))?, Some(true));
        assert!(parse_thinking(OsStr::new("high")).is_err());
        Ok(())
    }

    #[test]
    fn offline_timeout_cannot_exceed_review_envelope() -> Result<()> {
        assert!(model_timeout(0).is_err());
        assert_eq!(model_timeout(1)?, 1);
        assert_eq!(model_timeout(900)?, 900);
        assert!(model_timeout(901).is_err());
        Ok(())
    }

    #[test]
    fn local_model_selector_cannot_name_a_path_or_host() {
        assert!(manifest_path("model:tag").is_ok());
        assert!(manifest_path("author/model:tag").is_ok());
        for invalid in [
            "../model:tag",
            "model:..",
            "host/author/model:tag",
            "model:tag:cloud",
        ] {
            assert!(manifest_path(invalid).is_err());
        }
    }

    #[test]
    fn direct_helper_cannot_enter_the_current_host_network() -> Result<()> {
        let scope = format!(
            "{}:{}",
            fs::metadata(NETWORK_NAMESPACE)?.ino(),
            fs::metadata(PID_NAMESPACE)?.ino()
        );
        assert!(require_private_network(OsStr::new(&scope)).is_err());
        Ok(())
    }
}
