//! Exact Director review and execution of the synthetic repository compiler.

use std::{
    ffi::OsStr,
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};

use area51::{
    repository_capsule::RepositoryPath, repository_oracle::OracleCase,
    source_bundle::NamedSourceRevision,
};
use serde::Deserialize;

use crate::{
    Result, conformance,
    director::{open_record, organization_name, with_verified_state},
    director_assignment::execution_id,
    ledger::{
        Ledger,
        repository_assembly::{
            LedgerRepositoryAssemblyAuthority, RepositoryAssemblyInput, RepositoryAssemblyIntent,
            RepositoryAssemblyOrigin, RepositoryAssemblyResult,
        },
    },
    package_release::digest_hex,
    poc::repository_assembly::{self, RepositoryAssemblyOutcome},
};

// The private JSON draft can encode the bounded stdin as a pretty-printed byte array.
const MAX_DRAFT_BYTES: usize = 96 * 1024;
const MAX_REVIEW_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    program: String,
    nonce: String,
    expires_at: i64,
    entry: String,
    inputs: Vec<Input>,
    oracle: Option<OracleDraft>,
    offline_cargo: Option<OfflineCargoDraft>,
    python_check: Option<OracleDraft>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OfflineCargoDraft {
    vendor_sha256: String,
    expected_lock_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OracleDraft {
    argv: Vec<String>,
    stdin: Vec<u8>,
    expected_stdout_bytes: usize,
    expected_stdout_sha256: String,
    expected_exit: u8,
}

impl OracleDraft {
    fn into_case(self) -> Result<OracleCase> {
        let digest = parse_lower_hex(&self.expected_stdout_sha256)
            .ok_or("Oracle stdout SHA-256 must be 64 lowercase hexadecimal digits")?;
        Ok(OracleCase::new(
            self.argv,
            self.stdin,
            self.expected_stdout_bytes,
            digest,
            self.expected_exit,
        )?)
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Input {
    Source(Source),
    Artifact(Artifact),
    PatchArtifact(PatchArtifact),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    path: String,
    cell: String,
    name: String,
    revision: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    path: String,
    execution: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchArtifact {
    path: String,
    patch_execution: i64,
}

impl Draft {
    fn intent(
        self,
        director: [u8; 16],
        package_manifest: [u8; 32],
        compiler_overlay: [u8; 32],
    ) -> Result<RepositoryAssemblyIntent> {
        let program = organization_name(OsStr::new(&self.program))?.to_owned();
        let nonce = parse_nonce(&self.nonce)?;
        let python_check = self.python_check.is_some();
        if python_check && (self.oracle.is_some() || self.offline_cargo.is_some()) {
            return Err("Python check cannot share another Assembly recipe".into());
        }
        let maximum = if self.offline_cargo.is_some() || python_check {
            area51::repository_capsule::MAX_PATCH_INPUTS
        } else {
            8
        };
        if self.expires_at <= 0 || !(1..=maximum).contains(&self.inputs.len()) {
            return Err("Repository Assembly requires a positive expiry and bounded inputs".into());
        }
        let entry = RepositoryPath::new(&self.entry)?;
        let inputs = self
            .inputs
            .into_iter()
            .map(|input| {
                let (path, origin) = match input {
                    Input::Source(source) => (
                        source.path,
                        RepositoryAssemblyOrigin::Source {
                            cell: organization_name(OsStr::new(&source.cell))?.to_owned(),
                            target: NamedSourceRevision::new(&source.name, source.revision)?,
                        },
                    ),
                    Input::Artifact(artifact) if artifact.execution > 0 => (
                        artifact.path,
                        RepositoryAssemblyOrigin::Artifact {
                            execution: artifact.execution,
                        },
                    ),
                    Input::PatchArtifact(artifact) if artifact.patch_execution > 0 => (
                        artifact.path,
                        RepositoryAssemblyOrigin::PatchArtifact {
                            execution: artifact.patch_execution,
                        },
                    ),
                    Input::Artifact(_) | Input::PatchArtifact(_) => {
                        return Err("invalid Repository Assembly artifact execution".into());
                    }
                };
                Ok(RepositoryAssemblyInput {
                    path: RepositoryPath::new(&path)?,
                    origin,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if inputs.windows(2).any(|pair| pair[0].path >= pair[1].path) {
            return Err("Repository Assembly draft requires unique, path-sorted inputs".into());
        }
        Ok(RepositoryAssemblyIntent {
            director,
            program,
            nonce,
            expires_at: self.expires_at,
            package_manifest,
            compiler_overlay,
            entry,
            inputs,
            oracle: self
                .python_check
                .or(self.oracle)
                .map(OracleDraft::into_case)
                .transpose()?,
            python_check,
            offline_cargo: self
                .offline_cargo
                .map(|draft| -> Result<_> {
                    Ok(area51::repository_assembly::OfflineCargoPins {
                        vendor_sha256: parse_lower_hex(&draft.vendor_sha256)
                            .ok_or("invalid offline Cargo vendor SHA-256")?,
                        expected_lock_sha256: parse_lower_hex(&draft.expected_lock_sha256)
                            .ok_or("invalid offline Cargo lock SHA-256")?,
                    })
                })
                .transpose()?,
        })
    }
}

fn parse_nonce(text: &str) -> Result<[u8; 16]> {
    let nonce = parse_lower_hex(text)
        .ok_or("Repository Assembly nonce must be 32 lowercase hexadecimal digits")?;
    if nonce == [0; 16] {
        return Err("Repository Assembly nonce cannot be all zeroes".into());
    }
    Ok(nonce)
}

fn parse_lower_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2
        || !text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut bytes = [0; N];
    for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(bytes)
}

fn read_private(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = open_record(path)?.ok_or("missing private Repository Assembly draft or review")?;
    let before = file.metadata()?;
    if before.len() > limit as u64 {
        return Err("Repository Assembly draft or review exceeds its byte limit".into());
    }
    let mut bytes = Vec::new();
    (&file).take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err("Repository Assembly draft or review exceeds its byte limit".into());
    }
    let after = file.metadata()?;
    if after.nlink() != 1
        || after.mode() & 0o7777 != 0o600
        || after.uid() != before.uid()
        || after.len() != before.len()
        || after.len() != bytes.len() as u64
        || (
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        ) != (
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
        )
    {
        return Err("Repository Assembly draft or review changed during its private read".into());
    }
    Ok(bytes)
}

fn read_draft(path: &Path) -> Result<Draft> {
    serde_json::from_slice(&read_private(path, MAX_DRAFT_BYTES)?)
        .map_err(|_| "invalid Repository Assembly draft".into())
}

pub(crate) fn preview(state: &Path, draft: &Path) -> Result<()> {
    review(state, draft, None)
}

pub(crate) fn approve(state: &Path, draft: &Path, reviewed: &Path) -> Result<()> {
    review(state, draft, Some(reviewed))
}

fn review(state: &Path, draft: &Path, reviewed: Option<&Path>) -> Result<()> {
    let draft = read_draft(draft)?;
    let exact = reviewed
        .map(|path| read_private(path, MAX_REVIEW_BYTES))
        .transpose()?;
    let installation = conformance::installed_native()?;
    let compiler = conformance::verify_installed_assembly_compiler(&installation)?;
    if draft.python_check.is_some() {
        repository_assembly::require_python_overlay(&compiler.path)?;
    }
    with_verified_state(state, exact.is_some(), |path, director| {
        let intent = draft.intent(
            director,
            installation.manifest_digest,
            compiler.overlay_digest,
        )?;
        installation.generation.require_current()?;
        let output = if let Some(exact) = exact {
            let id = Ledger::open_for_launch(path)?.approve_repository_assembly(&intent, &exact)?;
            format!("Approved Repository Assembly {id}.\n").into_bytes()
        } else {
            Ledger::open_director_read_only(path)?
                .preview_repository_assembly(&intent)?
                .review
        };
        io::stdout().lock().write_all(&output)?;
        Ok(())
    })
}

pub(crate) fn run(state: &Path, draft: &Path, approval: &OsStr) -> Result<()> {
    let approval = execution_id(approval)?;
    let draft = read_draft(draft)?;
    let installation = conformance::installed_native()?;
    let compiler = conformance::verify_installed_assembly_compiler(&installation)?;
    if draft.python_check.is_some() {
        repository_assembly::require_python_overlay(&compiler.path)?;
    }
    let (state, intent, ledger, candidate) =
        with_verified_state(state, false, |path, director| {
            let intent = draft.intent(
                director,
                installation.manifest_digest,
                compiler.overlay_digest,
            )?;
            let ledger = Ledger::open_for_launch(path)?;
            let candidate = ledger.preview_approved_repository_assembly(&intent, approval)?;
            Ok((path.to_owned(), intent, ledger, candidate))
        })?;
    // The broker obtains fresh Director leases and consumes the approval before boot.
    if intent.python_check {
        for input in &intent.inputs {
            match input.origin {
                RepositoryAssemblyOrigin::Artifact { execution }
                | RepositoryAssemblyOrigin::PatchArtifact { execution } => {
                    println!(
                        "Publication: execution {execution} already published {:?}",
                        input.path.as_str()
                    );
                }
                _ => {}
            }
        }
    }
    let mut authority = LedgerRepositoryAssemblyAuthority::new(&ledger, &intent, approval);
    let run = repository_assembly::execute_reviewed(
        &state,
        intent.director,
        &intent.program,
        &installation,
        &candidate.plan,
        &mut authority,
    )?;
    show_result(&state, run, Some(intent.director))
}

pub(crate) fn result(state: &Path, run: &OsStr) -> Result<()> {
    show_result(state, execution_id(run)?, None)
}

pub(crate) fn lockfile(state: &Path, run: &OsStr) -> Result<()> {
    let run = execution_id(run)?;
    with_verified_state(state, false, |path, director| {
        let ledger = Ledger::open_director_read_only(path)?;
        let Some(RepositoryAssemblyResult::Finished(RepositoryAssemblyOutcome::OfflineCargoPass(
            lock,
        ))) = ledger.repository_assembly_run(director, run)?
        else {
            return Err("verified repository Cargo.lock is unavailable".into());
        };
        io::stdout().lock().write_all(&lock)?;
        Ok(())
    })
}

fn show_result(state: &Path, run: i64, expected_director: Option<[u8; 16]>) -> Result<()> {
    with_verified_state(state, false, |path, director| {
        if expected_director.is_some_and(|expected| expected != director) {
            return Err("Director identity changed before Repository Assembly result".into());
        }
        let result = Ledger::open_director_read_only(path)?
            .repository_assembly_run(director, run)?
            .ok_or("exact Repository Assembly run is unavailable")?;
        write_result(&mut io::stdout().lock(), run, result)
    })
}

fn write_result(output: &mut impl Write, run: i64, result: RepositoryAssemblyResult) -> Result<()> {
    use RepositoryAssemblyOutcome::{
        Aborted, OfflineCargoPass, OracleMismatch, OraclePass, ReportedFailure, ReportedPass,
    };
    use RepositoryAssemblyResult::{Finished, Pending};

    let status = match &result {
        Pending => "pending",
        Finished(ReportedPass) => "guest-reported pass",
        Finished(OfflineCargoPass(_)) => "guest-reported pass with exact reviewed Cargo.lock",
        Finished(ReportedFailure(_)) => "guest-reported failure",
        Finished(OraclePass(_)) => "Director-verified transcript pass",
        Finished(OracleMismatch(_)) => "Director-verified transcript mismatch",
        Finished(Aborted) => "aborted",
    };
    writeln!(output, "Repository Assembly run {run} | {status}")?;
    match result {
        Finished(ReportedFailure(bytes)) => {
            writeln!(output, "{}", super::display_guest_diagnostic(&bytes))?;
        }
        Finished(OraclePass(evidence) | OracleMismatch(evidence)) => {
            let exit = evidence
                .exit_code
                .map_or_else(|| "abnormal".into(), |code| code.to_string());
            writeln!(
                output,
                "Observed stdout bytes {} | SHA-256 {} | exit {exit} | stderr empty {}",
                evidence.stdout_len,
                digest_hex(&evidence.stdout_sha256),
                evidence.stderr_empty
            )?;
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: &str = "000102030405060708090a0b0c0d0e0f";

    fn draft_value() -> serde_json::Value {
        serde_json::json!({
            "program": "Reviewed checkout",
            "nonce": NONCE,
            "expires_at": 1,
            "entry": "src/main.rs",
            "inputs": [
                {"path": "src/main.rs", "cell": "Core", "name": "main.rs", "revision": 1},
                {"path": "src/puzzles.rs", "execution": 17}
            ]
        })
    }

    #[test]
    fn repository_assembly_draft_requires_exact_origins_and_order() -> Result<()> {
        let value = draft_value();
        let intent =
            serde_json::from_value::<Draft>(value.clone())?.intent([1; 16], [2; 32], [3; 32])?;
        assert_eq!(intent.nonce, core::array::from_fn(|i| i as u8));
        assert!(intent.oracle.is_none());
        assert_eq!(intent.inputs[0].path.as_str(), "src/main.rs");
        assert!(matches!(
            intent.inputs[1].origin,
            RepositoryAssemblyOrigin::Artifact { execution: 17 }
        ));

        let mut changed = value.clone();
        changed["inputs"][0]["execution"] = 17.into();
        assert!(serde_json::from_value::<Draft>(changed).is_err());

        let mut changed = value.clone();
        changed["inputs"].as_array_mut().unwrap().reverse();
        assert!(
            serde_json::from_value::<Draft>(changed)?
                .intent([1; 16], [2; 32], [3; 32])
                .is_err()
        );

        let mut changed = value;
        changed["inputs"][1]["path"] = "../puzzles.rs".into();
        assert!(
            serde_json::from_value::<Draft>(changed)?
                .intent([1; 16], [2; 32], [3; 32])
                .is_err()
        );
        for invalid in [
            "",
            "00000000000000000000000000000000",
            "000102030405060708090A0B0C0D0E0F",
        ] {
            assert!(parse_nonce(invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn repository_assembly_oracle_draft_is_exact_and_bounded() -> Result<()> {
        use area51::repository_oracle::{
            MAX_ORACLE_ARGUMENT_BYTES, MAX_ORACLE_STDIN_BYTES, MAX_ORACLE_STDOUT_BYTES,
        };

        let mut draft = draft_value();
        draft["oracle"] = serde_json::json!({
            "argv": ["17; literal", ""],
            "stdin": [49, 0, 255, 10],
            "expected_stdout_bytes": 17,
            "expected_stdout_sha256": "a0".repeat(32),
            "expected_exit": 7,
        });
        let parse =
            |value| serde_json::from_value::<Draft>(value)?.intent([1; 16], [2; 32], [3; 32]);
        let case = parse(draft.clone())?.oracle.expect("present Oracle case");
        assert_eq!(case.argv(), ["17; literal", ""]);
        assert_eq!(case.stdin(), &[49, 0, 255, 10]);
        assert_eq!(case.stdout_len(), 17);
        assert_eq!(case.stdout_sha256(), &[0xa0; 32]);
        assert_eq!(case.exit_code(), 7);

        for (field, value) in [
            ("expected_stdout_sha256", serde_json::json!("A0".repeat(32))),
            ("expected_stdout_sha256", serde_json::json!("a0".repeat(31))),
            (
                "expected_stdout_bytes",
                serde_json::json!(MAX_ORACLE_STDOUT_BYTES + 1),
            ),
            ("expected_exit", serde_json::json!(256)),
            (
                "argv",
                serde_json::json!(["a".repeat(MAX_ORACLE_ARGUMENT_BYTES + 1)]),
            ),
            (
                "stdin",
                serde_json::json!(vec![0; MAX_ORACLE_STDIN_BYTES + 1]),
            ),
            ("stdin", serde_json::json!([256])),
            ("command", serde_json::json!("unknown field")),
        ] {
            let mut changed = draft.clone();
            changed["oracle"][field] = value;
            assert!(parse(changed).is_err(), "{field}");
        }
        Ok(())
    }

    #[test]
    fn repository_assembly_oracle_result_is_bounded_metadata() -> Result<()> {
        use crate::poc::repository_assembly::OracleEvidence;

        let evidence = OracleEvidence {
            stdout_sha256: [0x91; 32],
            stdout_len: 77,
            exit_code: None,
            stderr_empty: false,
        };
        let result =
            RepositoryAssemblyResult::Finished(RepositoryAssemblyOutcome::OracleMismatch(evidence));
        let mut output = Vec::new();
        write_result(&mut output, 12, result)?;
        assert_eq!(
            String::from_utf8(output)?,
            format!(
                "Repository Assembly run 12 | Director-verified transcript mismatch\nObserved stdout bytes 77 | SHA-256 {} | exit abnormal | stderr empty false\n",
                "91".repeat(32)
            )
        );
        Ok(())
    }

    #[test]
    fn repository_assembly_draft_read_requires_private_bounded_regular_input() -> Result<()> {
        use std::fs::{self, OpenOptions};
        use std::os::unix::fs::OpenOptionsExt;

        let directory = tempfile::tempdir()?;
        let draft = directory.path().join("draft");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&draft)?
            .write_all(b"abc")?;
        assert_eq!(read_private(&draft, 3)?, b"abc");
        assert!(read_private(&draft, 2).is_err());
        let alias = directory.path().join("alias");
        fs::hard_link(&draft, alias)?;
        assert!(read_private(&draft, 3).is_err());
        Ok(())
    }
}
