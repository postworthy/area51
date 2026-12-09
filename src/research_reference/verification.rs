//! Director-reviewed independent comparison of a registered Implementation.
//! Test expectations remain outside the candidate's guest.

use area51::{
    clean_room_wire::MAX_VERIFY_CASES,
    repository_assembly::RepositoryAssembly,
    repository_capsule::{MAX_REPOSITORY_OUTPUT_BYTES, RepositoryPath},
    research_observation::{MAX_OUTPUT_BYTES, Probe, ProbeOutcome},
};
use serde_json::{Value, json};

use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    program: String,
    assignment: u32,
    request: u64,
    expires_at: i64,
    cases: Vec<Case>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Case {
    args: Vec<String>,
    stdin: Vec<u8>,
    exit_code: u8,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

pub(crate) struct AssemblyReview<'a> {
    pub(crate) state: &'a Path,
    pub(crate) director: [u8; 16],
    pub(crate) program: &'a str,
    pub(crate) assignment: u32,
    pub(crate) expires_at: i64,
    pub(crate) candidate: [u8; 32],
    pub(crate) package_manifest: [u8; 32],
    pub(crate) compiler_overlay: [u8; 32],
}

pub(crate) fn run(
    state: &Path,
    draft: &Path,
    candidate: &Path,
    finish: Option<(&Path, &Path)>,
) -> Result<()> {
    let plan: Draft = serde_json::from_slice(&read_file(draft, MAX_OBSERVATION_PLAN_BYTES)?)?;
    let now = current_seconds()?;
    if plan.assignment == 0
        || plan.request == 0
        || !(now + 1..=now + 3600).contains(&plan.expires_at)
        || !(1..=MAX_VERIFY_CASES).contains(&plan.cases.len())
    {
        return Err("independent verification requires a current bounded case plan".into());
    }
    let probes = plan
        .cases
        .iter()
        .map(|case| {
            if case.stdout.len() > MAX_OUTPUT_BYTES || case.stderr.len() > MAX_OUTPUT_BYTES {
                return Err("expected stream exceeds the Assembly output limit".into());
            }
            Ok(Probe::new(case.args.clone(), case.stdin.clone())?)
        })
        .collect::<Result<Vec<_>>>()?;
    let candidate = read_file(candidate, 3 * MAX_OBSERVATION_PLAN_BYTES)?;
    let receipt = Sha256::digest(&candidate).into();
    let authority = crate::director::VerifiedStateLease::acquire(state, finish.is_some())?;
    let state = authority.path.clone();
    let program = organization_name(OsStr::new(&plan.program))?;
    Ledger::open_director_read_only(&state)?.require_clean_room_candidate(
        authority.identity,
        program,
        plan.assignment,
        receipt,
    )?;
    let candidate: Value = serde_json::from_slice(&candidate)?;
    let source = candidate["result"]["output"]
        .as_str()
        .ok_or("Implementation receipt has no source")?;
    let source = rust_source(source)?;
    let path = RepositoryPath::new("main.rs")?;
    let recipe = RepositoryAssembly::new(path.clone(), vec![(path, source.as_bytes().to_vec())])?;
    let installation = crate::conformance::installed_native()?;
    let compiler = crate::conformance::verify_installed_assembly_compiler(&installation)?;
    let review = AssemblyReview {
        state: &state,
        director: authority.identity,
        program,
        assignment: plan.assignment,
        expires_at: plan.expires_at,
        candidate: receipt,
        package_manifest: installation.manifest_digest,
        compiler_overlay: compiler.overlay_digest,
    };
    // Compact serialization is intentional. An 8 KiB binary stdin probe can
    // otherwise dominate the private review with JSON indentation.
    let mut preview = serde_json::to_vec(&json!({
        "version": 1,
        "action": "independent Assembly: compare exact exit, stdout and stderr",
        "director": digest_hex(&review.director),
        "program": review.program, "assignment": review.assignment, "request": plan.request,
        "expires_at": review.expires_at,
        "candidate_receipt_sha256": digest_hex(&review.candidate),
        "source_sha256": digest_hex(&Sha256::digest(source.as_bytes())),
        "installation_sha256": digest_hex(&review.package_manifest),
        "compiler_sha256": digest_hex(&review.compiler_overlay),
        "source": source,
        "cases": plan.cases,
    }))?;
    preview.push(b'\n');
    if preview.len() > 2 * MAX_OBSERVATION_PLAN_BYTES {
        return Err("verification review exceeds its byte bound".into());
    }
    let Some((exact, output)) = finish else {
        io::stdout().lock().write_all(&preview)?;
        return Ok(());
    };
    if read_file(exact, 2 * MAX_OBSERVATION_PLAN_BYTES)? != preview {
        return Err("independent Assembly differs from its exact review".into());
    }
    require_launch_host()?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(output)?;
    let approval = Sha256::digest(&preview).into();
    Ledger::open_for_launch(&state)?.reserve_clean_room_verification(&review, approval)?;
    drop(authority);
    let observations =
        crate::poc::check_clean_room_replacement(&review, &installation, &recipe, &probes)?;
    let (outcome, cases) = compare(&plan.cases, observations)?;
    let mut report = serde_json::to_vec_pretty(&json!({
        "version": 1,
        "outcome": outcome,
        "cases": cases,
        "review_sha256": digest_hex(&approval),
        "candidate_receipt_sha256": digest_hex(&review.candidate),
    }))?;
    report.push(b'\n');
    with_verified_state(&state, true, |state, director| {
        if director != review.director {
            return Err("Assembly verification crossed Director state".into());
        }
        installation.generation.require_current()?;
        Ledger::open_for_launch(state)?.complete_clean_room_verification(
            director,
            approval,
            outcome,
            Sha256::digest(&report).into(),
        )
    })?;
    output.write_all(&report)?;
    output.sync_all()?;
    if outcome != "pass" {
        return Err(format!("clean-room Assembly finished with {outcome}").into());
    }
    Ok(())
}

/// Write only the exact source already verified and entered as a pass in this
/// Director's ledger. Never rerun a candidate or export a failed result.
pub(crate) fn export(
    state: &Path,
    candidate: &Path,
    review: &Path,
    report: &Path,
    destination: &Path,
) -> Result<()> {
    let authority = crate::director::VerifiedStateLease::acquire(state, false)?;
    let candidate = read_file(candidate, 3 * MAX_OBSERVATION_PLAN_BYTES)?;
    let review = read_file(review, 2 * MAX_OBSERVATION_PLAN_BYTES)?;
    let report = read_file(report, MAX_OBSERVATION_PLAN_BYTES)?;
    let candidate_sha: [u8; 32] = Sha256::digest(&candidate).into();
    let review_sha: [u8; 32] = Sha256::digest(&review).into();
    let report_sha: [u8; 32] = Sha256::digest(&report).into();
    Ledger::open_director_read_only(&authority.path)?.require_passing_clean_room_export(
        authority.identity,
        review_sha,
        candidate_sha,
        report_sha,
    )?;
    let candidate: Value = serde_json::from_slice(&candidate)?;
    let review: Value = serde_json::from_slice(&review)?;
    let report: Value = serde_json::from_slice(&report)?;
    let source = rust_source(
        candidate["result"]["output"]
            .as_str()
            .ok_or("verified candidate did not contain source")?,
    )?;
    let source_hash = digest_hex(&Sha256::digest(source.as_bytes()));
    if review["source_sha256"].as_str() != Some(&source_hash)
        || report["outcome"] != "pass"
        || report["review_sha256"].as_str() != Some(&digest_hex(&review_sha))
        || report["candidate_receipt_sha256"].as_str() != Some(&digest_hex(&candidate_sha))
    {
        return Err("clean-room export evidence is internally inconsistent".into());
    }
    authority.require_current()?;
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut output = tempfile::NamedTempFile::new_in(parent)?;
    output.write_all(source.as_bytes())?;
    output.as_file().sync_all()?;
    output.persist_noclobber(destination)?;
    println!("Exported verified clean-room source | SHA-256 {source_hash}");
    Ok(())
}

pub(super) fn rust_source(text: &str) -> Result<&str> {
    let text = text.trim();
    let mut fences = text.match_indices("```");
    let text = match (fences.next(), fences.next(), fences.next()) {
        (None, None, None) => text,
        (Some((start, _)), Some((end, _)), None) => {
            let opening = &text[start..end];
            if (start != 0 && !text[..start].ends_with('\n'))
                || !matches!(text[end + 3..].chars().next(), None | Some('\n' | '\r'))
                || !opening.ends_with('\n')
            {
                return Err("malformed Implementation source fence".into());
            }
            opening
                .strip_prefix("```rust\n")
                .or_else(|| opening.strip_prefix("```rust\r\n"))
                .ok_or("Implementation fence must be labelled Rust")?
        }
        _ => return Err("Implementation has ambiguous or incomplete source fences".into()),
    };
    if text.is_empty()
        || text.len() > MAX_REPOSITORY_OUTPUT_BYTES
        || text.contains('\0')
        || text
            .lines()
            .any(|line| line.trim_start().starts_with("```"))
    {
        return Err("Implementation did not return a single bounded Rust source file".into());
    }
    Ok(text)
}

fn compare(
    cases: &[Case],
    observations: Option<Vec<ProbeOutcome>>,
) -> Result<(&'static str, Vec<Value>)> {
    let Some(seen) = observations else {
        return Ok(("compile-rejected", vec![]));
    };
    if cases.len() != seen.len() || cases.is_empty() {
        return Err("Assembly did not return an observation for each reviewed case".into());
    }
    let mut matches = true;
    let report = cases
        .iter()
        .zip(seen)
        .enumerate()
        .map(|(index, (expected, actual))| {
            let case = index + 1;
            if let Ok(actual) = actual {
                let exit = expected.exit_code == actual.code;
                let stdout = expected.stdout == actual.stdout;
                let stderr = expected.stderr == actual.stderr;
                matches &= exit && stdout && stderr;
                json!({"case":case,"exit_match":exit,"stdout_match":stdout,"stderr_match":stderr})
            } else {
                matches = false;
                json!({"case":case,"observed":false})
            }
        })
        .collect();
    Ok((if matches { "pass" } else { "mismatch" }, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use area51::research_observation::Observation;

    #[test]
    fn nonempty_stderr_is_checked_exactly_and_not_exposed_in_the_report() -> Result<()> {
        let cases = [Case {
            args: vec![],
            stdin: vec![],
            exit_code: 2,
            stdout: vec![],
            stderr: b"usage\n".to_vec(),
        }];
        for (stderr, outcome) in [
            (b"usage\n".as_slice(), "pass"),
            (b"forged".as_slice(), "mismatch"),
        ] {
            let (actual, report) = compare(
                &cases,
                Some(vec![Ok(Observation {
                    code: 2,
                    stdout: Vec::new(),
                    stderr: stderr.to_vec(),
                })]),
            )?;
            assert_eq!(actual, outcome);
            assert!(!serde_json::to_string(&report)?.contains("usage"));
        }
        assert!(compare(&cases, Some(vec![])).is_err());
        assert!(rust_source("```rust\nfn main() {}\n```").is_ok());
        assert_eq!(
            rust_source("Here is the file:\n```rust\nfn main() {}\n```\nEnd.")?,
            "fn main() {}\n"
        );
        assert!(rust_source("```rust\nfn main() {}").is_err());
        assert!(rust_source("```rust\nfn main() {}\n```\n```rust\nfn main() {}\n```").is_err());
        Ok(())
    }
}
