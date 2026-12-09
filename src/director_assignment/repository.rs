//! Director review for a bounded repository assignment.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{
    ffi::OsStr,
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use area51::{
    hangar_environment::{BundledTool, InitialOci},
    repository_capsule::{
        RepositoryCapsule, RepositoryInput, RepositoryOutput, RepositoryPatchGrant, RepositoryPath,
        RepositoryWrite,
    },
    repository_patch::{FilePatch, MAX_PATCH_EDIT_BYTES, MAX_PATCH_HUNKS, PatchHunk},
    source_bundle::NamedSourceRevision,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{Result, director_checkout::escape_json_for_terminal};

use super::{
    Ledger, MAX_INPUT_BYTES, Scope, conformance, hex, organization_name, read_file,
    with_verified_state,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    assignment: u32,
    program: String,
    cell: String,
    output: Option<String>,
    output_revision: Option<u32>,
    patch: Option<PatchDraft>,
    output_bytes: Option<usize>,
    output_auto_grow_to: Option<usize>,
    paged_model_input_bytes: Option<usize>,
    inputs: Vec<Input>,
    brief: String,
    expires_at: Option<i64>,
    oci_catalog_review: Option<String>,
    oci_preapproved_tool: Option<String>,
    oci_tool_bundle_sha256: Option<String>,
    opaque_input: Option<OpaqueDraft>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpaqueDraft {
    name: String,
    sha256: String,
    window: Option<OpaqueWindowDraft>,
    invocation: Option<OpaqueInvocationDraft>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpaqueInvocationDraft {
    args: Vec<String>,
    stdin: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpaqueWindowDraft {
    offset: usize,
    length: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchDraft {
    writes: Vec<WriteDraft>,
    initial_edit_bytes: usize,
    max_edit_bytes: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteDraft {
    path: String,
    base_revision: u32,
    output_revision: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    path: String,
    name: String,
    revision: u32,
}

pub(crate) fn proposal_schema() -> serde_json::Value {
    use serde_json::json;
    let positive = json!({"type":"integer","minimum":1});
    let nonnegative = json!({"type":"integer","minimum":0});
    let string = json!({"type":"string"});
    let digest = json!({"type":"string","pattern":"^[0-9a-f]{12,64}$",
        "description":"Full lowercase SHA-256 or an unambiguous prefix of at least 12 digits from a full digest in the current Director message. Only the full digest is stored in the draft."});
    json!({
        "type":"object","additionalProperties":false,
        "description":"Private repository Assignment draft. Use named source revisions and relative worker paths, not host paths. This does not approve or launch.",
        "required":["assignment","program","cell","brief","inputs"],
        "properties": {
            "assignment":positive,"program":string,"cell":string,"brief":string,
            "inputs":{"type":"array","minItems":1,"items":{
                "type":"object","additionalProperties":false,"required":["name","revision","path"],
                "properties":{"name":string,"revision":positive,"path":string}
            }},
            "output":string,"output_revision":positive,"output_bytes":positive,"output_auto_grow_to":positive,
            "paged_model_input_bytes":positive,"expires_at":positive,
            "oci_catalog_review":digest,"oci_preapproved_tool":string,"oci_tool_bundle_sha256":digest,
            "opaque_input":{"type":"object","additionalProperties":false,"required":["name","sha256"],
                "properties":{"name":string,"sha256":digest,
                    "window":{"type":"object","additionalProperties":false,"required":["offset","length"],
                              "properties":{"offset":nonnegative,"length":positive}},
                    "invocation":{"type":"object","additionalProperties":false,"required":["args","stdin"],
                                  "properties":{"args":{"type":"array","items":string},
                                                "stdin":{"type":"array","items":{"type":"integer","minimum":0,"maximum":255}}}}
                }
            },
            "patch":{"type":"object","additionalProperties":false,"required":["writes","initial_edit_bytes","max_edit_bytes"],
                     "properties":{"initial_edit_bytes":positive,"max_edit_bytes":positive,
                        "writes":{"type":"array","items":{"type":"object","additionalProperties":false,
                                  "required":["path","base_revision","output_revision"],
                                  "properties":{"path":string,"base_revision":positive,"output_revision":positive}}}}
            }
        }
    })
}

/// Validate the same closed draft shape used by the CLI before storing a
/// model-authored proposal. Acceptance here grants no resource access.
pub(crate) fn encode_proposed_draft(value: &serde_json::Value) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_INPUT_BYTES {
        return Err("proposed Assignment draft exceeds its byte bound".into());
    }
    let draft: Draft =
        serde_json::from_slice(&bytes).map_err(|_| "invalid repository Assignment draft")?;
    if draft.assignment == 0 || draft.brief.trim().is_empty() {
        return Err("an Assignment draft needs a positive ID and a nonempty brief".into());
    }
    organization_name(OsStr::new(&draft.program))?;
    organization_name(OsStr::new(&draft.cell))?;
    for digest in [
        draft.oci_catalog_review.as_deref(),
        draft.oci_tool_bundle_sha256.as_deref(),
        draft
            .opaque_input
            .as_ref()
            .map(|input| input.sha256.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        if !crate::package_release::valid_digest(digest) {
            return Err("repository Assignment draft requires full lowercase SHA-256 pins".into());
        }
    }
    if let Some(opaque) = &draft.opaque_input {
        RepositoryPath::new(&opaque.name)?;
        if draft
            .inputs
            .iter()
            .any(|input| input.name == opaque.name || input.path == opaque.name)
        {
            return Err(
                "the opaque input must not also be listed as an ordinary repository input".into(),
            );
        }
        if opaque.invocation.is_some()
            && (opaque.window.is_some() || draft.oci_preapproved_tool.is_some())
        {
            return Err(
                "choose static inspection, a byte window, or invocation, not a combination".into(),
            );
        }
        if opaque.window.is_some()
            && draft.oci_preapproved_tool.as_deref() != Some(BundledTool::BYTE_WINDOW_KEY)
        {
            return Err(
                "a byte window needs inspect.byte-window; omit window for static inspection".into(),
            );
        }
    }
    for input in &draft.inputs {
        NamedSourceRevision::new(&input.name, input.revision)?;
        RepositoryPath::new(&input.path)?;
    }
    if let Some(path) = &draft.output {
        RepositoryPath::new(path)?;
    }
    if let Some(patch) = &draft.patch {
        for write in &patch.writes {
            RepositoryPath::new(&write.path)?;
        }
    }
    Ok(bytes)
}

#[test]
fn proposed_opaque_source_cannot_be_named_as_an_ordinary_input() -> Result<()> {
    let mut draft = serde_json::json!({
        "assignment":1,"program":"Synthetic","cell":"Build","brief":"Write a spec.",
        "opaque_input":{"name":"reference.bin","sha256":"11".repeat(32)},
        "inputs":[{"name":"reference.bin","path":"alias.txt","revision":1}]
    });
    assert!(
        encode_proposed_draft(&draft)
            .unwrap_err()
            .to_string()
            .contains("must not also be listed")
    );
    draft["inputs"][0]["name"] = serde_json::json!("seed.txt");
    draft["inputs"][0]["path"] = serde_json::json!("reference.bin");
    assert!(encode_proposed_draft(&draft).is_err());
    draft["inputs"][0]["path"] = serde_json::json!("seed.txt");
    encode_proposed_draft(&draft)?;
    Ok(())
}

pub(crate) fn review(state: &Path, draft: &Path, approved: Option<&Path>) -> Result<()> {
    let installation = conformance::installed_native()?;
    review_with_manifest(
        state,
        draft,
        approved,
        &installation.manifest_digest,
        &mut io::stdout().lock(),
    )
}

fn review_with_manifest(
    state: &Path,
    draft: &Path,
    approved: Option<&Path>,
    manifest_digest: &[u8; 32],
    terminal: &mut impl Write,
) -> Result<()> {
    let raw = read_file(draft, 96 * 1024)?;
    let draft: Draft =
        serde_json::from_slice(&raw).map_err(|_| "invalid repository Assignment draft")?;
    if raw.len() > MAX_INPUT_BYTES
        && draft
            .opaque_input
            .as_ref()
            .is_none_or(|input| input.invocation.is_none())
    {
        return Err("repository Assignment draft exceeds its byte bound".into());
    }
    let scope = Scope {
        program: organization_name(OsStr::new(&draft.program))?,
        cell: organization_name(OsStr::new(&draft.cell))?,
    };
    with_verified_state(state, approved.is_some(), |state, director| {
        let ledger = if approved.is_some() {
            Ledger::open_for_launch(state)?
        } else {
            Ledger::open_read_only(state)?
        };
        ledger.require_cell(scope)?;
        let initial_oci: Option<InitialOci> = match draft.oci_catalog_review.as_deref() {
            None if draft.oci_preapproved_tool.is_none()
                && draft.oci_tool_bundle_sha256.is_none() =>
            {
                None
            }
            None => return Err("a preapproved tool needs an exact OCI catalog review".into()),
            Some(digest) => {
                #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                {
                    let hash = crate::oci_catalog::hash_arg(digest)?;
                    ledger.resolve_oci(crate::oci_catalog::LaunchGate {
                        director,
                        scope,
                        hash,
                        expires_at: 0,
                    })?;
                    let tool = draft
                        .oci_preapproved_tool
                        .as_deref()
                        .map(BundledTool::from_key)
                        .transpose()?;
                    let bundle = draft
                        .oci_tool_bundle_sha256
                        .as_deref()
                        .map(crate::oci_catalog::hash_arg)
                        .transpose()?;
                    if (tool == Some(BundledTool::CObject)) != bundle.is_some() {
                        return Err("the C build tool requires its exact imported bundle, and other tools accept no bundle".into());
                    }
                    if let Some(digest) = bundle {
                        crate::tool_bundle::read_from(state, digest)?;
                    }
                    Some(InitialOci {
                        catalog_review: hash,
                        preapproved_tool: tool,
                        bundle,
                    })
                }
                #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
                {
                    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                    {
                        let requested = draft
                            .oci_preapproved_tool
                            .as_deref()
                            .map(BundledTool::from_key)
                            .transpose()?;
                        if requested.is_some_and(|tool| tool != BundledTool::Sha256)
                            || draft.oci_tool_bundle_sha256.is_some()
                            || draft.opaque_input.is_some()
                        {
                            return Err("reviewed Apple OCI launch supports only the optional checksum of a reviewed source revision".into());
                        }
                        let hash = crate::oci_catalog::hash_arg(digest)?;
                        ledger.resolve_oci(crate::oci_catalog::LaunchGate {
                            director,
                            scope,
                            hash,
                            expires_at: 0,
                        })?;
                        Some(InitialOci {
                            catalog_review: hash,
                            preapproved_tool: requested,
                            bundle: None,
                        })
                    }
                    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
                    {
                        let _ = digest;
                        return Err("Native OCI backing is not available on this host".into());
                    }
                }
            }
        };
        let mut selected = draft
            .inputs
            .iter()
            .map(|input| {
                Ok((
                    NamedSourceRevision::new(&input.name, input.revision)?,
                    RepositoryPath::new(&input.path)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        selected.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        let names: Vec<_> = selected.iter().map(|(name, _)| name.clone()).collect();
        let sources = if draft.patch.is_some() {
            ledger.reviewable_repository_sources_for(scope, &names, true)?
        } else {
            ledger.reviewable_repository_sources(scope, &names)?
        };
        let mut inputs = selected
            .iter()
            .zip(&sources)
            .map(|((target, path), source)| {
                RepositoryInput::new(path.clone(), target.clone(), source.digest)
            })
            .collect::<Vec<_>>();
        inputs.sort_unstable_by(|left, right| left.path().cmp(right.path()));
        let capsule = if let Some(patch) = draft.patch {
            if draft.output.is_some()
                || draft.output_revision.is_some()
                || draft.output_bytes.is_some()
                || draft.output_auto_grow_to.is_some()
            {
                return Err(
                    "repository patch grant cannot include a legacy replacement grant".into(),
                );
            }
            let mut writes = patch
                .writes
                .into_iter()
                .map(|write| {
                    let path = RepositoryPath::new(&write.path)?;
                    let base = inputs
                        .iter()
                        .find(|input| {
                            input.path() == &path
                                && input.source().revision() == write.base_revision
                        })
                        .ok_or("repository write has no exact reviewed base revision")?;
                    Ok(RepositoryWrite::new(
                        path,
                        write.base_revision,
                        *base.sha256(),
                        write.output_revision,
                    )?)
                })
                .collect::<Result<Vec<_>>>()?;
            writes.sort_unstable_by(|a, b| a.path().cmp(b.path()));
            RepositoryCapsule::new_patch(
                draft.assignment,
                RepositoryPatchGrant::new(writes, patch.initial_edit_bytes, patch.max_edit_bytes)?,
                inputs,
                &draft.brief,
                draft
                    .paged_model_input_bytes
                    .ok_or("repository patch requires an explicit paged model input budget")?,
            )?
        } else {
            let output_path = RepositoryPath::new(
                draft
                    .output
                    .as_deref()
                    .ok_or("replacement requires an output path")?,
            )?;
            let revision = draft
                .output_revision
                .ok_or("replacement requires an output revision")?;
            let base = *inputs
                .iter()
                .find(|input| input.path() == &output_path)
                .ok_or("the path to replace must have an explicitly reviewed base revision")?
                .sha256();
            let initial = draft
                .output_bytes
                .unwrap_or(area51::repository_capsule::DEFAULT_OUTPUT_BYTES);
            let ceiling = draft.output_auto_grow_to.unwrap_or_else(|| {
                if draft.output_bytes.is_none() {
                    area51::repository_capsule::MAX_REPOSITORY_OUTPUT_BYTES
                } else {
                    initial
                }
            });
            let capsule = RepositoryCapsule::new(
                draft.assignment,
                RepositoryOutput::with_elastic_bytes(
                    output_path,
                    revision,
                    base,
                    initial,
                    ceiling,
                )?,
                inputs,
                &draft.brief,
            )?;
            if let Some(bytes) = draft.paged_model_input_bytes {
                capsule.with_paged_model_disclosure(bytes)?
            } else {
                capsule
            }
        };
        let capsule = if let Some(opaque) = draft.opaque_input {
            let digest = parse_sha256(&opaque.sha256)?;
            let name = RepositoryPath::new(&opaque.name)?;
            let input = if let Some(invocation) = opaque.invocation {
                if !cfg!(all(target_os = "linux", target_arch = "x86_64"))
                    || opaque.window.is_some()
                    || !initial_oci
                        .is_some_and(|oci| oci.preapproved_tool.is_none() && oci.bundle.is_none())
                {
                    return Err("reviewed invocation requires Linux x86-64, exact OCI backing and no other opaque operation".into());
                }
                ledger.review_repository_invocation(
                    director,
                    scope,
                    digest,
                    name,
                    area51::research_observation::Probe::new(invocation.args, invocation.stdin)?,
                )?
            } else {
                let input = ledger.review_repository_opaque(
                    director,
                    scope,
                    digest,
                    name,
                    opaque.window.map(|window| (window.offset, window.length)),
                )?;
                if !initial_oci.is_some_and(|oci| {
                    oci.preapproved_tool
                        .is_some_and(|tool| input.permits_tool(tool))
                        && oci.bundle.is_none()
                }) {
                    return Err(
                        "opaque input requires the exact reviewed OCI inspection profile".into(),
                    );
                }
                input
            };
            capsule.with_opaque_input(input)?
        } else {
            if initial_oci
                .is_some_and(|oci| oci.preapproved_tool.is_some_and(BundledTool::opaque_only))
            {
                return Err("an opaque inspection tool requires an exact opaque input".into());
            }
            capsule
        };
        let encoded = render_environment_review(
            director,
            scope,
            &capsule,
            &sources,
            draft.expires_at,
            manifest_digest,
            initial_oci,
        )?;
        if let Some(approved) = approved {
            if read_file(approved, 96 * 1024)? != encoded.as_bytes() {
                return Err("repository Assignment differs from the exact review".into());
            }
            let digest = Sha256::digest(encoded).into();
            if initial_oci.is_some() {
                ledger.approve_repository_environment(
                    director,
                    scope,
                    &capsule,
                    &digest,
                    draft.expires_at,
                    initial_oci,
                )?;
            } else {
                ledger.approve_repository_assignment(
                    director,
                    scope,
                    &capsule,
                    &digest,
                    draft.expires_at,
                )?;
            }
            let receipt = ledger.approved_repository_assignment(director, capsule.assignment())?;
            writeln!(
                terminal,
                "Approved repository Assignment {} for {}/{} | {} inputs | review SHA-256 {} | expiry {}",
                receipt.capsule.assignment(),
                receipt.scope.program,
                receipt.scope.cell,
                receipt.sources.len(),
                hex(&receipt.review_digest),
                receipt
                    .expires_at
                    .map_or_else(|| "none".into(), |expiry| expiry.to_string())
            )?;
        } else {
            terminal.write_all(encoded.as_bytes())?;
        }
        Ok(())
    })
}

pub(crate) fn require_installation_review(
    director: [u8; 16],
    approved: &crate::ledger::ApprovedRepositoryAssignment,
    installation: &conformance::VerifiedNativeInstallation,
) -> Result<()> {
    if installation.purpose != crate::package_release::ReleasePurpose::Synthetic {
        return Err("synthetic repository runtime requires a synthetic installation".into());
    }
    let review = render_environment_review(
        director,
        Scope {
            program: &approved.scope.program,
            cell: &approved.scope.cell,
        },
        &approved.capsule,
        &approved.sources,
        approved.expires_at,
        &installation.manifest_digest,
        approved.initial_oci,
    )?;
    if <[u8; 32]>::from(Sha256::digest(review)) != approved.review_digest {
        return Err(
            "repository Assignment approval does not match this installation and policy".into(),
        );
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn render_review(
    director: [u8; 16],
    scope: Scope<&str>,
    capsule: &RepositoryCapsule,
    sources: &[crate::ledger::ReviewedNamedSource],
    expires_at: Option<i64>,
    manifest_digest: &[u8; 32],
) -> Result<String> {
    render_environment_review(
        director,
        scope,
        capsule,
        sources,
        expires_at,
        manifest_digest,
        None,
    )
}

fn render_environment_review(
    director: [u8; 16],
    scope: Scope<&str>,
    capsule: &RepositoryCapsule,
    sources: &[crate::ledger::ReviewedNamedSource],
    expires_at: Option<i64>,
    manifest_digest: &[u8; 32],
    initial_oci: Option<InitialOci>,
) -> Result<String> {
    let files = capsule
        .inputs()
        .iter()
        .map(|input| {
            let source = sources
                .iter()
                .find(|source| &source.target == input.source() && &source.digest == input.sha256())
                .ok_or("repository input has no exact reviewable source")?;
            let mut row = serde_json::json!({
                "path": input.path().as_str(),
                "name": input.source().name(),
                "revision": input.source().revision(),
                "sha256": hex(input.sha256()),
            });
            if capsule.patch_grant().is_none()
                && source.body.len() <= area51::agent::MAX_ARTIFACT_BYTES
            {
                row["contents"] = source.body.as_str().into();
            } else {
                row["bytes"] = source.body.len().into();
            }
            Ok(row)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut review = serde_json::json!({
        "format": "area51-synthetic-repository-assignment-review-v1",
        "director": hex(&director),
        "assignment": capsule.assignment(),
        "program": scope.program,
        "cell": scope.cell,
        "installed_manifest": hex(manifest_digest),
        "policy": conformance::POLICY,
        "expires_at": expires_at,
        "capsule_sha256": hex(&Sha256::digest(capsule.encode()?)),
        "brief": capsule.brief(),
        "inputs": files,
        "output": {
            "path": capsule.output().path().as_str(),
            "revision": capsule.output().revision(),
            "base_sha256": hex(capsule.output().base_sha256()),
        },
    });
    if let Some(input) = capsule.opaque_input() {
        review["opaque_guest_input"] = serde_json::json!({
            "name":input.name().as_str(),"sha256":hex(input.sha256()),"bytes":input.bytes(),
            "scope":"guest-only","tool":input.review_tool().key(),
        });
        if let Some(probe) = input.invocation() {
            use area51::research_observation::{MAX_OUTPUT_BYTES, MAX_WALL_SECONDS};
            review["opaque_guest_input"]["tool"] = "one reviewed OCI invocation".into();
            review["opaque_guest_input"]["invocation"] = serde_json::json!({
                "args": probe.args(),
                "stdin_hex": hex(probe.stdin()),
                "request_sha256": hex(&probe.invocation_digest()?),
                "wall_seconds": MAX_WALL_SECONDS,
                "bytes_per_output": MAX_OUTPUT_BYTES,
                "result": "Director-only; no model disclosure",
                "availability": "explicit Director invocation only; no ordinary run or model dispatch",
            });
        } else if let Some(tool) = initial_oci
            .and_then(|oci| oci.preapproved_tool)
            .filter(|tool| tool.elf_query().is_some())
        {
            review["opaque_guest_input"]["tool"] = tool.key().into();
        } else if input.window().is_none() {
            // Preserve the review digest of existing v6 Assignments.
            review["opaque_guest_input"]["tool"] =
                "reviewed SHA-256 over the exact opaque bytes".into();
        } else if let Some(window) = input.window() {
            review["opaque_guest_input"]["observation"] = serde_json::json!({
                "offset":window.offset(),"length":window.length(),"sha256":hex(window.sha256()),
                "result":"only the approved window as hexadecimal"
            });
        }
    }
    if let Some(oci) = initial_oci {
        review["environment"] = serde_json::json!({
            "profile": "native-read-only-oci-backing-v1",
            "catalog_review_sha256": hex(&oci.catalog_review),
        });
        if let Some(tool) = oci.preapproved_tool {
            review["environment"]["preapproved_tool"] = serde_json::json!({
                "key": tool.key(),
                "input": "one explicitly selected staged input revision",
                "result": "sha256 digest only",
                "mount": "existing read-only OCI backing; no new egress or credentials"
            });
            if tool == BundledTool::ByteWindow {
                review["environment"]["preapproved_tool"]["input"] =
                    "only the explicitly reviewed opaque byte window".into();
                review["environment"]["preapproved_tool"]["result"] =
                    "verified hexadecimal window, never the complete object".into();
            }
            if let Some(query) = tool.elf_query() {
                use area51::hangar_environment::*;
                review["environment"]["preapproved_tool"]["input"] =
                    "exact staged opaque ELF, never raw bytes to the model".into();
                review["environment"]["preapproved_tool"]["result"] = if query
                    == area51::research_observation::BinaryAnalysis::MainDecompile
                {
                    "one untrusted bounded main pseudocode observation to the pinned local model only".into()
                } else {
                    format!(
                        "one untrusted bounded {} observation to the pinned local model only",
                        query.result_field()
                    )
                    .into()
                };
                review["environment"]["preapproved_tool"]["profile_sha256"] =
                    hex(&elf_analyzer_proof(query)).into();
                review["environment"]["preapproved_tool"]["wall_seconds"] =
                    ELF_ANALYSIS_SECONDS.into();
                review["environment"]["preapproved_tool"]["output_bytes"] =
                    ELF_ANALYSIS_BYTES.into();
            }
            if let Some(bundle) = oci.bundle {
                review["environment"]["preapproved_tool"]["bundle_sha256"] = hex(&bundle).into();
                review["environment"]["preapproved_tool"]["result"] =
                    "bounded x86-64 ELF object digest and length to the model".into();
                review["environment"]["preapproved_tool"]["mount"] = "read-only compiler root and per-invocation scratch; no task filesystem, egress or credentials".into();
            }
        }
    }
    if capsule.output().max_bytes() != area51::repository_capsule::LEGACY_OUTPUT_BYTES {
        review["output"]["max_bytes"] = capsule.output().max_bytes().into();
    }
    if capsule.output().initial_bytes() != capsule.output().max_bytes() {
        review["output"]["initial_bytes"] = capsule.output().initial_bytes().into();
        review["output"]["auto_grow_to"] = capsule.output().max_bytes().into();
    }
    if let Some(patch) = capsule.patch_grant() {
        let writes: Vec<_> = patch
            .writes()
            .iter()
            .map(|write| {
                serde_json::json!({
                    "path":write.path().as_str(),
                    "base_revision":write.base_revision(),
                    "base_sha256":hex(write.base_sha256()),
                    "output_revision":write.output_revision(),
                })
            })
            .collect();
        review
            .as_object_mut()
            .ok_or("invalid repository review object")?
            .remove("output");
        review["format"] = "area51-synthetic-repository-patch-review-v1".into();
        review["patch"] = serde_json::json!({
            "writes":writes,"initial_edit_bytes":patch.initial_edit_bytes(),"max_edit_bytes":patch.max_edit_bytes(),
            "publication":"atomic-patch-workflow-only",
        });
    }
    if let Some(bytes) = capsule.model_disclosure_bytes() {
        review["model_disclosure"] = serde_json::json!({
            "mode": "explicit-ranges",
            "max_page_bytes": area51::repository_capsule::MAX_MODEL_PAGE_BYTES,
            "max_total_source_bytes": bytes,
            "initial_file_contents": false,
        });
    }
    let mut encoded = escape_json_for_terminal(&serde_json::to_string_pretty(&review)?);
    encoded.push('\n');
    Ok(encoded)
}

pub(crate) fn rehearse(
    state: &Path,
    assignment: &OsStr,
    replacement: &Path,
    child: Option<&OsStr>,
) -> Result<()> {
    let assignment = super::assignment_id(assignment)?;
    let child = child.map(super::assignment_id).transpose()?;
    let installation = conformance::installed_native()?;
    let (state, director, approved, child) =
        with_verified_state(state, false, |state, director| {
            let ledger = Ledger::open_director_read_only(state)?;
            let child = child
                .map(|id| ledger.approved_repository_assignment(director, id))
                .transpose()?;
            Ok((
                state.to_owned(),
                director,
                ledger.approved_repository_assignment(director, assignment)?,
                child,
            ))
        })?;
    let exact = read_file(replacement, approved.capsule.output().max_bytes())?;
    crate::poc::repository_native::rehearse(
        &state,
        director,
        &approved,
        &installation,
        &exact,
        child.as_ref(),
    )
}

pub(crate) fn invoke(state: &Path, assignment: &OsStr) -> Result<()> {
    let assignment = super::assignment_id(assignment)?;
    let installation = conformance::installed_native()?;
    let (state, director, approved) = with_verified_state(state, false, |state, director| {
        Ok((
            state.to_owned(),
            director,
            Ledger::open_director_read_only(state)?
                .approved_repository_assignment(director, assignment)?,
        ))
    })?;
    crate::poc::repository_native::execute_invocation(&state, director, &approved, &installation)?;
    Ok(())
}

pub(crate) fn invocation_result(state: &Path, execution: &OsStr) -> Result<()> {
    let execution = super::execution_id(execution)?;
    with_verified_state(state, false, |state, director| {
        let ledger = Ledger::open_director_read_only(state)?;
        let result = match ledger.repository_invocation_result(director, execution)? {
            Ok(observation) => serde_json::json!({
                "execution": execution, "exit_code": observation.code,
                "stdout_hex": hex(&observation.stdout), "stderr_hex": hex(&observation.stderr),
            }),
            Err(reason) => serde_json::json!({
                "execution": execution, "rejected": reason.into_error().to_string(),
            }),
        };
        let mut out = io::stdout().lock();
        serde_json::to_writer_pretty(&mut out, &result)?;
        writeln!(out)?;
        Ok(())
    })
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
pub(crate) fn rehearse_base_cutover(
    state: &Path,
    assignment: &OsStr,
    target: &OsStr,
    replacement: &Path,
    note: &Path,
) -> Result<()> {
    let assignment = super::assignment_id(assignment)?;
    let target =
        crate::oci_catalog::hash_arg(target.to_str().ok_or("invalid target review digest")?)?;
    let installation = conformance::installed_native()?;
    let (state, director, approved) = with_verified_state(state, false, |state, director| {
        let ledger = Ledger::open_director_read_only(state)?;
        Ok((
            state.to_owned(),
            director,
            ledger.approved_repository_assignment(director, assignment)?,
        ))
    })?;
    let expected = read_file(replacement, approved.capsule.output().max_bytes())?;
    let note = String::from_utf8(read_file(
        note,
        area51::hangar_checkpoint::MAX_CHECKPOINT_NOTE_BYTES,
    )?)?;
    crate::poc::repository_native::rehearse_base_cutover(
        &state,
        director,
        &approved,
        &installation,
        target,
        &expected,
        &note,
    )
}

pub(crate) fn hangar_recovery_list(state: &Path) -> Result<()> {
    let authority = crate::director::VerifiedStateLease::acquire(state, false)?;
    let ledger = Ledger::open_director_read_only(&authority.path)?;
    let rows = ledger.recoverable_checkpoints(&authority)?;
    serde_json::to_writer_pretty(io::stdout().lock(), &rows)?;
    println!();
    Ok(())
}

pub(crate) fn hangar_recover(
    state: &Path,
    execution: &OsStr,
    seal: &OsStr,
    output: &Path,
) -> Result<()> {
    let execution = super::execution_id(execution)?;
    let digest = parse_sha256(seal.to_str().ok_or("invalid checkpoint seal")?)?;
    let authority = crate::director::VerifiedStateLease::acquire(state, false)?;
    let ledger = Ledger::open_director_read_only(&authority.path)?;
    let checkpoint = ledger.recover_failed_checkpoint(&authority, execution, digest)?;
    let files = checkpoint
        .workspace()
        .files()
        .iter()
        .map(|file| {
            serde_json::json!({
                "path":file.path.as_str(), "contents_base64":STANDARD.encode(&file.bytes),
                "sha256":crate::package_release::digest_hex(&Sha256::digest(&file.bytes)),
            })
        })
        .collect::<Vec<_>>();
    let report = serde_json::json!({"format":"area51-hangar-recovery-v1",
        "execution":execution,"seal":crate::package_release::digest_hex(&digest),
        "continuation_note":checkpoint.note(),"files":files,
    });
    let mut bytes = serde_json::to_vec_pretty(&report)?;
    bytes.push(b'\n');
    authority.require_current()?;
    // A private export, never a release or a launch grant. Do not replace
    // an existing file or follow a symlink at the chosen destination.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(output)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    println!("Exported the exact private checkpoint. No worker was launched.");
    Ok(())
}

pub(super) fn parse_sha256(text: &str) -> Result<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("expected an exact 64-digit SHA-256 digest".into());
    }
    let mut hash = [0u8; 32];
    for (index, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)?;
    }
    Ok(hash)
}

pub(crate) fn publish_opaque(
    state: &Path,
    program: &OsStr,
    cell: &OsStr,
    file: &Path,
    expected: Option<&OsStr>,
) -> Result<()> {
    let scope = Scope {
        program: organization_name(program)?,
        cell: organization_name(cell)?,
    };
    let bytes = read_file(file, area51::repository_capsule::MAX_OPAQUE_INPUT_BYTES)?;
    if let Some(expected) = expected {
        let digest = parse_sha256(expected.to_str().ok_or("invalid opaque input digest")?)?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != digest {
            return Err("opaque file bytes differ from the reviewed Director input".into());
        }
    }
    with_verified_state(state, true, |state, director| {
        let hash =
            Ledger::open_for_launch(state)?.publish_repository_opaque(director, scope, &bytes)?;
        println!(
            "{}",
            serde_json::json!({"sha256":hex(&hash),"bytes":bytes.len()})
        );
        Ok(())
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RehearsalFile {
    path: String,
    base_revision: u32,
    base_sha256: String,
    hunks: Vec<RehearsalHunk>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RehearsalHunk {
    offset: usize,
    expected: String,
    replacement: String,
}

fn rehearsal_digest(value: &str) -> Result<[u8; 32]> {
    if !crate::package_release::valid_digest(value) {
        return Err("patch rehearsal requires an exact lowercase SHA-256".into());
    }
    let mut digest = [0; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[2 * index..2 * index + 2], 16)?;
    }
    Ok(digest)
}

pub(crate) fn rehearse_patch(state: &Path, assignment: &OsStr, offer: &Path) -> Result<()> {
    let assignment = super::assignment_id(assignment)?;
    // A JSON encoding can escape each byte with six characters. The wire
    // and patch engine enforce the much smaller decoded per-grant bounds.
    let offered: Vec<RehearsalFile> =
        serde_json::from_slice(&read_file(offer, MAX_PATCH_EDIT_BYTES * 6 + 128 * 1024)?)
            .map_err(|_| "invalid synthetic repository patch fixture")?;
    if !(1..=area51::repository_patch::MAX_PATCH_PATHS).contains(&offered.len())
        || offered.iter().map(|file| file.hunks.len()).sum::<usize>() > MAX_PATCH_HUNKS
    {
        return Err("patch rehearsal fixture exceeds path or hunk bounds".into());
    }
    let paths = offered
        .iter()
        .map(|file| RepositoryPath::new(&file.path))
        .collect::<std::io::Result<Vec<_>>>()?;
    let hunks: Vec<Vec<PatchHunk<'_>>> = offered
        .iter()
        .map(|file| {
            file.hunks
                .iter()
                .map(|hunk| PatchHunk {
                    offset: hunk.offset,
                    expected: &hunk.expected,
                    replacement: &hunk.replacement,
                })
                .collect()
        })
        .collect();
    let patches = offered
        .iter()
        .zip(&paths)
        .zip(&hunks)
        .map(|((file, path), hunks)| {
            Ok(FilePatch {
                path,
                base_revision: file.base_revision,
                base_digest: rehearsal_digest(&file.base_sha256)?,
                hunks,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let installation = conformance::installed_native()?;
    let (state, director, approved) = with_verified_state(state, false, |state, director| {
        let ledger = Ledger::open_director_read_only(state)?;
        Ok((
            state.to_owned(),
            director,
            ledger.approved_repository_assignment(director, assignment)?,
        ))
    })?;
    crate::poc::repository_native::execute_patch(
        &state,
        director,
        &approved,
        &installation,
        None,
        |scratch| {
            Ok((
                scratch.create_for_program(&approved.scope.program, false)?,
                (),
            ))
        },
        |execution, ledger, session, ()| {
            ledger.require_active_execution(execution)?;
            session.prepare_patch(&patches)?;
            Ok(())
        },
    )?;
    Ok(())
}

pub(crate) fn patch_handoff(
    state: &Path,
    execution: &OsStr,
    path: &OsStr,
    name: &OsStr,
    review: Option<&Path>,
) -> Result<()> {
    let execution = super::execution_id(execution)?;
    let path = RepositoryPath::new(path.to_str().ok_or("invalid patch handoff path")?)?;
    let name = name.to_str().ok_or("invalid patch handoff target name")?;
    let reviewed = review
        .map(|file| read_file(file, MAX_INPUT_BYTES))
        .transpose()?;
    with_verified_state(state, reviewed.is_some(), |state, director| {
        let ledger = if reviewed.is_some() {
            Ledger::open_for_launch(state)?
        } else {
            Ledger::open_director_read_only(state)?
        };
        let preview = ledger.repository_patch_handoff(
            director,
            execution,
            &path,
            name,
            reviewed.as_deref(),
        )?;
        if reviewed.is_some() {
            println!(
                "Published exact patch handoff source {name}. A separate Assignment review is required."
            );
        } else {
            io::stdout().lock().write_all(preview.as_bytes())?;
        }
        Ok(())
    })
}

pub(crate) fn review_commission(
    state: &Path,
    parent: &OsStr,
    child: &OsStr,
    approved: Option<&Path>,
) -> Result<()> {
    let parent = super::assignment_id(parent)?;
    let child = super::assignment_id(child)?;
    let installation = conformance::installed_native()?;
    with_verified_state(state, approved.is_some(), |path, director| {
        let mut ledger = if approved.is_some() {
            Ledger::open_for_launch(path)?
        } else {
            Ledger::open_director_read_only(path)?
        };
        let parent = ledger.approved_repository_assignment(director, parent)?;
        let child = ledger.approved_repository_assignment(director, child)?;
        require_installation_review(director, &parent, &installation)?;
        require_installation_review(director, &child, &installation)?;
        if !crate::ledger::repository_commission::attenuates(&parent, &child) {
            return Err(
                "repository Commission requires a same-Cell child with an exact input subset"
                    .into(),
            );
        }
        let encoded = serde_json::to_string_pretty(&serde_json::json!({
            "format": "area51-synthetic-repository-commission-v1",
            "director": hex(&director),
            "program": parent.scope.program,
            "cell": parent.scope.cell,
            "parent": parent.capsule.assignment(),
            "parent_review_sha256": hex(&parent.review_digest),
            "child": child.capsule.assignment(),
            "child_review_sha256": hex(&child.review_digest),
            "installed_manifest": hex(&installation.manifest_digest),
            "policy": conformance::POLICY,
            "limit": 1,
            "child_operations": ["exact source reads", "check receipt"],
        }))?;
        let mut review = escape_json_for_terminal(&encoded);
        review.push('\n');
        if let Some(approved) = approved {
            if read_file(approved, MAX_INPUT_BYTES)? != review.as_bytes() {
                return Err("repository Commission differs from the exact review".into());
            }
            ledger.approve_repository_commission(
                director,
                &parent,
                &child,
                &Sha256::digest(review).into(),
            )?;
            println!(
                "Approved repository Commission for Assignment {} and check child {}.",
                parent.capsule.assignment(),
                child.capsule.assignment()
            );
        } else {
            io::stdout().lock().write_all(review.as_bytes())?;
        }
        Ok(())
    })
}

pub(crate) fn patch_preview(state: &Path, checkout: &Path, execution: &OsStr) -> Result<()> {
    let execution = super::execution_id(execution)?;
    with_verified_state(state, false, |state, _| {
        let artifact = Ledger::open_director_read_only(state)?.repository_artifact(execution)?;
        if artifact.execution != execution || artifact.restrictions.is_empty() {
            return Err("repository artifact has no exact execution provenance".into());
        }
        let checkout = crate::director_checkout::Checkout::open(checkout)?;
        let preview = crate::director_checkout_patch::preview(
            &checkout,
            artifact.capsule.output(),
            &artifact.contents,
            &artifact.digest,
        )?;
        io::stdout().lock().write_all(&preview)?;
        Ok(())
    })
}

#[cfg(test)]
#[test]
fn repository_review_matches_exact_installation_revision_and_cell() -> Result<()> {
    use std::{fs, os::unix::fs::PermissionsExt};

    let temp = tempfile::tempdir()?;
    let state = temp.path().join("state");
    crate::director::report(Some(&state), true)?;
    let program = OsStr::new("ThreeLocks");
    crate::director::create_program(&state, program)?;
    crate::director::create_cell(&state, program, OsStr::new("Rules"))?;
    crate::director::create_cell(&state, program, OsStr::new("Puzzles"))?;
    let ledger = Ledger::open_for_launch(&state)?;
    ledger.publish_named_source(
        Scope {
            program: "ThreeLocks",
            cell: "Rules",
        },
        &NamedSourceRevision::new("rules.rs", 1)?,
        "// exact base\n",
    )?;
    ledger.publish_named_source(
        Scope {
            program: "ThreeLocks",
            cell: "Puzzles",
        },
        &NamedSourceRevision::new("puzzles.rs", 1)?,
        "// separate input\n",
    )?;
    let draft = temp.path().join("draft.json");
    let original = r#"{"assignment":700,"program":"ThreeLocks","cell":"Rules",
        "brief":"Update scoring.","output":"src/rules.rs","output_revision":2,
        "inputs":[{"path":"src/rules.rs","name":"rules.rs","revision":1}]}"#;
    fs::write(&draft, original)?;
    fs::set_permissions(&draft, fs::Permissions::from_mode(0o600))?;
    let mut preview = Vec::new();
    review_with_manifest(&state, &draft, None, &[1; 32], &mut preview)?;
    let view: serde_json::Value = serde_json::from_slice(&preview)?;
    assert_eq!(view["inputs"][0]["contents"], "// exact base\n");
    let reviewed = temp.path().join("review.json");
    fs::write(&reviewed, preview)?;
    fs::set_permissions(&reviewed, fs::Permissions::from_mode(0o600))?;
    assert!(
        review_with_manifest(&state, &draft, Some(&reviewed), &[2; 32], &mut io::sink()).is_err()
    );
    fs::write(
        &draft,
        original.replace("rules.rs\",\"revision", "puzzles.rs\",\"revision"),
    )?;
    assert!(review_with_manifest(&state, &draft, None, &[1; 32], &mut io::sink()).is_err());
    fs::write(&draft, original)?;
    review_with_manifest(&state, &draft, Some(&reviewed), &[1; 32], &mut io::sink())?;
    let mut catalog = Vec::new();
    ledger.write_organization(&mut catalog)?;
    assert!(std::str::from_utf8(&catalog)?.contains("    Repository Assignment 700"));
    Ok(())
}

#[cfg(test)]
#[test]
fn patch_assignment_review_binds_five_inputs_and_only_two_exact_writes() -> Result<()> {
    use std::{fs, os::unix::fs::PermissionsExt};

    let temp = tempfile::tempdir()?;
    let state = temp.path().join("state");
    crate::director::report(Some(&state), true)?;
    let program = OsStr::new("PatchReview");
    crate::director::create_program(&state, program)?;
    crate::director::create_cell(&state, program, OsStr::new("Review"))?;
    crate::director::create_cell(&state, program, OsStr::new("Sibling"))?;
    let ledger = Ledger::open_for_launch(&state)?;
    let scope = Scope {
        program: "PatchReview",
        cell: "Review",
    };
    let mut inputs = Vec::new();
    for name in ["code.rs", "regression.rs", "config.rs", "cli.rs", "docs.md"] {
        ledger.publish_named_source(scope, &NamedSourceRevision::new(name, 3)?, name)?;
        inputs.push(serde_json::json!({"name":name,"revision":3,"path":format!("work/{name}")}));
    }
    ledger.publish_named_source(
        Scope {
            program: "PatchReview",
            cell: "Sibling",
        },
        &NamedSourceRevision::new("sibling.rs", 3)?,
        "not part of this Assignment",
    )?;
    let draft_path = temp.path().join("draft.json");
    let review_path = temp.path().join("review.json");
    let draft = serde_json::json!({
        "assignment":701,"program":"PatchReview","cell":"Review","brief":"Check synthetic behavior.",
        "inputs":inputs,"paged_model_input_bytes":16384,"patch":{
            "initial_edit_bytes":65536,"max_edit_bytes":524288,"writes":[
                {"path":"work/regression.rs","base_revision":3,"output_revision":4},
                {"path":"work/code.rs","base_revision":3,"output_revision":4}
            ]
        }
    });
    let write_draft = |value: &serde_json::Value| -> Result<()> {
        fs::write(&draft_path, serde_json::to_vec(value)?)?;
        fs::set_permissions(&draft_path, fs::Permissions::from_mode(0o600))?;
        Ok(())
    };
    write_draft(&draft)?;
    let mut preview = Vec::new();
    review_with_manifest(&state, &draft_path, None, &[1; 32], &mut preview)?;
    let view: serde_json::Value = serde_json::from_slice(&preview)?;
    assert_eq!(view["inputs"].as_array().unwrap().len(), 5);
    assert_eq!(view["patch"]["writes"].as_array().unwrap().len(), 2);
    assert_eq!(view["patch"]["writes"][0]["path"], "work/code.rs");
    assert_eq!(
        view["patch"]["writes"][0]["base_sha256"],
        hex(&Sha256::digest(b"code.rs"))
    );
    assert!(view.get("output").is_none());
    assert!(
        view["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x.get("contents").is_none())
    );
    fs::write(&review_path, &preview)?;
    fs::set_permissions(&review_path, fs::Permissions::from_mode(0o600))?;

    for (field, value) in [
        ("output_revision", serde_json::json!(5)),
        ("base_revision", serde_json::json!(2)),
        ("path", serde_json::json!("work/sibling.rs")),
        ("path", serde_json::json!("work/code.rs")),
        ("path", serde_json::json!("work/Code.rs")),
    ] {
        let mut altered = draft.clone();
        altered["patch"]["writes"][0][field] = value;
        write_draft(&altered)?;
        assert!(
            review_with_manifest(
                &state,
                &draft_path,
                Some(&review_path),
                &[1; 32],
                &mut io::sink()
            )
            .is_err()
        );
    }
    let mut altered = draft.clone();
    altered["patch"]["writes"][0]["path"] = "work/docs.md".into();
    write_draft(&altered)?;
    assert!(
        review_with_manifest(
            &state,
            &draft_path,
            Some(&review_path),
            &[1; 32],
            &mut io::sink()
        )
        .is_err()
    );
    write_draft(&draft)?;
    review_with_manifest(
        &state,
        &draft_path,
        Some(&review_path),
        &[1; 32],
        &mut io::sink(),
    )?;
    let director = with_verified_state(&state, false, |_, id| Ok(id))?;
    let approved = ledger.approved_repository_assignment(director, 701)?;
    let wire = approved.capsule.encode()?;
    assert_eq!(wire[4], 5);
    assert_eq!(RepositoryCapsule::from_bytes(&wire)?, approved.capsule);
    assert!(approved.capsule.require_single_output().is_err());
    Ok(())
}
