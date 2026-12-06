//! Authenticated subscription wire qualification. No public inference is sent.

use std::{
    ffi::OsString,
    fs,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use area51::{
    agent::ComponentCheck,
    capsule::{SourceFile, SourceRevision, TaskCapsule},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Result,
    ledger::{Ledger, ReviewedArchive, ReviewedNamedSource},
    package_release::digest_hex,
    responses::{
        self, LOCAL_NATIVE_ACCOUNT, LOCAL_NATIVE_MODEL, SubscriptionApproval,
        SubscriptionCredential, SubscriptionRoute, WORKSPACE_NAMESPACE,
    },
};

use super::tls_fixture;

pub(crate) const MODEL: &str = "area51-synthetic-subscription";

pub(crate) fn director_live(args: &[OsString]) -> Result<()> {
    let [
        bundle,
        worker,
        state,
        profiles,
        profile,
        model,
        requests,
        tokens,
        consent,
    ] = args
    else {
        return Err("live subscription qualification requires explicit --accept-provider-usage-without-hard-cap".into());
    };
    if consent != "--accept-provider-usage-without-hard-cap" {
        return Err("live subscription qualification requires explicit --accept-provider-usage-without-hard-cap".into());
    }
    let qualification = crate::poc::SubscriptionQualification {
        bundle: Path::new(bundle),
        worker: Path::new(worker),
        state: Path::new(state),
        model: model.to_str().ok_or("invalid model")?,
        requests: requests.to_str().ok_or("invalid request limit")?.parse()?,
        tokens: tokens
            .to_str()
            .ok_or("invalid confirmed token threshold")?
            .parse()?,
    };
    super::with_director_inference(
        Path::new(profiles),
        profile.to_str().ok_or("invalid profile name")?,
        |account, load| {
            qualification.run(account, super::host_inference_route(None), load)?;
            Ok(())
        },
    )
}

pub(crate) fn director_review(approve: bool, args: &[OsString]) -> Result<()> {
    let [
        ledger,
        profile_directory,
        profile,
        assignment,
        model,
        requests,
        tokens,
        files @ ..,
    ] = args
    else {
        return Err("inference review requires ledger, profile directory, profile, assignment, model, request limit and token threshold".into());
    };
    if files.len() != usize::from(approve) {
        return Err("inference-approve requires exactly one reviewed preview file".into());
    }
    let ledger = if approve {
        Ledger::open_for_launch(Path::new(ledger))?
    } else {
        Ledger::open_read_only(Path::new(ledger))?
    };
    let profiles = super::enrollment::Profiles::open(Path::new(profile_directory))?;
    let profile = profiles
        .account(profile.to_str().ok_or("invalid profile name")?)?
        .ok_or("selected profile does not exist")?;
    let capsule =
        ledger.inference_capsule(assignment.to_str().ok_or("invalid assignment")?.parse()?)?;
    let route = super::host_inference_route(None);
    let approval = SubscriptionApproval::new(
        &capsule,
        &profile.locator()?,
        model.to_str().ok_or("invalid model")?,
        route.endpoint(),
        requests.to_str().ok_or("invalid request limit")?.parse()?,
        tokens
            .to_str()
            .ok_or("invalid confirmed token threshold")?
            .parse()?,
    )?;
    let preview = approval.review()?;
    if let [file] = files {
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(file)?;
        if !file.metadata()?.is_file() {
            return Err("reviewed inference preview must be in a regular file".into());
        }
        let mut reviewed = Vec::new();
        file.take(preview.len() as u64 + 1)
            .read_to_end(&mut reviewed)?;
        let id = ledger.approve_inference(&capsule, &approval, &reviewed)?;
        println!("Saved Director inference approval {id}.");
    } else {
        std::io::stdout().write_all(preview.as_bytes())?;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FixtureMode {
    Complete,
    Cancel,
    SilentStop,
    UsageLimit,
    Archive,
    NamedSource,
    EditOutput,
    RepairChecked,
    StaleCheck,
}

const EDIT_DRAFT: &str = "// synthetic first draft\n";
const EDIT_PATCH_PREFIX: &str = "// remove this reviewed synthetic marker\n";

pub(crate) struct LocalNativeFixture {
    transport: tls_fixture::PreparedResponses,
    context: String,
    grant: SourceRevision,
    output: String,
}

pub(crate) fn prepare_local_native_responses(
    capsule: &TaskCapsule,
    output: String,
) -> Result<(SubscriptionRoute, LocalNativeFixture)> {
    let (route, transport) = tls_fixture::PreparedResponses::bind()?;
    let grant = capsule.grant();
    let context = format!(
        "{}\nFile grant: {} revision {}.",
        capsule.brief(),
        grant.file.filename(),
        grant.revision
    );
    Ok((
        route,
        LocalNativeFixture {
            transport,
            context,
            grant,
            output,
        },
    ))
}

impl LocalNativeFixture {
    pub(crate) fn start(self) -> Result<(SubscriptionCredential, tls_fixture::ServerHandle)> {
        // This sentinel only authenticates the in-process fixture; no account store is opened.
        const SENTINEL: &str = "area51-local-no-live-credential";
        let credential = SubscriptionCredential::new(
            LOCAL_NATIVE_ACCOUNT.to_owned(),
            zeroize::Zeroizing::new(SENTINEL.to_owned()),
            u64::MAX,
        );
        let Self {
            transport,
            context,
            grant,
            output,
        } = self;
        let mut turn = 0;
        let server = transport.start(3, move |body, bearer| {
            let request: Value = serde_json::from_str(body)?;
            let call = |turn| local_native_call(grant, &output, turn);
            let mut input = vec![json!({"role":"user","content":context})];
            if turn > 0 {
                let previous = call(turn - 1);
                let result = if turn == 1 {
                    json!({"status":"denied"})
                } else {
                    json!({"status":"written","contents":output})
                };
                let reply = json!({"type":"function_call_output","call_id":previous["call_id"],"output":result.to_string()});
                input.push(previous);
                input.push(reply);
            }
            let namespace = &request["tools"][0];
            if bearer != format!("Bearer {SENTINEL}")
                || request["model"] != LOCAL_NATIVE_MODEL
                || request["input"] != json!(input)
                || request["store"] != false
                || request["stream"] != true
                || request["parallel_tool_calls"] != false
                || request["tool_choice"] != "required"
                || request.get("previous_response_id").is_some()
                || request["tools"].as_array().is_none_or(|tools| tools.len() != 1)
                || namespace["name"] != WORKSPACE_NAMESPACE
                || namespace["tools"].as_array().is_none_or(|tools| tools.len() != 2)
                || namespace["tools"][0]["name"] != "write_file"
                || namespace["tools"][1]["name"] != "finish"
            {
                return Err("local Native fixture received unexpected context or tools".into());
            }
            let completed = json!({
                "type":"response.completed",
                "response":{"status":"completed","output":[call(turn)],
                    "usage":{"input_tokens":10,"output_tokens":4,"total_tokens":14}}
            });
            turn += 1;
            Ok(tls_fixture::Reply::events(format!("data: {completed}\n\n").into_bytes(), false))
        })?;
        Ok((credential, server))
    }
}

fn local_native_call(grant: SourceRevision, output: &str, turn: usize) -> Value {
    let (name, arguments) = match turn {
        0 => (
            "write_file",
            json!({"file":grant.file.filename(),"revision":grant.revision.checked_add(1).unwrap_or(1),
                "contents":"unapproved revision probe"}),
        ),
        1 => (
            "write_file",
            json!({"file":grant.file.filename(),"revision":grant.revision,"contents":output}),
        ),
        _ => ("finish", json!({})),
    };
    json!({"type":"function_call","call_id":format!("call_{turn:03}"),"name":name,
        "arguments":arguments.to_string(),"namespace":WORKSPACE_NAMESPACE})
}

pub(crate) fn synthetic_responses(
    account: &str,
    capsule: &TaskCapsule,
    source: &'static [u8],
    mode: FixtureMode,
    archive: Option<&ReviewedArchive>,
    named_source: Option<(&ReviewedNamedSource, &ReviewedNamedSource)>,
    mut stop_silent_request: Option<Box<dyn FnOnce() -> Result<()> + Send>>,
) -> Result<(
    SubscriptionRoute,
    SubscriptionApproval,
    tls_fixture::ServerHandle,
)> {
    let grant = capsule.grant();
    let context = format!(
        "{}\nFile grant: {} revision {}.",
        capsule.brief(),
        grant.file.filename(),
        grant.revision
    );
    let turns = match mode {
        FixtureMode::Complete => 3,
        FixtureMode::Cancel => 1,
        FixtureMode::SilentStop => 1,
        FixtureMode::UsageLimit => 2,
        FixtureMode::Archive => 4,
        FixtureMode::NamedSource => 8,
        FixtureMode::EditOutput => 8,
        FixtureMode::RepairChecked => 5,
        FixtureMode::StaleCheck => 4,
    };
    if (mode == FixtureMode::SilentStop) != stop_silent_request.is_some() {
        return Err("silent Responses fixture requires a Director stop callback".into());
    }
    if (mode == FixtureMode::Archive) != archive.is_some() {
        return Err("synthetic Archive inference fixture requires its exact revision".into());
    }
    let archive = archive.cloned();
    if (mode == FixtureMode::NamedSource) != named_source.is_some() {
        return Err(
            "synthetic named source fixture requires one permitted and one excluded source".into(),
        );
    }
    let named_source = named_source.map(|(allowed, excluded)| (allowed.clone(), excluded.clone()));
    if named_source.as_ref().is_some_and(|(allowed, excluded)| {
        allowed.target.revision() == u32::MAX || allowed.target.name() == excluded.target.name()
    }) {
        return Err(
            "synthetic named source fixture requires distinct names and a successor revision"
                .into(),
        );
    }
    if archive
        .as_ref()
        .is_some_and(|archive| archive.reference.revision == u32::MAX)
    {
        return Err("synthetic Archive inference fixture requires a successor revision".into());
    }
    let limit = match mode {
        FixtureMode::UsageLimit => 20,
        FixtureMode::Archive => 56,
        FixtureMode::NamedSource => 112,
        FixtureMode::EditOutput => 112,
        FixtureMode::RepairChecked => 70,
        FixtureMode::StaleCheck => 56,
        _ => 42,
    };
    let check_output = matches!(mode, FixtureMode::RepairChecked | FixtureMode::StaleCheck);
    let (check_tool, invalid_source) = if check_output {
        let (case, properties) = match grant.file {
            SourceFile::Clamp => (
                ComponentCheck::ClampConst,
                json!({"file":{"type":"string"},"revision":{"type":"integer"}}),
            ),
            SourceFile::Invert => (
                ComponentCheck::RustcTypecheck,
                json!({
                    "file":{"type":"string","enum":["invert.rs"]},
                    "revision":{"type":"integer","enum":[grant.revision]},
                }),
            ),
            _ => return Err("synthetic component fixture requires Clamp or Invert output".into()),
        };
        let (invalid, valid) = crate::poc::component_fixture_sources(case);
        if source != valid {
            return Err("synthetic component fixture requires its exact source".into());
        }
        let tool = json!({
            "type":"function","name":"check_component","strict":true,
            "description":format!("Check the current output against {}.",case.name()),
            "parameters":{"type":"object","additionalProperties":false,"required":["file","revision"],
                "properties":properties}
        });
        (Some(tool), std::str::from_utf8(invalid)?)
    } else {
        (None, "")
    };
    let edit_output = mode == FixtureMode::EditOutput;
    let mut turn = 0;
    let (route, server) = tls_fixture::start_responses(turns, move |body, bearer| {
        if bearer != "Bearer synthetic-access" {
            return Err("synthetic subscription request used the wrong credential".into());
        }
        let request: Value = serde_json::from_str(body)?;
        let mut expected = vec![json!({"role":"user","content":context})];
        let fixture_call = |turn| {
            if check_output {
                component_call(
                    turn,
                    grant,
                    source,
                    invalid_source,
                    mode == FixtureMode::StaleCheck,
                )
            } else {
                call(
                    turn,
                    source,
                    archive.as_ref(),
                    named_source.as_ref(),
                    edit_output,
                )
            }
        };
        if turn != 0 {
            let result = match (turn, archive.as_ref(), named_source.as_ref()) {
                (1 | 3, _, _) if check_output => {
                    let wrong = (turn == 1) == (mode == FixtureMode::RepairChecked);
                    json!({"status":"written","contents":if wrong { invalid_source } else { std::str::from_utf8(source)? }})
                }
                (2 | 4, _, _) if check_output => {
                    json!({"status":if turn == 2 && mode == FixtureMode::RepairChecked { "failed" } else { "passed" }})
                }
                (1, _, _) if edit_output => json!({"status":"written","contents":EDIT_DRAFT}),
                (2..=4, _, _) if edit_output => json!({"status":"denied"}),
                (5, _, _) if edit_output => {
                    json!({"status":"written","contents":format!("{EDIT_PATCH_PREFIX}{}",std::str::from_utf8(source)?)})
                }
                (6, _, _) if edit_output => {
                    let base = format!("{EDIT_PATCH_PREFIX}{}", std::str::from_utf8(source)?);
                    json!({"status":"read","file":"clamp.rs","revision":4,"sha256":digest_hex(&Sha256::digest(base.as_bytes())),"contents":base})
                }
                (7, _, _) if edit_output => {
                    json!({"status":"patched","sha256":digest_hex(&Sha256::digest(source)),"contents":std::str::from_utf8(source)?})
                }
                (1 | 7, _, Some((allowed, _))) => {
                    let mut inventory = json!({"status":"listed","inputs":[
                        {"file":allowed.target.name(),"revision":allowed.target.revision()}
                    ]});
                    if turn == 7 {
                        inventory["output"] =
                            json!({"file":grant.file.filename(),"revision":grant.revision});
                    }
                    inventory
                }
                (1, _, _) | (2 | 3, _, Some(_)) => json!({"status":"denied"}),
                (2, Some(archive), _) => json!({"status":"read","markdown":archive.markdown}),
                (4, _, Some((allowed, _))) => json!({
                    "status":"read","file":allowed.target.name(),"revision":allowed.target.revision(),"contents":allowed.body
                }),
                (5, _, Some((allowed, _))) => json!({
                    "status":"matches","file":allowed.target.name(),"revision":allowed.target.revision(),
                    "lines":[1],"truncated":false
                }),
                _ => json!({"status":"written","contents":std::str::from_utf8(source)?}),
            };
            expected.push(fixture_call(turn - 1));
            expected.push(json!({"type":"function_call_output", "call_id":format!("call_{:03}", turn-1), "output":result.to_string()}));
        }
        let namespace = &request["tools"][0];
        if request["input"].as_array() != Some(&expected)
            || request["model"] != MODEL
            || request["store"] != false
            || request["stream"] != true
            || request["parallel_tool_calls"] != false
            || request.get("max_output_tokens").is_some()
            || request.get("previous_response_id").is_some()
            || namespace["type"] != "namespace"
            || namespace["name"] != WORKSPACE_NAMESPACE
            || namespace["tools"][0]["name"] != "write_file"
            || namespace["tools"][1]["name"] != "finish"
            || request["tools"]
                .as_array()
                .is_none_or(|tools| tools.len() != 1)
            || namespace["tools"].as_array().is_none_or(|tools| {
                tools.len()
                    != if check_output {
                        7
                    } else if edit_output {
                        6
                    } else if named_source.is_some() {
                        5
                    } else if archive.is_some() {
                        3
                    } else {
                        2
                    }
            })
            || (edit_output
                && (namespace["tools"][2]["name"] != "replace_file"
                    || namespace["tools"][3]["name"] != "read_output"
                    || namespace["tools"][4]["name"] != "patch_output"))
            || (check_output
                && (namespace["tools"][2]["name"] != "replace_file"
                    || Some(&namespace["tools"][3]) != check_tool.as_ref()
                    || namespace["tools"][4]["name"] != "read_output"
                    || namespace["tools"][5]["name"] != "patch_output"))
            || ((edit_output || check_output)
                && (namespace["tools"].as_array().and_then(|tools| tools.last()).is_none_or(|tool| {
                    tool["name"] != "read_output_lines"
                        || tool["parameters"]["properties"]["file"]["enum"] != json!([grant.file.filename()])
                        || tool["parameters"]["properties"]["revision"]["enum"] != json!([grant.revision])
                })))
            || archive.as_ref().is_some_and(|archive| {
                namespace["tools"][2]["name"] != "archive_read"
                    || namespace["tools"][2]["description"]
                        != format!(
                            "Read the reviewed Archive revision {}@{}.",
                            archive.reference.page, archive.reference.revision
                        )
            })
            || named_source.as_ref().is_some_and(|(allowed, _)| {
                namespace["tools"][2]["name"] != "named_source_read"
                    || namespace["tools"][3]["name"] != "search_named_source"
                    || namespace["tools"][4]["name"] != "list_workspace"
                    || namespace["tools"][3]["description"] != format!(
                        "Find matching line numbers for a case-sensitive literal in one reviewed named source. Approved: {}@{}.",
                        allowed.target.name(), allowed.target.revision()
                    )
                    || namespace["tools"][2]["description"]
                        != format!(
                            "Read a reviewed named source revision. Approved: {}@{}.",
                            allowed.target.name(),
                            allowed.target.revision(),
                        )
            })
            || body.contains("synthetic-access")
            || body.contains("synthetic-refresh")
        {
            return Err(
                "synthetic subscription request used unexpected context or settings".into(),
            );
        }
        if let Some(stop) = stop_silent_request.take() {
            stop()?;
            return Ok(tls_fixture::Reply::silent());
        }
        let delta = json!({"type":"response.output_text.delta","delta":"Working on the approved assignment."});
        let mut stream = format!("data: {delta}\n\n");
        let cancel = mode == FixtureMode::Cancel;
        if !cancel {
            let completed = json!({"type":"response.completed","response":{"status":"completed","output":[fixture_call(turn)],
                "usage":{"input_tokens":10,"output_tokens":4,"total_tokens":14}}});
            stream.push_str(&format!("data: {completed}\n\n"));
        }
        turn += 1;
        let reply = tls_fixture::Reply::events(stream.into_bytes(), cancel);
        Ok(if turn == 1 && mode == FixtureMode::Complete {
            reply.without_content_type()
        } else {
            reply
        })
    })?;
    let approval = SubscriptionApproval::new(
        capsule,
        account,
        MODEL,
        route.endpoint(),
        turns as u32,
        limit,
    )?;
    Ok((route, approval, server))
}

fn component_call(
    turn: usize,
    grant: SourceRevision,
    source: &[u8],
    invalid_source: &str,
    stale: bool,
) -> Value {
    let source = std::str::from_utf8(source).expect("Rust fixture is UTF-8");
    let (draft, replacement) = if stale {
        (source, invalid_source)
    } else {
        (invalid_source, source)
    };
    let file = grant.file.filename();
    let revision = grant.revision;
    let (name, arguments) = match turn {
        0 => (
            "write_file",
            json!({"file":file,"revision":revision,"contents":draft}),
        ),
        1 => ("check_component", json!({"file":file,"revision":revision})),
        2 => (
            "replace_file",
            json!({"file":file,"revision":revision,"previous":draft,"contents":replacement}),
        ),
        3 if !stale => ("check_component", json!({"file":file,"revision":revision})),
        _ => ("finish", json!({})),
    };
    json!({"type":"function_call","call_id":format!("call_{turn:03}"),"name":name,
        "arguments":arguments.to_string(),"namespace":WORKSPACE_NAMESPACE})
}

fn call(
    turn: usize,
    source: &[u8],
    archive: Option<&ReviewedArchive>,
    named_source: Option<&(ReviewedNamedSource, ReviewedNamedSource)>,
    edit_output: bool,
) -> Value {
    if edit_output {
        let source = std::str::from_utf8(source).expect("Rust fixture is UTF-8");
        let (name, arguments) = match turn {
            0 => (
                "write_file",
                json!({"file":"clamp.rs","revision":4,"contents":EDIT_DRAFT}),
            ),
            1..=4 => {
                let file = if turn == 1 { "invert.rs" } else { "clamp.rs" };
                let revision = if turn == 2 { 5 } else { 4 };
                let previous = if turn == 3 { "stale draft" } else { EDIT_DRAFT };
                let contents = if turn == 4 {
                    format!("{EDIT_PATCH_PREFIX}{source}")
                } else {
                    "// denied replacement".to_owned()
                };
                (
                    "replace_file",
                    json!({"file":file,"revision":revision,"previous":previous,"contents":contents}),
                )
            }
            5 => ("read_output", json!({"file":"clamp.rs","revision":4})),
            6 => {
                let base = format!("{EDIT_PATCH_PREFIX}{source}");
                (
                    "patch_output",
                    json!({"file":"clamp.rs","revision":4,"base_sha256":digest_hex(&Sha256::digest(base.as_bytes())),"find":EDIT_PATCH_PREFIX,"replacement":""}),
                )
            }
            _ => ("finish", json!({})),
        };
        return json!({"type":"function_call","call_id":format!("call_{turn:03}"),"name":name,
            "arguments":arguments.to_string(),"namespace":WORKSPACE_NAMESPACE});
    }
    let mut call = match (turn, archive, named_source) {
        (0 | 6, _, Some(_)) => {
            json!({"type":"function_call","call_id":format!("call_{turn:03}"),"name":"list_workspace","arguments":"{}"})
        }
        (1..=3, _, Some((allowed, excluded))) => {
            let target = if turn == 2 {
                &excluded.target
            } else {
                &allowed.target
            };
            let arguments =
                json!({"file":target.name(),"revision":target.revision() + u32::from(turn == 1)});
            json!({"type":"function_call","call_id":format!("call_{turn:03}"),"name":"named_source_read","arguments":arguments.to_string()})
        }
        (4, _, Some((allowed, _))) => {
            let arguments = json!({
                "file":allowed.target.name(),"revision":allowed.target.revision(),"literal":"range contract",
            });
            json!({"type":"function_call","call_id":format!("call_{turn:03}"),"name":"search_named_source","arguments":arguments.to_string()})
        }
        (0 | 1, Some(archive), _) => {
            let reference = archive.reference;
            let arguments =
                json!({"page":reference.page,"revision":reference.revision + u32::from(turn == 0)});
            json!({"type":"function_call","call_id":format!("call_{turn:03}"),"name":"archive_read","arguments":arguments.to_string()})
        }
        (_, _, Some(_)) => {
            let mut call = responses::fixture_call(if turn == 5 { 1 } else { 2 }, source);
            call["call_id"] = json!(format!("call_{turn:03}"));
            call
        }
        (_, Some(_), None) => {
            let mut call = responses::fixture_call(turn - 1, source);
            call["call_id"] = json!(format!("call_{turn:03}"));
            call
        }
        (_, None, None) => responses::fixture_call(turn, source),
    };
    call["namespace"] = json!(WORKSPACE_NAMESPACE);
    call
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ledger::{Ledger, Scope},
        responses::{ResponsesProvider, SubscriptionCredential},
        signin::host_inference_route,
    };
    use area51::{
        agent::{ModelInput, ModelProvider},
        capsule::{SourceFile, SourceRevision},
    };
    use std::io;
    use zeroize::Zeroizing;

    fn capsule(brief: &str) -> TaskCapsule {
        TaskCapsule::new(
            1,
            SourceRevision {
                file: SourceFile::Clamp,
                revision: 4,
            },
            brief,
        )
        .unwrap()
    }

    fn credential(account: &str, expiry: u64) -> SubscriptionCredential {
        SubscriptionCredential::new(
            account.to_owned(),
            Zeroizing::new("synthetic-access".to_owned()),
            expiry,
        )
    }

    #[test]
    fn rejects_mismatched_destination_account_capsule_and_expiry_before_transport() -> Result<()> {
        let approved = capsule("approved");
        let other = capsule("unapproved");
        let route = host_inference_route(None);
        let endpoint = route.endpoint().to_owned();
        assert_eq!(endpoint, "https://api.openai.com/v1/responses");
        let expiry = jsonwebtoken::get_current_timestamp();
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("ledger");
        let mut ledger = Ledger::create_or_open(&path)?;
        let scope = Scope {
            program: "Synthetic program",
            cell: "Clamp",
        };
        ledger.approve_all(&[(&approved, scope)], None)?;
        let bind = |ledger: &mut Ledger, approval: SubscriptionApproval| -> Result<_> {
            ledger.approve_inference(&approved, &approval, approval.review()?.as_bytes())?;
            let execution = ledger.begin_disclosure(&approved, scope, 1, None)?;
            Ledger::open_for_launch(&path)?.bind_inference(execution, approval)
        };
        let approval =
            SubscriptionApproval::new(&approved, "account-one", MODEL, &endpoint, 1, 20)?;
        assert!(
            ResponsesProvider::subscription(
                route,
                bind(&mut ledger, approval)?,
                credential("account-two", expiry + 60)
            )
            .is_err()
        );
        let approval = SubscriptionApproval::new(
            &approved,
            "account-one",
            MODEL,
            "https://unexpected.invalid/v1/responses",
            1,
            20,
        )?;
        assert!(
            ResponsesProvider::subscription(
                host_inference_route(None),
                bind(&mut ledger, approval)?,
                credential("account-one", expiry + 60)
            )
            .is_err()
        );
        for (index, (input, deadline, message)) in [
            (
                &other,
                expiry + 60,
                "subscription capsule does not match approval",
            ),
            (&approved, expiry, "subscription credential is expired"),
        ]
        .into_iter()
        .enumerate()
        {
            let approval = SubscriptionApproval::new(
                &approved,
                "account-one",
                MODEL,
                &endpoint,
                1,
                21 + index as u64,
            )?;
            let mut provider = ResponsesProvider::subscription(
                host_inference_route(None),
                bind(&mut ledger, approval)?,
                credential("account-one", deadline),
            )?;
            let error = provider
                .stream(
                    ModelInput {
                        capsule: input,
                        previous_result: None,
                    },
                    &mut |_| panic!("unexpected model output"),
                )
                .unwrap_err();
            assert_eq!(error.to_string(), message);
            assert_eq!(provider.usage, responses::Usage::default());
        }
        Ok(())
    }

    #[test]
    fn workspace_policy_denial_keeps_the_selected_recipient_and_unconfirmed_request() -> Result<()>
    {
        const ACCOUNT: &str = "synthetic-workspace-account";
        const BRIEF: &str = "Synthetic workspace policy qualification";
        let approved = capsule(BRIEF);
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("ledger");
        let mut ledger = Ledger::create_or_open(&path)?;
        let scope = Scope {
            program: "Synthetic policy Program",
            cell: "Clamp",
        };
        ledger.approve_all(&[(&approved, scope)], None)?;

        let (route, server, observer) = tls_fixture::start_observed_responses(|body, bearer| {
            let request: Value = serde_json::from_str(body)?;
            if bearer != "Bearer synthetic-access"
                || request["model"] != MODEL
                || request["input"][0]["content"]
                    != format!("{BRIEF}\nFile grant: clamp.rs revision 4.")
                || body.contains("synthetic-access")
            {
                return Err(
                    "workspace denial fixture received a different recipient or request".into(),
                );
            }
            Ok(tls_fixture::Reply::forbidden(
                br#"{"error":{"code":"subscription_sharing_user_not_eligible","message":"private-policy-canary"}}"#
                    .to_vec(),
            ))
        })?;
        let approval =
            SubscriptionApproval::new(&approved, ACCOUNT, MODEL, route.endpoint(), 3, 64)?;
        let approval_id =
            ledger.approve_inference(&approved, &approval, approval.review()?.as_bytes())?;
        let execution = ledger.begin_disclosure(&approved, scope, 1, None)?;
        ledger.acknowledge(execution)?;
        let journal = Ledger::open_for_launch(&path)?.bind_inference(execution, approval)?;
        let mut provider = ResponsesProvider::subscription(
            route,
            journal,
            credential(ACCOUNT, jsonwebtoken::get_current_timestamp() + 60),
        )?;
        let error = provider
            .stream(
                ModelInput {
                    capsule: &approved,
                    previous_result: None,
                },
                &mut |_| panic!("workspace policy denial emitted a model event"),
            )
            .unwrap_err();
        server
            .join()
            .map_err(|_| "workspace policy fixture panicked")??;
        assert_eq!(
            error.to_string(),
            "Responses rejected the request (HTTP 403, structured error, code subscription_sharing_user_not_eligible)"
        );
        let retry = provider
            .stream(
                ModelInput {
                    capsule: &approved,
                    previous_result: None,
                },
                &mut |_| panic!("denied request was replayed"),
            )
            .unwrap_err();
        assert_eq!(
            retry.to_string(),
            "subscription request budget exhausted or usage unconfirmed"
        );
        assert_eq!(
            observer.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        let reopened = Ledger::open_read_only(&path)?;
        assert_eq!(
            reopened.pending_inference_execution(approval_id)?,
            execution
        );
        assert_eq!(
            reopened.inference_usage(execution)?,
            responses::Usage {
                unconfirmed_requests: 1,
                ..Default::default()
            }
        );
        assert!(reopened.artifact(execution).is_err());
        Ok(())
    }
}
