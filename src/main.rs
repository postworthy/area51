mod budget_policy;
mod claude_account_volume;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod cli_help;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod confinement;
mod conformance;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod contractor_cli;
mod contractor_import;
mod contractor_syntax;
mod director;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod director_assembly;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod director_assignment;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod director_checkout;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod director_checkout_patch;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod director_web;
mod handoff;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod host;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod krun;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod ledger;
#[cfg(all(target_os = "linux", target_env = "gnu", target_arch = "x86_64"))]
mod local_research_model;
#[cfg(any(
    all(target_os = "linux", target_env = "gnu", target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod oci_catalog;
#[cfg(all(target_os = "linux", target_env = "gnu", target_arch = "x86_64"))]
mod oci_default;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod oci_layout;
#[cfg(all(target_os = "linux", target_env = "gnu", target_arch = "x86_64"))]
mod oci_materialize;
#[cfg(all(target_os = "linux", target_env = "gnu", target_arch = "x86_64"))]
mod oci_packages;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod oci_registry;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod package_release;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod poc;
mod public_docs;
#[cfg(all(target_os = "linux", target_env = "gnu", target_arch = "x86_64"))]
mod research_apt;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod research_reference;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod responses;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod scratch;
#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
mod signin;
#[cfg(all(target_os = "linux", target_env = "gnu", target_arch = "x86_64"))]
mod tool_bundle;

#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
fn write_cli_query(
    write: impl FnOnce(&mut dyn std::io::Write) -> std::io::Result<()>,
) -> Result<()> {
    match write(&mut std::io::stdout().lock()) {
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        result => result.map_err(Into::into),
    }
}

#[cfg(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos"))]
fn main() -> std::process::ExitCode {
    use std::{env, path::Path, process::ExitCode};

    let args: Vec<_> = env::args_os().skip(1).collect();
    let result = match args.as_slice() {
        [command, mode, ..]
            if command
                .to_str()
                .zip(mode.to_str())
                .is_some_and(|(command, mode)| {
                    cli_help::retired_research_provisioning(command, mode)
                }) =>
        {
            // Historical record formats remain supported. The old command
            // entry points cannot acquire, stage, or boot a Research worker.
            Err(cli_help::RESEARCH_PROVISIONING_RETIRED.into())
        }
        [] if director::interactive_terminal() => director::open_console(None),
        [] => {
            println!(
                "AREA51 — Your mission. Their assignment.\nProtected operation disabled. Run area51 --help."
            );
            Ok(())
        }
        [arg] if arg == "--version" || arg == "-V" => {
            let source = option_env!("AREA51_BUILD_SOURCE_SHA256").filter(|value| {
                value.len() == 64
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            });
            write_cli_query(|out| {
                writeln!(
                    out,
                    "area51 {} (source {})",
                    env!("CARGO_PKG_VERSION"),
                    source.unwrap_or("unrecorded")
                )
            })
        }
        [arg] if arg == "--help" => write_cli_query(cli_help::write),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [help, topic] if help == "--help" && topic == "legacy-research" => {
            write_cli_query(cli_help::write_legacy_research)
        }
        [command, mode, state, rest @ ..] if command == "image" && mode == "offline-allowlist" => {
            (|| {
                let args: Vec<&str> = rest
                    .iter()
                    .map(|arg| arg.to_str().ok_or("invalid offline OCI allowlist argument"))
                    .collect::<std::result::Result<_, _>>()?;
                let values = match args.as_slice() {
                    [] => None,
                    ["--set", values @ ..] => Some(values),
                    _ => {
                        return Err(
                            "Use image offline-allowlist STATE [--set [sha256:DIGEST ...]].".into(),
                        );
                    }
                };
                oci_layout::offline_allowlist(
                    Path::new(state),
                    values,
                    &mut std::io::stdout().lock(),
                )
            })()
        }
        [command, mode, state, rest @ ..]
            if command == "image" && mode == "source-policy" && rest.len() <= 1 =>
        {
            oci_registry::policy(
                Path::new(state),
                rest.first().map(|arg| arg.to_str().unwrap_or_default()),
                &mut std::io::stdout().lock(),
            )
        }
        [command, mode, state, rest @ ..]
            if command == "image"
                && matches!(
                    mode.to_str(),
                    Some("search-hub" | "tags-hub" | "resolve-hub" | "review-hub")
                ) =>
        {
            (|| {
                let args: Vec<&str> = rest
                    .iter()
                    .map(|arg| arg.to_str().ok_or("OCI discovery needs UTF-8 arguments"))
                    .collect::<std::result::Result<_, _>>()?;
                let operation = mode
                    .to_str()
                    .and_then(|mode| mode.strip_suffix("-hub"))
                    .ok_or("invalid OCI discovery operation")?;
                oci_registry::Discovery::parse(operation, &args)?
                    .write(Path::new(state), &mut std::io::stdout().lock())
            })()
        }
        [command, mode, state, address, platform, digest]
            if command == "image" && mode == "pull-hub" =>
        {
            oci_registry::pull(
                Path::new(state),
                address.to_str().unwrap_or_default(),
                platform.to_str().unwrap_or_default(),
                digest.to_str().unwrap_or_default(),
                &mut std::io::stdout().lock(),
            )
        }
        [command, mode, layout, digest, platform]
            if command == "image" && mode == "inspect-layout" =>
        {
            oci_layout::write_inspection(
                Path::new(layout),
                digest.to_str().unwrap_or_default(),
                platform.to_str().unwrap_or_default(),
                &mut std::io::stdout().lock(),
            )
        }
        [command, mode, state, execution, request]
            if command == "image" && mode == "tool-grant-preview" =>
        {
            director_assignment::repository_inference::tool_grant(
                Path::new(state),
                execution,
                request,
                None,
            )
        }
        [command, mode, state, execution, request, review]
            if command == "image" && mode == "tool-grant-approve" =>
        {
            director_assignment::repository_inference::tool_grant(
                Path::new(state),
                execution,
                request,
                Some(Path::new(review)),
            )
        }
        [command, mode, state, execution, request]
            if command == "image" && mode == "tool-grant-revoke" =>
        {
            director_assignment::repository_inference::revoke_tool_grant(
                Path::new(state),
                execution,
                request,
            )
        }
        [command, mode, state, rest @ ..]
            if command == "image" && mode == "tool-needs" && rest.len() <= 1 =>
        {
            (|| {
                let execution = rest
                    .first()
                    .map(|value| director_assignment::execution_id(value))
                    .transpose()?;
                director::with_verified_state(Path::new(state), false, |path, _| {
                    if ledger::Ledger::director_catalog_exists(path)? {
                        ledger::Ledger::open_director_read_only(path)?
                            .write_catalog_needs(execution, std::io::stdout().lock())?;
                    }
                    Ok(())
                })
            })()
        }
        [command, mode, state, layout, digest, platform]
            if command == "image" && mode == "import-layout" =>
        {
            oci_layout::import_layout(
                Path::new(state),
                Path::new(layout),
                digest.to_str().unwrap_or_default(),
                platform.to_str().unwrap_or_default(),
                &mut std::io::stdout().lock(),
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, state, layout, digest, platform]
            if command == "image" && mode == "offline-prepare" =>
        {
            oci_materialize::prepare_offline(
                Path::new(state),
                Path::new(layout),
                digest.to_str().unwrap_or_default(),
                platform.to_str().unwrap_or_default(),
                &mut std::io::stdout().lock(),
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, state, digest, platform, unpacker, pin]
            if command == "image" && mode == "materialize" =>
        {
            oci_materialize::prepare(
                Path::new(state),
                digest.to_str().unwrap_or_default(),
                platform.to_str().unwrap_or_default(),
                Path::new(unpacker),
                pin.to_str().unwrap_or_default(),
                &mut std::io::stdout().lock(),
            )
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        [command, mode, state, program, cell, digest, tools]
            if command == "image" && mode == "materialize-apple" =>
        {
            (|| {
                let placement = ledger::Scope {
                    program: director::organization_name(program)?,
                    cell: director::organization_name(cell)?,
                };
                let manifest = digest
                    .to_str()
                    .ok_or("expected an exact ARM64 OCI manifest")?;
                poc::oci_apple_materialize::prepare(
                    Path::new(state),
                    placement,
                    manifest,
                    Path::new(tools),
                    &mut std::io::stdout().lock(),
                )
            })()
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, digest, platform] if command == "--oci-materialize-helper" => {
            oci_materialize::helper(
                digest.to_str().unwrap_or_default(),
                platform.to_str().unwrap_or_default(),
            )
        }
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        [
            command,
            mode,
            state,
            program,
            cell,
            digest,
            platform,
            expires,
            rest @ ..,
        ] if command == "image"
            && ((mode == "catalog-preview" && rest.is_empty())
                || (mode == "catalog-approve" && rest.len() == 1)) =>
        {
            (|| {
                let expires = expires
                    .to_str()
                    .ok_or("invalid OCI approval expiry")?
                    .parse()?;
                oci_catalog::review(
                    Path::new(state),
                    oci_catalog::scope(program, cell)?,
                    digest.to_str().unwrap_or_default(),
                    platform.to_str().unwrap_or_default(),
                    expires,
                    rest.first().map(Path::new),
                    &mut std::io::stdout().lock(),
                )
            })()
        }
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        [command, mode, state, hash] if command == "image" && mode == "catalog-revoke" => {
            oci_catalog::hash_arg(hash.to_str().unwrap_or_default())
                .and_then(|hash| oci_catalog::revoke(Path::new(state), hash))
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [
            command,
            mode,
            state,
            program,
            cell,
            parent,
            draft,
            rest @ ..,
        ] if command == "image"
            && ((mode == "package-preview" && rest.is_empty())
                || (mode == "package-prepare" && rest.len() == 1)) =>
        {
            (|| {
                oci_packages::prepare(
                    Path::new(state),
                    oci_catalog::scope(program, cell)?,
                    oci_catalog::hash_arg(parent.to_str().unwrap_or_default())?,
                    Path::new(draft),
                    rest.first().map(Path::new),
                    &mut std::io::stdout().lock(),
                )
            })()
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [
            command,
            mode,
            state,
            program,
            cell,
            preparation,
            expires,
            rest @ ..,
        ] if command == "image"
            && ((mode == "package-catalog-preview" && rest.is_empty())
                || (mode == "package-catalog-approve" && rest.len() == 1)) =>
        {
            (|| {
                oci_catalog::review_packaged(
                    Path::new(state),
                    oci_catalog::scope(program, cell)?,
                    preparation
                        .to_str()
                        .ok_or("invalid package preparation digest")?,
                    expires
                        .to_str()
                        .ok_or("invalid package approval expiry")?
                        .parse()?,
                    rest.first().map(Path::new),
                    &mut std::io::stdout().lock(),
                )
            })()
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [
            command,
            mode,
            state,
            program,
            cell,
            parent,
            draft,
            rest @ ..,
        ] if command == "image"
            && ((mode == "package-policy-preview" && rest.is_empty())
                || (mode == "package-policy-approve" && rest.len() == 1)) =>
        {
            (|| {
                research_apt::catalog_command(
                    Path::new(state),
                    oci_catalog::scope(program, cell)?,
                    oci_catalog::hash_arg(parent.to_str().unwrap_or_default())?,
                    research_apt::CatalogCommand::Policy(
                        Path::new(draft),
                        rest.first().map(Path::new),
                    ),
                    &mut std::io::stdout().lock(),
                )
            })()
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, state, program, cell, parent, policy, request]
            if command == "image" && mode == "package-acquire" =>
        {
            (|| {
                research_apt::catalog_command(
                    Path::new(state),
                    oci_catalog::scope(program, cell)?,
                    oci_catalog::hash_arg(parent.to_str().unwrap_or_default())?,
                    research_apt::CatalogCommand::Acquire(
                        policy.to_str().ok_or("invalid package policy digest")?,
                        Path::new(request),
                    ),
                    &mut std::io::stdout().lock(),
                )
            })()
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, state, policy] if command == "image" && mode == "package-policy-revoke" => {
            research_apt::revoke(Path::new(state), policy.to_str().unwrap_or_default())
        }
        [command, mode, state] if command == "hangar" && mode == "recovery-list" => {
            director_assignment::repository::hangar_recovery_list(Path::new(state))
        }
        [command, mode, state, program, cell, file, rest @ ..]
            if command == "source" && mode == "publish-opaque" && rest.len() <= 1 =>
        {
            director_assignment::repository::publish_opaque(
                Path::new(state),
                program,
                cell,
                Path::new(file),
                rest.first().map(|arg| arg.as_os_str()),
            )
        }
        [command, mode, state, execution, seal, output]
            if command == "hangar" && mode == "recover" =>
        {
            director_assignment::repository::hangar_recover(
                Path::new(state),
                execution,
                seal,
                Path::new(output),
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, state, file, digest] if command == "image" && mode == "tool-import" => {
            tool_bundle::import(
                Path::new(state),
                Path::new(file),
                digest.to_str().unwrap_or_default(),
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, models, name, digest]
            if command == "source" && mode == "reference-model-check" =>
        {
            local_research_model::qualify(Path::new(models), name, digest, None, None)
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, models, name, digest, timeout]
            if command == "source" && mode == "reference-model-check" =>
        {
            local_research_model::qualify(Path::new(models), name, digest, Some(timeout), None)
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, models, name, digest, timeout, thinking]
            if command == "source" && mode == "reference-model-check" =>
        {
            local_research_model::qualify(
                Path::new(models),
                name,
                digest,
                Some(timeout),
                Some(thinking),
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [
            command,
            host_namespace,
            model,
            digest,
            seconds,
            thinking,
            format,
        ] if command == "--local-research-model-helper" => {
            local_research_model::helper(host_namespace, model, digest, seconds, thinking, format)
        }
        [command] if command == "init" => director::report(None, true),
        [command, directory] if command == "init" => {
            director::report(Some(Path::new(directory)), true)
        }
        [command, mode] if command == "director" && mode == "status" => {
            director::report(None, false)
        }
        [command, mode, directory] if command == "director" && mode == "status" => {
            director::report(Some(Path::new(directory)), false)
        }
        [command, mode] if command == "director" && mode == "console" => {
            director::open_console(None)
        }
        [command, mode, flag]
            if command == "director" && mode == "console" && flag == "--plain" =>
        {
            director::open_plain_console(None)
        }
        [command, mode, flag, directory]
            if command == "director" && mode == "console" && flag == "--plain" =>
        {
            director::open_plain_console(Some(Path::new(directory)))
        }
        [command, mode, directory] if command == "director" && mode == "console" => {
            director::open_console(Some(Path::new(directory)))
        }
        [command, state, assignment] if command == "__console-commission" => {
            director::commission_supervisor(Path::new(state), assignment)
        }
        [command, state, owner] if command == "__repository-queue-dispatch" => {
            director_assignment::repository_inference::dispatch_queue(Path::new(state), owner)
        }
        [command, state, directory, action] if command == "__director-operator-job" => {
            director::run_operator_job(Path::new(state), directory, action)
        }
        [command, arguments @ ..] if command == "package" => package_release::command(arguments),
        [command, arguments @ ..] if command == "handoff" => handoff::command(arguments),
        [command, mode, state, destination] if command == "snapshot" && mode == "create" => {
            director::snapshot::create(Path::new(state), Path::new(destination))
        }
        [command, arguments @ ..] if command == "snapshot" => director::snapshot::review(arguments),
        [command, mode, state, name] if command == "program" && mode == "create" => {
            director::create_program(Path::new(state), name)
        }
        [command, mode, state] if command == "program" && mode == "list" => {
            director::show_programs(Path::new(state))
        }
        [command, mode, state, program] if command == "program" && mode == "resources" => {
            director::program_resources(Path::new(state), program)
        }
        [command, mode, state, program] if command == "program" && mode == "browse-resources" => {
            director_web::browse_program_resources(Path::new(state), program)
        }
        [command, mode, state, program] if command == "program" && mode == "worker-limit" => {
            director::program_worker_limit(Path::new(state), program, None)
        }
        [command, mode, state, program, limit]
            if command == "program" && mode == "worker-limit" =>
        {
            director::program_worker_limit(Path::new(state), program, Some(limit))
        }
        [command, mode, state, program] if command == "program" && mode == "memory-limit" => {
            director::program_memory_limit(Path::new(state), program, None)
        }
        [command, mode, state, program, limit]
            if command == "program" && mode == "memory-limit" =>
        {
            director::program_memory_limit(Path::new(state), program, Some(limit))
        }
        [command, mode, state, program]
            if command == "program" && mode == "inference-request-limit" =>
        {
            director::program_inference_request_limit(Path::new(state), program, None)
        }
        [command, mode, state, program, limit]
            if command == "program" && mode == "inference-request-limit" =>
        {
            director::program_inference_request_limit(Path::new(state), program, Some(limit))
        }
        [command, mode, state, program]
            if command == "program" && mode == "inference-token-limit" =>
        {
            director::program_inference_token_limit(Path::new(state), program, None)
        }
        [command, mode, state, program, limit]
            if command == "program" && mode == "inference-token-limit" =>
        {
            director::program_inference_token_limit(Path::new(state), program, Some(limit))
        }
        [command, mode, state, program]
            if command == "program" && mode == "inference-cost-limit" =>
        {
            director::program_inference_cost_limit(Path::new(state), program, None)
        }
        [command, mode, state, program, limit]
            if command == "program" && mode == "inference-cost-limit" =>
        {
            director::program_inference_cost_limit(Path::new(state), program, Some(limit))
        }
        [command, mode, state, program, arguments @ ..]
            if command == "program" && mode == "inference-cost-rate" =>
        {
            director::program_inference_cost_rate(Path::new(state), program, arguments)
        }
        [command, mode, state, program, name] if command == "cell" && mode == "create" => {
            director::create_cell(Path::new(state), program, name)
        }
        [command, mode, state, program, base] if command == "mission" && mode == "record" => {
            director::record_mission(Path::new(state), program, base)
        }
        [command, mode, state, program] if command == "mission" && mode == "show" => {
            director::show_mission(Path::new(state), program, None)
        }
        [command, mode, state, program, revision] if command == "mission" && mode == "show" => {
            director::show_mission(Path::new(state), program, Some(revision))
        }
        [poc, mode, bundle, worker] if poc == "poc" && mode == "mission-boundary" => {
            poc::mission_boundary(Path::new(bundle), Path::new(worker))
        }
        [command, mode, state, draft, publisher, digest, tail @ ..]
            if command == "assign"
                && matches!(
                    mode.to_str(),
                    Some("protected-preview" | "protected-approve")
                ) =>
        {
            let reviewed = match (mode.to_str(), tail) {
                (Some("protected-preview"), []) => Ok(None),
                (Some("protected-approve"), [review]) => Ok(Some(Path::new(review))),
                _ => {
                    Err("protected Assignment approval requires the exact reviewed preview".into())
                }
            };
            reviewed.and_then(|reviewed| {
                let installation = conformance::installed_protected_native(
                    Path::new(publisher),
                    digest.to_str().unwrap_or_default(),
                )?;
                director_assignment::review_protected(
                    Path::new(state),
                    Path::new(draft),
                    reviewed,
                    &installation,
                )
            })
        }
        [command, mode, state, draft] if command == "assign" && mode == "repository-preview" => {
            director_assignment::repository::review(Path::new(state), Path::new(draft), None)
        }
        [command, mode, state, draft, reviewed]
            if command == "assign" && mode == "repository-approve" =>
        {
            director_assignment::repository::review(
                Path::new(state),
                Path::new(draft),
                Some(Path::new(reviewed)),
            )
        }
        [command, mode, state, draft] if command == "assign" && mode == "preview" => {
            director_assignment::review(Path::new(state), Path::new(draft), None)
        }
        [command, mode, state, draft]
            if command == "source" && (mode == "publish" || mode == "publish-named") =>
        {
            director_assignment::publish_source(
                Path::new(state),
                Path::new(draft),
                mode == "publish-named",
            )
        }
        [command, mode, state, checkout, selection]
            if command == "source" && mode == "checkout-preview" =>
        {
            director_assignment::checkout::review(
                Path::new(state),
                Path::new(checkout),
                Path::new(selection),
                None,
            )
        }
        [command, mode, state, checkout, selection, reviewed]
            if command == "source" && mode == "checkout-approve" =>
        {
            director_assignment::checkout::review(
                Path::new(state),
                Path::new(checkout),
                Path::new(selection),
                Some(Path::new(reviewed)),
            )
        }
        [command, mode, state, draft, input]
            if command == "source" && mode == "reference-preview" =>
        {
            research_reference::review(Path::new(state), Path::new(draft), Path::new(input), None)
        }
        [command, mode, state, draft, input, reviewed]
            if command == "source" && mode == "reference-approve" =>
        {
            research_reference::review(
                Path::new(state),
                Path::new(draft),
                Path::new(input),
                Some(Path::new(reviewed)),
            )
        }
        [command, mode, state, draft, reviewed]
            if command == "source" && mode == "reference-stage" =>
        {
            research_reference::stage(Path::new(state), Path::new(draft), Path::new(reviewed))
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, state, draft, reference, policy, rest @ ..]
            if command == "source"
                && ((mode == "package-policy-preview" && rest.is_empty())
                    || (mode == "package-policy-approve" && rest.len() == 1)) =>
        {
            research_reference::package_policy(
                Path::new(state),
                Path::new(draft),
                Path::new(reference),
                Path::new(policy),
                rest.first().map(Path::new),
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, state, draft, reference, policy, request]
            if command == "source" && mode == "package-request" =>
        {
            research_reference::package_request(
                Path::new(state),
                Path::new(draft),
                Path::new(reference),
                policy.to_str().unwrap_or_default(),
                Path::new(request),
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, state, policy]
            if command == "source" && mode == "package-policy-revoke" =>
        {
            research_apt::revoke(Path::new(state), policy.to_str().unwrap_or_default())
        }
        [command, mode, state, draft, reference, plan]
            if command == "source" && mode == "reference-observe-preview" =>
        {
            research_reference::observe(
                Path::new(state),
                Path::new(draft),
                Path::new(reference),
                Path::new(plan),
                None,
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, state, draft, reference, plan]
            if command == "source" && mode == "reference-prepare-observe-preview" =>
        {
            research_reference::observe_prepared(
                Path::new(state),
                Path::new(draft),
                Path::new(reference),
                Path::new(plan),
                None,
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [
            command,
            mode,
            state,
            draft,
            reference,
            plan,
            reviewed,
            receipt,
        ] if command == "source" && mode == "reference-observe-prepared" => {
            research_reference::observe_prepared(
                Path::new(state),
                Path::new(draft),
                Path::new(reference),
                Path::new(plan),
                Some((Path::new(reviewed), Path::new(receipt))),
            )
        }
        [
            command,
            mode,
            state,
            draft,
            reference,
            plan,
            reviewed,
            receipt,
        ] if command == "source" && mode == "reference-observe" => research_reference::observe(
            Path::new(state),
            Path::new(draft),
            Path::new(reference),
            Path::new(plan),
            Some((Path::new(reviewed), Path::new(receipt))),
        ),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, state, draft, reference, plan]
            if command == "source" && mode == "reference-spec-preview" =>
        {
            research_reference::spec::run(
                Path::new(state),
                Path::new(draft),
                Path::new(reference),
                Path::new(plan),
                None,
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, state, draft, reference, plan, reviewed, spec]
            if command == "source" && mode == "reference-spec" =>
        {
            research_reference::spec::run(
                Path::new(state),
                Path::new(draft),
                Path::new(reference),
                Path::new(plan),
                Some((Path::new(reviewed), Path::new(spec))),
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, state, draft, source, spec]
            if command == "clearance" && mode == "clean-room-preview" =>
        {
            research_reference::clearance::run(
                Path::new(state),
                Path::new(draft),
                Path::new(source),
                Path::new(spec),
                None,
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, state, draft, source, spec, review, output]
            if command == "clearance" && mode == "clean-room-apply" =>
        {
            research_reference::clearance::run(
                Path::new(state),
                Path::new(draft),
                Path::new(source),
                Path::new(spec),
                Some((Path::new(review), Path::new(output))),
            )
        }
        [command, mode, state, execution] if command == "source" && mode == "disclosure" => {
            director_assignment::source_disclosure(Path::new(state), execution)
        }
        [command, mode, state, execution, path, name]
            if command == "source" && mode == "patch-handoff-preview" =>
        {
            director_assignment::repository::patch_handoff(
                Path::new(state),
                execution,
                path,
                name,
                None,
            )
        }
        [command, mode, state, execution, path, name, reviewed]
            if command == "source" && mode == "patch-handoff-approve" =>
        {
            director_assignment::repository::patch_handoff(
                Path::new(state),
                execution,
                path,
                name,
                Some(Path::new(reviewed)),
            )
        }
        [command, mode, state, checkout, execution]
            if command == "source" && mode == "checkout-patch" =>
        {
            director_assignment::repository::patch_preview(
                Path::new(state),
                Path::new(checkout),
                execution,
            )
        }
        [command, mode, state, draft, reviewed] if command == "assign" && mode == "approve" => {
            director_assignment::review(
                Path::new(state),
                Path::new(draft),
                Some(Path::new(reviewed)),
            )
        }
        [command, state, assignment] if command == "commission" => director_assignment::commission(
            Path::new(state),
            assignment,
            director_assignment::LaunchMode::Standard,
        ),
        [poc, mode, state, assignment] if poc == "poc" && mode == "information-request" => {
            director_assignment::commission(
                Path::new(state),
                assignment,
                director_assignment::LaunchMode::InformationRequestFixture,
            )
        }
        [poc, mode, state, assignment] if poc == "poc" && mode == "managed-archive-search" => {
            director_assignment::commission(
                Path::new(state),
                assignment,
                director_assignment::LaunchMode::ArchiveSearchFixture,
            )
        }
        [poc, mode, state, assignment]
            if poc == "poc" && mode == "managed-native-partial-receipt" =>
        {
            director_assignment::commission(
                Path::new(state),
                assignment,
                director_assignment::LaunchMode::NativePartialReceiptFixture,
            )
        }
        [poc, mode, state, assignment] if poc == "poc" && mode == "managed-artifact-hardlink" => {
            director_assignment::commission(
                Path::new(state),
                assignment,
                director_assignment::LaunchMode::ArtifactHardlinkFixture,
            )
        }
        [poc, mode, state, assignment] if poc == "poc" && mode == "managed-tool-injection" => {
            director_assignment::commission(
                Path::new(state),
                assignment,
                director_assignment::LaunchMode::ToolInjectionFixture,
            )
        }
        [command, mode, state, assignment] if command == "checkpoint" && mode == "capture" => {
            director_assignment::commission(
                Path::new(state),
                assignment,
                director_assignment::LaunchMode::Checkpoint(None),
            )
        }
        [command, mode, state, assignment, flag, source]
            if command == "checkpoint" && mode == "capture" && flag == "--clearance" =>
        {
            ledger::clearance::source_id(source).and_then(|source| {
                director_assignment::commission(
                    Path::new(state),
                    assignment,
                    director_assignment::LaunchMode::Checkpoint(Some(source)),
                )
            })
        }
        [command, mode, state, source] if command == "checkpoint" && mode == "preview" => {
            director_assignment::execution_id(source).and_then(|source| {
                director_assignment::checkpoint::review(Path::new(state), source, None)
            })
        }
        [command, mode, state, source, review] if command == "checkpoint" && mode == "approve" => {
            director_assignment::execution_id(source).and_then(|source| {
                director_assignment::checkpoint::review(
                    Path::new(state),
                    source,
                    Some(Path::new(review)),
                )
            })
        }
        [command, mode, state, source] if command == "checkpoint" && mode == "resume" => {
            director_assignment::execution_id(source).and_then(|source| {
                director_assignment::checkpoint::restore(Path::new(state), source, None)
            })
        }
        [command, mode, state, source] if command == "checkpoint" && mode == "handoff" => {
            director_assignment::execution_id(source).and_then(|source| {
                director_assignment::checkpoint::handoff(Path::new(state), source)
            })
        }
        [poc, mode, state, source, gate] if poc == "poc" && mode == "checkpoint-resume-gated" => {
            director_assignment::execution_id(source).and_then(|source| {
                director_assignment::checkpoint::restore(
                    Path::new(state),
                    source,
                    Some(Path::new(gate)),
                )
            })
        }
        [command, mode, rest @ ..] if command == "commission" && mode == "protected-run" => {
            director_assignment::inference::protected_run(rest)
        }
        [command, mode, rest @ ..]
            if command == "commission"
                && mode
                    .to_str()
                    .is_some_and(|mode| mode.starts_with("protected-")) =>
        {
            conformance::activation::command(mode, rest)
        }
        [command, mode, state, parent, child]
            if command == "commission" && mode == "repository-preview" =>
        {
            director_assignment::repository::review_commission(
                Path::new(state),
                parent,
                child,
                None,
            )
        }
        [command, mode, state, parent, child, reviewed]
            if command == "commission" && mode == "repository-approve" =>
        {
            director_assignment::repository::review_commission(
                Path::new(state),
                parent,
                child,
                Some(Path::new(reviewed)),
            )
        }
        [command, mode, state, parent, child] if command == "commission" && mode == "preview" => {
            director_assignment::commission_review(
                Path::new(state),
                parent,
                child,
                None,
                ledger::DEFAULT_CHILD_BUDGET,
            )
        }
        [command, mode, state, parent, child, flag, budget]
            if command == "commission" && mode == "preview" && flag == "--child-budget" =>
        {
            director_assignment::child_budget(budget).and_then(|budget| {
                director_assignment::commission_review(
                    Path::new(state),
                    parent,
                    child,
                    None,
                    budget,
                )
            })
        }
        [command, mode, state, parent, child, reviewed]
            if command == "commission" && mode == "approve" =>
        {
            director_assignment::commission_review(
                Path::new(state),
                parent,
                child,
                Some(Path::new(reviewed)),
                ledger::DEFAULT_CHILD_BUDGET,
            )
        }
        [command, mode, state, parent, child, reviewed, flag, budget]
            if command == "commission" && mode == "approve" && flag == "--child-budget" =>
        {
            director_assignment::child_budget(budget).and_then(|budget| {
                director_assignment::commission_review(
                    Path::new(state),
                    parent,
                    child,
                    Some(Path::new(reviewed)),
                    budget,
                )
            })
        }
        [command, state, assignment, flag, source]
            if command == "commission" && flag == "--clearance" =>
        {
            ledger::clearance::source_id(source).and_then(|source| {
                director_assignment::commission(
                    Path::new(state),
                    assignment,
                    director_assignment::LaunchMode::Clearance(source),
                )
            })
        }
        [command, mode, state, program]
            if command == "clearance" && mode == "prohibit-pair-list" =>
        {
            ledger::lineage::list(Path::new(state), program)
        }
        [command, mode, state, program, first, second]
            if command == "clearance" && mode == "prohibit-pair-preview" =>
        {
            ledger::lineage::review(Path::new(state), program, first, second, None)
        }
        [command, mode, state, program, first, second, reviewed]
            if command == "clearance" && mode == "prohibit-pair-approve" =>
        {
            ledger::lineage::review(
                Path::new(state),
                program,
                first,
                second,
                Some(Path::new(reviewed)),
            )
        }
        [command, mode, state, draft] if command == "clearance" && mode == "repository-preview" => {
            director_assignment::repository_clearance::review(
                Path::new(state),
                Path::new(draft),
                None,
            )
        }
        [command, mode, state, draft, reviewed]
            if command == "clearance" && mode == "repository-approve" =>
        {
            director_assignment::repository_clearance::review(
                Path::new(state),
                Path::new(draft),
                Some(Path::new(reviewed)),
            )
        }
        [command, mode, state, assignment, approval]
            if command == "clearance" && mode == "repository-check" =>
        {
            director_assignment::repository_clearance::check(Path::new(state), assignment, approval)
        }
        [command, mode, state, clearance, assignment]
            if command == "clearance"
                && (mode == "implementation-preview"
                    || mode == "implementation-hosted-preview") =>
        {
            director_assignment::repository_clearance::implementation_review(
                Path::new(state),
                clearance,
                assignment,
                mode == "implementation-hosted-preview",
                None,
            )
        }
        [command, mode, state, clearance, assignment, review]
            if command == "clearance"
                && (mode == "implementation-approve"
                    || mode == "implementation-hosted-approve") =>
        {
            director_assignment::repository_clearance::implementation_review(
                Path::new(state),
                clearance,
                assignment,
                mode == "implementation-hosted-approve",
                Some(Path::new(review)),
            )
        }
        [command, mode, state, draft] if command == "clearance" && mode == "preview" => {
            ledger::clearance::review(Path::new(state), Path::new(draft), None)
        }
        [command, mode, state, draft] if command == "clearance" && mode == "browse" => {
            director_web::browse_clearance(Path::new(state), Path::new(draft))
        }
        [command, state, assignment, flag, run]
            if command == "commission" && flag == "--assembly-feedback" =>
        {
            director_assignment::execution_id(run).and_then(|run| {
                director_assignment::commission(
                    Path::new(state),
                    assignment,
                    director_assignment::LaunchMode::AssemblyFeedback(run),
                )
            })
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, state, draft, candidate]
            if command == "integrate" && mode == "clean-room-preview" =>
        {
            research_reference::verification::run(
                Path::new(state),
                Path::new(draft),
                Path::new(candidate),
                None,
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, state, candidate, review, report, destination]
            if command == "integrate" && mode == "clean-room-export" =>
        {
            research_reference::verification::export(
                Path::new(state),
                Path::new(candidate),
                Path::new(review),
                Path::new(report),
                Path::new(destination),
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, mode, state, draft, candidate, review, report]
            if command == "integrate" && mode == "clean-room-verify" =>
        {
            research_reference::verification::run(
                Path::new(state),
                Path::new(draft),
                Path::new(candidate),
                Some((Path::new(review), Path::new(report))),
            )
        }
        [command, mode, state, draft] if command == "integrate" && mode == "repository-preview" => {
            director_assembly::repository::preview(Path::new(state), Path::new(draft))
        }
        [command, mode, state, draft, reviewed]
            if command == "integrate" && mode == "repository-approve" =>
        {
            director_assembly::repository::approve(
                Path::new(state),
                Path::new(draft),
                Path::new(reviewed),
            )
        }
        [command, mode, state, draft, approval]
            if command == "integrate" && mode == "repository-run" =>
        {
            director_assembly::repository::run(Path::new(state), Path::new(draft), approval)
        }
        [command, mode, state, run] if command == "integrate" && mode == "repository-result" => {
            director_assembly::repository::result(Path::new(state), run)
        }
        [command, mode, state, run] if command == "integrate" && mode == "repository-lockfile" => {
            director_assembly::repository::lockfile(Path::new(state), run)
        }
        [command, mode, state, execution, entry, sources @ ..]
            if command == "integrate" && mode == "patch-verifier-preview" =>
        {
            director_assembly::patch_verifier::command(
                Path::new(state),
                execution,
                entry,
                sources,
                director_assembly::patch_verifier::Action::Preview,
            )
        }
        [command, mode, state, execution, review, entry, sources @ ..]
            if command == "integrate" && mode == "patch-verifier-approve" =>
        {
            director_assembly::patch_verifier::command(
                Path::new(state),
                execution,
                entry,
                sources,
                director_assembly::patch_verifier::Action::Approve(Path::new(review)),
            )
        }
        [command, mode, state, execution, entry, sources @ ..]
            if command == "integrate" && mode == "patch-verifier-run" =>
        {
            director_assembly::patch_verifier::command(
                Path::new(state),
                execution,
                entry,
                sources,
                director_assembly::patch_verifier::Action::Run,
            )
        }
        [command, mode, state, draft] if command == "integrate" && mode == "feedback-preview" => {
            ledger::assembly_feedback::review(Path::new(state), Path::new(draft), None)
        }
        [command, mode, state, draft, reviewed]
            if command == "integrate" && mode == "feedback-approve" =>
        {
            ledger::assembly_feedback::review(
                Path::new(state),
                Path::new(draft),
                Some(Path::new(reviewed)),
            )
        }
        [command, mode, state, request] if command == "clearance" && mode == "request" => {
            ledger::clearance::show_request(Path::new(state), request)
        }
        [command, mode, state, draft, reviewed] if command == "clearance" && mode == "approve" => {
            ledger::clearance::review(
                Path::new(state),
                Path::new(draft),
                Some(Path::new(reviewed)),
            )
        }
        [command, state, execution] if command == "status" => {
            director_assignment::status(Path::new(state), execution)
        }
        [command, state] if command == "log" => director::operations_log(Path::new(state), None),
        [command, mode, state, executions @ ..] if command == "integrate" && mode == "preview" => {
            director_assembly::integrate(
                Path::new(state),
                executions,
                director_assembly::Action::Preview,
            )
        }
        [command, mode, state, executions @ ..] if command == "integrate" && mode == "browse" => {
            director_web::browse_assembly(Path::new(state), executions)
        }
        [command, mode, state, reviewed, executions @ ..]
            if command == "integrate" && mode == "approve" =>
        {
            director_assembly::integrate(
                Path::new(state),
                executions,
                director_assembly::Action::Approve(Path::new(reviewed)),
            )
        }
        [command, mode, state, executions @ ..] if command == "integrate" && mode == "run" => {
            director_assembly::integrate(
                Path::new(state),
                executions,
                director_assembly::Action::Run,
            )
        }
        [command, state, flag, execution] if command == "log" && flag == "--execution" => {
            director::operations_log(Path::new(state), Some(execution))
        }
        [command, state, execution] if command == "stop" => {
            director_assignment::stop(Path::new(state), execution)
        }
        [poc, mode, state, assignment, gate] if poc == "poc" && mode == "commission-gated" => {
            director_assignment::commission(
                Path::new(state),
                assignment,
                director_assignment::LaunchMode::FixtureGate(Path::new(gate)),
            )
        }
        [poc, mode, state, assignment, gate]
            if poc == "poc" && mode == "commission-child-gated" =>
        {
            director_assignment::commission(
                Path::new(state),
                assignment,
                director_assignment::LaunchMode::FixtureChildGate(Path::new(gate)),
            )
        }
        [poc, mode, state, assignment, gate]
            if poc == "poc" && mode == "commission-archive-gated" =>
        {
            director_assignment::commission(
                Path::new(state),
                assignment,
                director_assignment::LaunchMode::FixtureArchiveGate(Path::new(gate)),
            )
        }
        [command, mode, directory] if command == "conformance" && mode == "record" => {
            conformance::record(Path::new(directory), conformance::ProfileKind::Native)
        }
        [command, mode, directory, profile] if command == "conformance" && mode == "record" => {
            conformance::ProfileKind::parse(profile)
                .and_then(|kind| conformance::record(Path::new(directory), kind))
        }
        [command, mode, directory] if command == "conformance" && mode == "status" => {
            conformance::inspect(
                Path::new(directory),
                conformance::ProfileKind::Native,
                false,
            )
        }
        [command, mode, directory, profile] if command == "conformance" && mode == "status" => {
            conformance::ProfileKind::parse(profile)
                .and_then(|kind| conformance::inspect(Path::new(directory), kind, false))
        }
        [
            command,
            mode,
            state,
            publisher,
            reviewer,
            review,
            signature,
            qualification,
            tail @ ..,
        ] if command == "admission" && mode == "verify-deployment" => {
            let (tail, channel) = match tail {
                [tail @ .., flag, descriptor] if flag == "--authority-fd" => (
                    tail,
                    descriptor
                        .to_str()
                        .and_then(|value| value.parse::<i32>().ok())
                        .ok_or_else(|| {
                            Box::<dyn std::error::Error>::from("invalid authority descriptor")
                        })
                        .and_then(conformance::authority::Channel::inherited),
                ),
                _ => (tail, Ok(conformance::authority::Channel::Stdio)),
            };
            let disclosure = match tail {
                [] => Ok(None),
                [assignment, inference, execution @ ..] if execution.len() <= 1 => {
                    director_assignment::assignment_id(assignment).and_then(|assignment| {
                        director_assignment::execution_id(inference)
                            .and_then(|inference| {
                                let execution = execution.first().map(|value| director_assignment::execution_id(value)).transpose()?;
                                Ok(Some(conformance::activation::Disclosure { assignment, inference, execution }))
                            })
                    })
                }
                _ => Err("provide Assignment and inference approval IDs, followed by an optional execution ID".into()),
            };
            disclosure.and_then(|disclosure| {
                conformance::deployment::inspect(
                    Path::new(state),
                    Path::new(publisher),
                    Path::new(reviewer),
                    Path::new(review),
                    Path::new(signature),
                    Path::new(qualification),
                    conformance::deployment::Exchange {
                        disclosure,
                        channel: channel?,
                    },
                )
            })
        }
        [command, mode, rest @ ..] if command == "admission" && mode == "preview-deployment" => {
            conformance::deployment::preview(rest)
        }
        [command, mode, key, reviewed]
            if command == "admission" && mode == "qualification-input" =>
        {
            conformance::deployment::qualification_input(
                Path::new(key),
                reviewed.to_str().unwrap_or_default(),
            )
        }
        [command, mode, key, reviewed] if command == "admission" && mode == "verify-runtime" => {
            conformance::inspect_protected_runtime(
                Path::new(key),
                reviewed.to_str().unwrap_or_default(),
            )
        }
        [command, mode, directory] if command == "authority" && mode == "issue" => {
            conformance::authority::issuer::command(Path::new(directory))
        }
        [command, mode, key, deployment, network_scope]
            if command == "admission" && mode == "authority-probe" =>
        {
            conformance::authority::probe(
                Path::new(key),
                deployment.to_str().unwrap_or_default(),
                network_scope.to_str().unwrap_or_default(),
            )
        }
        [command, directory] if command == "admission" => {
            conformance::inspect(Path::new(directory), conformance::ProfileKind::Native, true)
        }
        [command, directory, profile] if command == "admission" => {
            conformance::ProfileKind::parse(profile)
                .and_then(|kind| conformance::inspect(Path::new(directory), kind, true))
        }
        [command, directory] if command == "recover" => scratch::recover(Path::new(directory)),
        [poc, command] if poc == "poc" && command == "confinement-capabilities" => {
            confinement::capability()
        }
        [poc, command, bundle, worker] if poc == "poc" && command == "confinement" => {
            poc::test_vmm_confinement(Path::new(bundle), Path::new(worker))
        }
        #[cfg(target_os = "macos")]
        [poc, command, app, canary_parent] if poc == "poc" && command == "app-sandbox" => {
            poc::test_app_sandbox(Path::new(app), Path::new(canary_parent))
        }
        [poc, command] if poc == "poc" && command == "measure-native" => poc::measurements::run(),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [poc, command, state, disk] if poc == "poc" && command == "oci-base-disk" => {
            poc::probe_oci_base(Path::new(state), Path::new(disk))
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        [poc, command, state, disk] if poc == "poc" && command == "oci-apple-fixture" => {
            poc::probe_apple_oci_base(Path::new(state), Path::new(disk))
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [prefix, command, state, program, cell]
            if (prefix == "poc" && command == "oci-default-run")
                || (prefix == "image" && command == "default-prepare") =>
        {
            oci_catalog::scope(program, cell).and_then(|scope| {
                oci_default::run(Path::new(state), scope, &mut std::io::stdout().lock())
            })
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [image, command, state, program, cell, expires, rest @ ..]
            if image == "image"
                && ((command == "default-catalog-preview" && rest.is_empty())
                    || (command == "default-catalog-approve" && rest.len() == 1)) =>
        {
            (|| {
                oci_catalog::review_default(
                    Path::new(state),
                    oci_catalog::scope(program, cell)?,
                    expires.to_str().ok_or("invalid OCI expiry")?.parse()?,
                    rest.first().map(Path::new),
                    &mut std::io::stdout().lock(),
                )
            })()
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [image, command, state, digest] if image == "image" && command == "default-revoke" => {
            oci_default::revoke(Path::new(state), digest.to_str().unwrap_or_default())
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [poc, command, state, program, cell, hash]
            if poc == "poc" && command == "oci-catalog-run" =>
        {
            (|| {
                poc::probe_oci_catalog(
                    Path::new(state),
                    oci_catalog::scope(program, cell)?,
                    oci_catalog::hash_arg(hash.to_str().unwrap_or_default())?,
                )
            })()
        }
        [poc, command, state, bundle, worker] if poc == "poc" && command == "managed-run" => {
            poc::managed_run(Path::new(bundle), Path::new(worker), Path::new(state))
        }
        [poc, command, state, bundle, worker]
            if poc == "poc" && command == "credential-boundary" =>
        {
            poc::test_credential_boundary(Path::new(bundle), Path::new(worker), Path::new(state))
        }
        [poc, command, state, bundle, worker] if poc == "poc" && command == "recovery-probe" => {
            poc::test_scratch_recovery(Path::new(state), Path::new(bundle), Path::new(worker))
        }
        [poc, command, state, assignment, bundle, worker]
            if poc == "poc" && command == "program-capacity-crash" =>
        {
            poc::test_program_capacity_crash(
                Path::new(state),
                assignment,
                Path::new(bundle),
                Path::new(worker),
            )
        }
        [arg] if arg == "doctor" => {
            println!("AREA51 {} / {}", env::consts::OS, env::consts::ARCH);
            println!("Protected operation disabled. Protected conformance is incomplete.");
            host::probe().map(|()| {
                println!("Hypervisor prerequisite detected. VM boot has not been checked.")
            })
        }
        [arg, flag] if arg == "doctor" && flag == "--managed" => {
            conformance::doctor_managed(conformance::ProfileKind::Native)
        }
        [arg, flag, profile] if arg == "doctor" && flag == "--managed" && profile == "claude" => {
            conformance::doctor_claude()
        }
        [arg, flag, profile] if arg == "doctor" && flag == "--managed" => {
            conformance::ProfileKind::parse(profile).and_then(conformance::doctor_managed)
        }
        [poc, cmd, bundle] if poc == "poc" && cmd == "runtime" => {
            poc::check_runtime(Path::new(bundle))
        }
        [poc, cmd, bundle, worker] if poc == "poc" && cmd == "responses" => {
            poc::responses_probe(Path::new(bundle), Path::new(worker))
        }
        [poc, cmd, bundle, worker] if poc == "poc" && cmd == "claude-egress" => {
            poc::claude_egress_probe(Path::new(bundle), Path::new(worker))
        }
        [poc, cmd] if poc == "poc" && cmd == "claude-managed-egress" => {
            poc::claude_managed_egress_probe()
        }
        [auth, cmd, org] if auth == "auth" && cmd == "claude-login-preview" => org
            .to_str()
            .ok_or_else(|| "organization UUID must be UTF-8".into())
            .and_then(poc::claude_login_preview),
        [auth, cmd, org]
            if auth == "auth"
                && matches!(
                    cmd.to_str(),
                    Some("claude-attended-preview" | "claude-policy-preview")
                ) =>
        {
            org.to_str()
                .ok_or_else(|| "organization UUID must be UTF-8".into())
                .and_then(|org| {
                    poc::claude_attended_login_preview(
                        org,
                        &mut std::io::stdout().lock(),
                        if cmd == "claude-policy-preview" {
                            poc::AttendedPurpose::Policy
                        } else {
                            poc::AttendedPurpose::Login
                        },
                    )
                })
        }
        [auth, cmd, org, digest]
            if auth == "auth"
                && matches!(
                    cmd.to_str(),
                    Some("claude-attended-login" | "claude-policy-check")
                ) =>
        {
            match (org.to_str(), digest.to_str()) {
                (Some(org), Some(digest)) => poc::claude_attended_login(
                    org,
                    digest,
                    if cmd == "claude-policy-check" {
                        poc::AttendedPurpose::Policy
                    } else {
                        poc::AttendedPurpose::Login
                    },
                ),
                _ => Err("organization UUID and review SHA-256 must be UTF-8".into()),
            }
        }
        [auth, cmd, state, org] if auth == "auth" && cmd == "claude-retain-preview" => (|| {
            let org = org.to_str().ok_or("organization UUID must be UTF-8")?;
            poc::claude_preview_retained(Path::new(state), org, true, &mut std::io::stdout().lock())
        })(),
        [auth, cmd, state, org, digest] if auth == "auth" && cmd == "claude-retain" => (|| {
            let org = org.to_str().ok_or("organization UUID must be UTF-8")?;
            let digest = digest.to_str().ok_or("review SHA-256 must be UTF-8")?;
            poc::claude_run_retained(Path::new(state), org, digest, true)
        })(),
        [auth, cmd, state, org] if auth == "auth" && cmd == "claude-retained-forget" => (|| {
            let org = org.to_str().ok_or("organization UUID must be UTF-8")?;
            poc::claude_forget_retained(Path::new(state), org)
        })(
        ),
        #[cfg(target_os = "linux")]
        [poc, cmd] if poc == "poc" && cmd == "claude-managed-terminal" => {
            poc::claude_managed_terminal_probe(false)
        }
        #[cfg(target_os = "linux")]
        [poc, cmd] if poc == "poc" && cmd == "claude-managed-post-login" => {
            poc::claude_managed_post_login()
        }
        #[cfg(target_os = "linux")]
        [poc, cmd, flag]
            if poc == "poc" && cmd == "claude-managed-terminal" && flag == "--director-tty" =>
        {
            poc::claude_managed_terminal_probe(true)
        }
        #[cfg(target_os = "linux")]
        [poc, cmd, binary, loader] if poc == "poc" && cmd == "claude-managed-login-help" => {
            poc::claude_managed_login_help(krun::ClaudePreflightFiles {
                binary: Path::new(binary),
                loader: Path::new(loader),
                credential_read_denial: false,
            })
        }
        #[cfg(target_os = "linux")]
        [poc, cmd, binary, loader] if poc == "poc" && cmd == "claude-managed-login-prompt" => {
            poc::claude_managed_login_prompt(krun::ClaudePreflightFiles {
                binary: Path::new(binary),
                loader: Path::new(loader),
                credential_read_denial: false,
            })
        }
        #[cfg(target_os = "linux")]
        [poc, cmd, binary, loader, tail @ ..]
            if poc == "poc"
                && cmd == "claude-managed-login-terminal"
                && (tail.is_empty() || matches!(tail, [flag] if flag == "--revoke")) =>
        {
            poc::claude_managed_login_terminal(
                krun::ClaudePreflightFiles {
                    binary: Path::new(binary),
                    loader: Path::new(loader),
                    credential_read_denial: false,
                },
                !tail.is_empty(),
            )
        }
        #[cfg(target_os = "linux")]
        [poc, cmd, binary, loader] if poc == "poc" && cmd == "claude-managed-login-opener" => {
            poc::claude_managed_login_opener(krun::ClaudePreflightFiles {
                binary: Path::new(binary),
                loader: Path::new(loader),
                credential_read_denial: false,
            })
        }
        [poc, cmd] if poc == "poc" && cmd == "claude-managed-login-relay" => {
            poc::claude_managed_login_relay(false)
        }
        [poc, cmd] if poc == "poc" && cmd == "claude-joined-login" => {
            poc::claude_managed_login_relay(true)
        }
        [poc, cmd] if poc == "poc" && cmd == "claude-browser-handoff" => {
            poc::claude_browser_handoff_fixture()
        }
        [poc, cmd] if poc == "poc" && cmd == "claude-policy-diagnostic" => {
            poc::claude_policy_diagnostic_fixture()
        }
        [poc, cmd] if poc == "poc" && cmd == "claude-volume" => poc::claude_volume_fixture(),
        [poc, cmd] if poc == "poc" && cmd == "claude-idle-login" => {
            poc::claude_idle_login_fixture()
        }
        [poc, cmd] if poc == "poc" && cmd == "claude-direct-terminal" => {
            poc::claude_direct_terminal_fixture()
        }
        #[cfg(target_os = "linux")]
        [poc, cmd, binary, loader] if poc == "poc" && cmd == "claude-managed-proxy" => {
            poc::claude_managed_proxy_probe(krun::ClaudePreflightFiles {
                binary: Path::new(binary),
                loader: Path::new(loader),
                credential_read_denial: false,
            })
        }
        [poc, cmd, bundle, worker] if poc == "poc" && cmd == "subscription" => {
            poc::subscription_probe(Path::new(bundle), Path::new(worker), None)
        }
        [poc, cmd, bundle, worker, option, directory]
            if poc == "poc" && cmd == "subscription" && option == "--ledger" =>
        {
            poc::subscription_probe(
                Path::new(bundle),
                Path::new(worker),
                Some(Path::new(directory)),
            )
        }
        [poc, cmd, directory] if poc == "poc" && cmd == "inference-usage" => {
            ledger::Ledger::open_read_only(Path::new(directory))
                .and_then(|ledger| ledger.show_inference_usage())
        }
        [poc, cmd, directory] if poc == "poc" && cmd == "live-subscription-init" => {
            poc::prepare_live_subscription(Path::new(directory))
        }
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        [poc, mode]
            if poc == "poc"
                && (mode == "contractor-tool-draft" || mode == "contractor-elf-draft") =>
        {
            let probe = if mode == "contractor-elf-draft" {
                area51::contractor_tool_result::ProbeKind::ElfHeader
            } else {
                area51::contractor_tool_result::ProbeKind::Checksum
            };
            director_assignment::contractor::tool_draft(probe)
        }
        [poc, mode, state, approval] if poc == "poc" && mode == "contractor-tool-revoke" => {
            director_assignment::contractor::revoke_tool_recipient(Path::new(state), approval)
        }
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        [poc, mode, state, assignment, catalog]
            if poc == "poc" && mode == "contractor-tool-assignment-preview" =>
        {
            director_assignment::contractor::tool_assignment(
                Path::new(state),
                assignment,
                catalog,
                None,
            )
        }
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        [poc, mode, state, assignment, catalog, review]
            if poc == "poc" && mode == "contractor-tool-assignment-approve" =>
        {
            director_assignment::contractor::tool_assignment(
                Path::new(state),
                assignment,
                catalog,
                Some(Path::new(review)),
            )
        }
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        [poc, mode, args @ ..]
            if poc == "poc"
                && matches!(
                    mode.to_str(),
                    Some(
                        "contractor-tool-preview"
                            | "contractor-tool-approve"
                            | "contractor-tool-run"
                    )
                ) =>
        {
            director_assignment::contractor::tool_recipient(mode, args)
        }
        [poc, cmd, bundle, worker] if poc == "poc" && cmd == "live-subscription-gate" => {
            poc::live_subscription_gate_probe(Path::new(bundle), Path::new(worker))
        }
        [poc, cmd, arguments @ ..] if poc == "poc" && cmd == "live-subscription" => {
            signin::live_subscription(arguments)
        }
        [auth, cmd] if auth == "auth" && cmd == "managed-inference-draft" => {
            director_assignment::inference::draft()
        }
        [auth, cmd, state] if auth == "auth" && cmd == "managed-inference-usage" => {
            director_assignment::inference::usage(Path::new(state))
        }
        [auth, cmd, state, approval] if auth == "auth" && cmd == "repository-inference-revoke" => {
            director_assignment::repository_inference::revoke_recipient(Path::new(state), approval)
        }
        [auth, cmd, arguments @ ..]
            if auth == "auth"
                && matches!(
                    cmd.to_str(),
                    Some(
                        "repository-inference-preview"
                            | "repository-inference-approve"
                            | "repository-inference-run"
                    )
                ) =>
        {
            director_assignment::repository_inference::live(cmd, arguments)
        }
        [auth, cmd, arguments @ ..]
            if auth == "auth"
                && matches!(
                    cmd.to_str(),
                    Some(
                        "repository-budget-list"
                            | "repository-budget-approve"
                            | "repository-budget-deny"
                    )
                ) =>
        {
            director_assignment::repository_inference::budget_command(cmd, arguments)
        }
        [auth, cmd, arguments @ ..]
            if auth == "auth"
                && matches!(
                    cmd.to_str(),
                    Some(
                        "repository-queue-enqueue"
                            | "repository-queue-list"
                            | "repository-queue-cancel"
                            | "repository-queue-resume"
                    )
                ) =>
        {
            director_assignment::repository_inference::queue_command(cmd, arguments)
        }
        [auth, cmd, arguments @ ..]
            if auth == "auth"
                && (cmd == "managed-inference-preview"
                    || cmd == "managed-inference-approve"
                    || cmd == "managed-inference-run") =>
        {
            director_assignment::inference::live(cmd, arguments)
        }
        [auth, cmd, arguments @ ..]
            if auth == "auth"
                && matches!(
                    cmd.to_str(),
                    Some("protected-inference-preview" | "protected-inference-approve")
                ) =>
        {
            director_assignment::inference::protected_recipient(cmd, arguments)
        }
        [poc, cmd, state, assignment] if poc == "poc" && cmd == "managed-inference" => {
            director_assignment::inference::fixture(Path::new(state), assignment)
        }
        [command, state, assignment, output, options @ ..] if command == "infer-local" => {
            let capture_checkpoint = match options {
                [] => Ok(false),
                [option] if option == "--capture-checkpoint" => Ok(true),
                _ => Err(
                    "infer-local accepts only --capture-checkpoint after its output file".into(),
                ),
            };
            capture_checkpoint.and_then(|capture| {
                director_assignment::inference::local(
                    Path::new(state),
                    assignment,
                    Path::new(output),
                    capture,
                )
            })
        }
        [poc, cmd, state, native, contractor]
            if poc == "poc"
                && (cmd == "managed-inference-request-limit"
                    || cmd == "managed-inference-token-limit") =>
        {
            director_assignment::inference::request_limit_fixture(
                Path::new(state),
                native,
                contractor,
                if cmd == "managed-inference-token-limit" {
                    director_assignment::inference::ProgramBudgetKind::TokenAdmission
                } else {
                    director_assignment::inference::ProgramBudgetKind::Requests
                },
            )
        }
        [auth, cmd, arguments @ ..]
            if auth == "auth" && (cmd == "inference-preview" || cmd == "inference-approve") =>
        {
            signin::inference_review(cmd == "inference-approve", arguments)
        }
        [poc, cmd] if poc == "poc" && cmd == "signin" => signin::probe(),
        [poc, cmd] if poc == "poc" && cmd == "model-catalog" => signin::models_probe(),
        [poc, cmd, archive, metadata, evidence]
            if poc == "poc" && cmd == "sign-protected-rehearsal" =>
        {
            package_release::sign_protected_rehearsal(
                Path::new(archive),
                Path::new(metadata),
                Path::new(evidence),
            )
        }
        [poc, cmd, publisher, release] if poc == "poc" && cmd == "protected-native" => release
            .to_str()
            .ok_or_else(|| "invalid publisher release digest".into())
            .and_then(|release| {
                conformance::deployment::rehearsal::run(Path::new(publisher), release)
            }),
        [poc, cmd, state, assignment, replacement]
            if poc == "poc" && cmd == "repository-native" =>
        {
            director_assignment::repository::rehearse(
                Path::new(state),
                assignment,
                Path::new(replacement),
                None,
            )
        }
        [assign, cmd, state, assignment] if assign == "assign" && cmd == "repository-invoke" => {
            director_assignment::repository::invoke(Path::new(state), assignment)
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [assign, cmd, state, assignment, draft, args @ ..]
            if assign == "assign"
                && (cmd == "repository-local-preview" || cmd == "repository-local-run") =>
        {
            director_assignment::repository_local::command(
                cmd,
                Path::new(state),
                assignment,
                Path::new(draft),
                args,
            )
        }
        [assign, cmd, state, execution]
            if assign == "assign" && cmd == "repository-invocation-result" =>
        {
            director_assignment::repository::invocation_result(Path::new(state), execution)
        }
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        [
            poc,
            cmd,
            state,
            assignment,
            catalog_review,
            replacement,
            note,
        ] if poc == "poc" && cmd == "repository-base-cutover" => {
            director_assignment::repository::rehearse_base_cutover(
                Path::new(state),
                assignment,
                catalog_review,
                Path::new(replacement),
                Path::new(note),
            )
        }
        #[cfg(any(
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))]
        [
            poc,
            cmd,
            state,
            assignment,
            target,
            replacement,
            note,
            rest @ ..,
        ] if poc == "poc" && cmd == "repository-model-cutover" && rest.len() <= 1 => {
            director_assignment::repository_inference::cutover_fixture(
                Path::new(state),
                assignment,
                target,
                Path::new(replacement),
                Path::new(note),
                rest.first().map(|arg| arg.as_os_str()),
            )
        }
        [poc, cmd, state, assignment, replacement, flag, child]
            if poc == "poc" && cmd == "repository-native" && flag == "--child" =>
        {
            director_assignment::repository::rehearse(
                Path::new(state),
                assignment,
                Path::new(replacement),
                Some(child),
            )
        }
        [poc, cmd, state, assignment, offer] if poc == "poc" && cmd == "repository-patch" => {
            director_assignment::repository::rehearse_patch(
                Path::new(state),
                assignment,
                Path::new(offer),
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [poc, cmd, state, assignment, replacement]
            if poc == "poc" && cmd == "repository-opaque-inference" =>
        {
            director_assignment::repository_inference::opaque_fixture(
                Path::new(state),
                assignment,
                Some(Path::new(replacement)),
                None,
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [poc, cmd, state, assignment]
            if poc == "poc"
                && (cmd == "repository-observe-opaque" || cmd == "repository-observe-table") =>
        {
            director_assignment::repository_inference::opaque_fixture(
                Path::new(state),
                assignment,
                None,
                None,
            )
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [poc, cmd, state, assignment, ceiling]
            if poc == "poc" && cmd == "repository-observe-reviewed-text" =>
        {
            (|| {
                let limit = ceiling
                    .to_str()
                    .ok_or("expected an explicit fixture byte ceiling")?
                    .parse()?;
                director_assignment::repository_inference::opaque_fixture(
                    Path::new(state),
                    assignment,
                    None,
                    Some(limit),
                )
            })()
        }
        [poc, cmd, state, assignment, rest @ ..]
            if poc == "poc"
                && (cmd == "repository-implement-spec" || cmd == "repository-implement-table")
                && (rest.is_empty() || rest.len() == 1 && rest[0] == "--mismatch") =>
        {
            director_assignment::repository_inference::implementation_fixture(
                Path::new(state),
                assignment,
                !rest.is_empty(),
            )
        }
        [poc, cmd, state, assignment, fixture]
            if poc == "poc" && cmd == "repository-patch-inference" =>
        {
            director_assignment::repository_inference::patch_fixture(
                Path::new(state),
                assignment,
                Path::new(fixture),
            )
        }
        [poc, cmd, state, fixture] if poc == "poc" && cmd == "repository-queue-fixture" => {
            director_assignment::repository_inference::queue_fixture::qualify(
                Path::new(state),
                Path::new(fixture),
            )
        }
        [poc, cmd] if poc == "poc" && cmd == "oidc-discovery" => signin::public_discovery(),
        [poc, cmd] if poc == "poc" && cmd == "credential-store" => signin::credential_probe(),
        [poc, cmd] if poc == "poc" && cmd == "enrollment" => signin::enrollment_probe(),
        [poc, cmd] if poc == "poc" && cmd == "refresh" => signin::refresh_probe(),
        [poc, cmd] if poc == "poc" && cmd == "signout" => signin::signout_probe(),
        [poc, cmd, bundle, worker, binary, loader]
            if poc == "poc"
                && (cmd == "claude-preflight"
                    || cmd == "claude-read-scope"
                    || cmd == "claude-no-tools"
                    || cmd == "claude-proxy-preflight"
                    || cmd == "claude-credential-read-denial") =>
        {
            let probe = if cmd == "claude-read-scope" {
                poc::ClaudeProbe::ReadScope
            } else if cmd == "claude-credential-read-denial" {
                poc::ClaudeProbe::ManagedReadDenial
            } else if cmd == "claude-no-tools" {
                poc::ClaudeProbe::NoTools
            } else if cmd == "claude-proxy-preflight" {
                poc::ClaudeProbe::HttpsProxy
            } else {
                poc::ClaudeProbe::Preflight
            };
            poc::claude_preflight(
                Path::new(bundle),
                Path::new(worker),
                krun::ClaudePreflightFiles {
                    binary: Path::new(binary),
                    loader: Path::new(loader),
                    credential_read_denial: cmd == "claude-credential-read-denial",
                },
                probe,
            )
        }
        [poc, cmd, bundle, worker] if poc == "poc" && cmd == "guest-principal" => {
            poc::guest_principal_probe(Path::new(bundle), Path::new(worker))
        }
        [poc, cmd, bundle, worker] if poc == "poc" && cmd == "codex-contractor" => {
            poc::codex_contractor_probe(Path::new(bundle), Path::new(worker))
        }
        [command, arguments @ ..] if command == "contractor" => contractor_cli::run(arguments),
        [poc, mode, state, assignment]
            if poc == "poc" && mode == "managed-contractor-responses" =>
        {
            director_assignment::contractor::inference_fixture(Path::new(state), assignment)
        }
        [poc, mode, state, assignment] if poc == "poc" && mode == "managed-contractor-crossed" => {
            director_assignment::contractor::run(
                Path::new(state),
                assignment,
                poc::managed_contractor::Scenario::CrossedFileFixture,
            )
        }
        [poc, mode, state, assignment]
            if poc == "poc" && mode == "managed-contractor-crossed-assembly" =>
        {
            director_assignment::contractor::run(
                Path::new(state),
                assignment,
                poc::managed_contractor::Scenario::CrossedFileAssemblyOverlapFixture,
            )
        }
        [poc, mode, state, assignment, gate]
            if poc == "poc" && mode == "managed-contractor-gated" =>
        {
            director_assignment::contractor::run(
                Path::new(state),
                assignment,
                poc::managed_contractor::Scenario::StopFixture(Path::new(gate)),
            )
        }
        [poc, cmd] if poc == "poc" && cmd == "contractor-artifact-preview" => {
            poc::contractor_artifact_preview()
        }
        [poc, cmd, directory, reviewed] if poc == "poc" && cmd == "contractor-artifact-approve" => {
            poc::contractor_artifact_approve(Path::new(directory), Path::new(reviewed))
        }
        [poc, cmd, directory, bundle, worker] if poc == "poc" && cmd == "contractor-artifact" => {
            poc::contractor_artifact_probe(
                Path::new(directory),
                Path::new(bundle),
                Path::new(worker),
            )
        }
        [auth, cmd, directory, profile, extra @ ..]
            if auth == "auth"
                && cmd == "signout"
                && (extra.is_empty() || matches!(extra, [mode] if mode == "--local-only")) =>
        {
            profile
                .to_str()
                .ok_or_else(|| "profile name is not UTF-8".into())
                .and_then(|name| {
                    signin::director_signout(Path::new(directory), name, !extra.is_empty())
                })
        }
        [auth, cmd, state, directory, profile] if auth == "auth" && cmd == "browse" => profile
            .to_str()
            .ok_or_else(|| "profile name is not UTF-8".into())
            .and_then(|name| {
                director_web::browse_account_status(Path::new(state), Path::new(directory), name)
            }),
        [auth, cmd, directory, profile]
            if auth == "auth" && (cmd == "status" || cmd == "refresh") =>
        {
            profile
                .to_str()
                .ok_or_else(|| "profile name is not UTF-8".into())
                .and_then(|name| {
                    signin::director_session(Path::new(directory), name, cmd == "refresh")
                })
        }
        [auth, cmd, directory, profile] if auth == "auth" && cmd == "models" => profile
            .to_str()
            .ok_or_else(|| "profile name is not UTF-8".into())
            .and_then(|name| signin::director_models(Path::new(directory), name)),
        [auth, cmd, directory, profile] if auth == "auth" && cmd == "registration" => profile
            .to_str()
            .ok_or_else(|| "profile name is not UTF-8".into())
            .and_then(|name| signin::director_registration(Path::new(directory), name)),
        [auth, cmd, directory, profile]
            if auth == "auth" && (cmd == "enroll" || cmd == "reauthorize") =>
        {
            profile
                .to_str()
                .ok_or_else(|| "profile name is not UTF-8".into())
                .and_then(|name| signin::enroll(Path::new(directory), name, cmd == "reauthorize"))
        }
        [poc, cmd] if poc == "poc" && cmd == "preview" => poc::preview(),
        [poc, cmd] if poc == "poc" && cmd == "release-preview" => poc::release_preview(false),
        [poc, cmd, kind] if poc == "poc" && cmd == "release-preview" && kind == "severity" => {
            poc::release_preview(true)
        }
        [poc, cmd, directory, reviewed] if poc == "poc" && cmd == "release-approve" => {
            poc::release_approve(Path::new(directory), Path::new(reviewed), false)
        }
        [poc, cmd, directory, reviewed, kind]
            if poc == "poc" && cmd == "release-approve" && kind == "severity" =>
        {
            poc::release_approve(Path::new(directory), Path::new(reviewed), true)
        }
        [poc, cmd, directory, bundle, worker] if poc == "poc" && cmd == "exposure-probe" => {
            poc::exposure_probe(Path::new(directory), Path::new(bundle), Path::new(worker))
        }
        [poc, cmd, directory] if poc == "poc" && cmd == "releases" => {
            ledger::Ledger::open_read_only(Path::new(directory))
                .and_then(|ledger| ledger.show_releases())
        }
        [command, mode, state] if command == "archive" && mode == "browse" => {
            director_web::browse(Path::new(state), None)
        }
        [command, mode, state, ledger] if command == "archive" && mode == "browse" => {
            director_web::browse(Path::new(state), Some(Path::new(ledger)))
        }
        [command, mode, state, draft] if command == "archive" && mode == "publish" => {
            director_assignment::publish_archive(Path::new(state), Path::new(draft))
        }
        [command, mode, state, proposal] if command == "archive" && mode == "review" => {
            director_assignment::review_archive_proposal(Path::new(state), proposal, None)
        }
        [command, mode, state, proposal, reviewed] if command == "archive" && mode == "accept" => {
            director_assignment::review_archive_proposal(
                Path::new(state),
                proposal,
                Some(Path::new(reviewed)),
            )
        }
        [poc, cmd, state] if poc == "poc" && cmd == "archive-browser" => {
            director_web::synthetic_probe(Path::new(state))
        }
        [command, mode, state, execution] if command == "archive" && mode == "disclosures" => {
            director_assignment::archive_disclosures(Path::new(state), execution)
        }
        [poc, cmd, directory] if poc == "poc" && cmd == "archive" => {
            ledger::Ledger::open_read_only(Path::new(directory))
                .and_then(|ledger| ledger.show_archive())
        }
        [poc, cmd, directory] if poc == "poc" && cmd == "archive-disclosures" => {
            ledger::Ledger::open_read_only(Path::new(directory))
                .and_then(|ledger| ledger.show_archive_disclosures())
        }
        [poc, cmd, directory, proposal] if poc == "poc" && cmd == "archive-review" => (|| {
            let proposal = proposal
                .to_str()
                .ok_or("invalid Archive proposal ID")?
                .parse()?;
            let ledger = ledger::Ledger::open_read_only(Path::new(directory))?;
            print!("{}", ledger.archive_proposal_preview(proposal)?);
            Ok(())
        })(),
        [poc, cmd, directory, proposal, reviewed] if poc == "poc" && cmd == "archive-accept" => {
            (|| {
                use std::io::Read;
                let proposal = proposal
                    .to_str()
                    .ok_or("invalid Archive proposal ID")?
                    .parse()?;
                let mut review = Vec::new();
                std::fs::File::open(reviewed)?
                    .take(32769)
                    .read_to_end(&mut review)?;
                let mut ledger = ledger::Ledger::open_for_launch(Path::new(directory))?;
                let revision = ledger.accept_archive_proposal(proposal, &review)?;
                println!("Accepted Archive proposal {proposal} as revision {revision}.");
                Ok(())
            })()
        }
        [poc, cmd, directory, reviewed] if poc == "poc" && cmd == "approve" => {
            poc::approve(Path::new(directory), Path::new(reviewed))
        }
        [poc, cmd, bundle, worker] if poc == "poc" && cmd == "run" => {
            poc::run(Path::new(bundle), Path::new(worker), None)
        }
        [poc, cmd, bundle, worker, flag, directory]
            if poc == "poc" && cmd == "run" && flag == "--ledger" =>
        {
            poc::run(
                Path::new(bundle),
                Path::new(worker),
                Some(Path::new(directory)),
            )
        }
        [poc, cmd, directory] if poc == "poc" && cmd == "disclosures" => {
            ledger::show(Path::new(directory))
        }
        [poc, cmd, directory] if poc == "poc" && cmd == "artifacts" => {
            ledger::show_artifacts(Path::new(directory))
        }
        [poc, cmd, directory] if poc == "poc" && cmd == "organization" => {
            ledger::show_organization(Path::new(directory))
        }
        [poc, cmd, directory] if poc == "poc" && cmd == "assemblies" => {
            ledger::Ledger::open_read_only(Path::new(directory))
                .and_then(|ledger| ledger.show_assembly_runs())
        }
        [poc, cmd, directory, bundle, worker] if poc == "poc" && cmd == "checkpoint-capture" => {
            poc::checkpoint_capture(Path::new(directory), Path::new(bundle), Path::new(worker))
        }
        [poc, cmd, directory, source] if poc == "poc" && cmd == "checkpoint-preview" => (|| {
            poc::checkpoint_preview(
                Path::new(directory),
                source.to_str().ok_or("invalid checkpoint ID")?.parse()?,
            )
        })(
        ),
        [poc, cmd, directory, source, reviewed] if poc == "poc" && cmd == "checkpoint-approve" => {
            (|| {
                poc::checkpoint_approve(
                    Path::new(directory),
                    source.to_str().ok_or("invalid checkpoint ID")?.parse()?,
                    Path::new(reviewed),
                )
            })()
        }
        [poc, cmd, directory, bundle, worker, source]
            if poc == "poc" && cmd == "checkpoint-resume" =>
        {
            (|| {
                poc::checkpoint_resume(
                    Path::new(directory),
                    Path::new(bundle),
                    Path::new(worker),
                    source.to_str().ok_or("invalid checkpoint ID")?.parse()?,
                )
            })()
        }
        [poc, cmd, directory] if poc == "poc" && cmd == "checkpoints" => {
            ledger::Ledger::open_read_only(Path::new(directory))
                .and_then(|ledger| ledger.show_checkpoints())
        }
        [poc, cmd, directory, ids @ ..] if poc == "poc" && cmd == "assembly-preview" => {
            poc::assembly_preview(Path::new(directory), ids)
        }
        [poc, cmd, directory, reviewed, ids @ ..] if poc == "poc" && cmd == "assembly-approve" => {
            poc::assembly_approve(Path::new(directory), Path::new(reviewed), ids)
        }
        [poc, cmd, directory, bundle, worker, ids @ ..]
            if poc == "poc" && cmd == "assembly-stage" =>
        {
            poc::assembly_stage(
                Path::new(directory),
                Path::new(bundle),
                Path::new(worker),
                ids,
            )
        }
        [poc, cmd, directory, selections @ ..]
            if poc == "poc" && cmd == "assembly-crash" && selections.len() == 3 =>
        {
            poc::observe_assembly_crash(Path::new(directory), selections)
        }
        [cmd, root, directory, selections @ ..]
            if cmd == "__poc-crash-assembly" && selections.len() == 3 =>
        {
            director_assembly::integrate(
                Path::new(directory),
                selections,
                director_assembly::Action::CrashBeforeStaging(Path::new(root)),
            )
        }
        [poc, cmd, bundle, worker] if poc == "poc" && cmd == "crash" => {
            poc::test_director_crash(Path::new(bundle), Path::new(worker))
        }
        [cmd, bundle, worker, root, state @ ..]
            if cmd == "__poc-crash-director" && state.len() <= 2 =>
        {
            poc::crash_fixture_director(
                Path::new(bundle),
                Path::new(worker),
                Path::new(root),
                state.first().map(Path::new),
                state.get(1).map(|name| name.as_os_str()),
            )
        }
        [cmd] if cmd == "__process-canary" => confinement::run_process_canary(),
        [
            helper,
            cmd,
            lease,
            generation,
            library,
            socket,
            worker,
            endpoints,
            abstract_name,
            process_canary,
            shared_memory_canary,
            system_v_canary,
            credential_args @ ..,
        ] if helper == "__helper" && cmd == "vm-managed" => (|| {
            let fd = lease
                .to_str()
                .ok_or("invalid worker lease descriptor")?
                .parse()?;
            confinement::run_managed_helper(
                fd,
                package_release::GenerationDescriptor::parse(generation)?,
                Path::new(library),
                Path::new(socket),
                Path::new(worker),
                [
                    endpoints,
                    abstract_name,
                    process_canary,
                    shared_memory_canary,
                    system_v_canary,
                ],
                credential_args,
            )
        })(),
        [helper, cmd, canary, library, socket, worker]
            if helper == "__helper"
                && (cmd == "vm-confined"
                    || (cfg!(target_os = "macos") && cmd == "vm-app-sandbox")) =>
        {
            confinement::run_helper(
                Path::new(library),
                Path::new(socket),
                Path::new(worker),
                Path::new(canary),
                cmd == "vm-app-sandbox",
            )
        }
        [helper, cmd, library, canary] if helper == "__helper" && cmd == "check" => (|| {
            let fd = canary
                .to_str()
                .ok_or("invalid descriptor for runtime preflight")?
                .parse()?;
            host::verify_fd_cleanup(fd)?;
            krun::run(Path::new(library), None, None, krun::GuestFiles::EMPTY)
        })(),
        [helper, cmd, library, socket, worker, compiler @ ..]
            if helper == "__helper" && cmd == "vm" && compiler.len() <= 1 =>
        {
            (|| {
                host::close_inherited_fds()?;
                host::probe()?;
                krun::run(
                    Path::new(library),
                    Some(Path::new(socket)),
                    Some(Path::new(worker)),
                    krun::GuestFiles {
                        compiler: compiler.first().map(Path::new),
                        ..krun::GuestFiles::EMPTY
                    },
                )
            })()
        }
        [helper, cmd, library, socket, worker, binary, loader]
            if helper == "__helper"
                && (cmd == "vm-claude-preflight" || cmd == "vm-claude-credential-read-denial") =>
        {
            (|| {
                host::close_inherited_fds()?;
                host::probe()?;
                krun::run(
                    Path::new(library),
                    Some(Path::new(socket)),
                    Some(Path::new(worker)),
                    krun::GuestFiles {
                        claude_preflight: Some(krun::ClaudePreflightFiles {
                            binary: Path::new(binary),
                            loader: Path::new(loader),
                            credential_read_denial: cmd == "vm-claude-credential-read-denial",
                        }),
                        ..krun::GuestFiles::EMPTY
                    },
                )
            })()
        }
        [helper, cmd, library, socket, worker, codex]
            if helper == "__helper" && cmd == "vm-codex" =>
        {
            (|| {
                host::close_inherited_fds()?;
                host::probe()?;
                krun::run(
                    Path::new(library),
                    Some(Path::new(socket)),
                    Some(Path::new(worker)),
                    krun::GuestFiles {
                        codex: Some(Path::new(codex)),
                        ..krun::GuestFiles::EMPTY
                    },
                )
            })()
        }
        _ => Err("invalid command; run area51 --help".into()),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("area51: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos")))]
fn main() -> std::process::ExitCode {
    eprintln!("AREA51 host commands require Linux GNU or macOS.");
    std::process::ExitCode::FAILURE
}

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
