//! Read-only discovery for an explicitly selected Director subscription profile.

use std::{
    collections::HashSet,
    io::{self, Write},
    path::Path,
};

use serde::Deserialize;
use ureq::tls::RootCerts;

use super::{oidc, tls_fixture, with_director_inference, with_profile_inference};
use crate::{
    Result,
    responses::{SubscriptionCredential, valid_model_slug},
};

const ENDPOINT: &str = "https://api.openai.com/v1/models";
const MAX_CATALOG_BYTES: u64 = 2 * 1024 * 1024;
const MAX_MODELS: usize = 512;
const MAX_DISPLAY_NAME_BYTES: usize = 256;

#[derive(Deserialize)]
struct Catalog {
    models: Vec<Model>,
}

#[derive(Deserialize)]
struct Model {
    visibility: Option<String>,
    slug: Option<String>,
    display_name: Option<String>,
}

pub(crate) fn director(directory: &Path, profile: &str) -> Result<()> {
    with_director_inference(directory, profile, |_, load| {
        let agent = oidc::https_agent(RootCerts::WebPki);
        write_catalog(&agent, ENDPOINT, load()?, &mut io::stdout().lock())
    })
}

fn write_catalog(
    agent: &ureq::Agent,
    endpoint: &str,
    credential: SubscriptionCredential,
    output: &mut impl Write,
) -> Result<()> {
    let mut reply = agent
        .get(endpoint)
        .header("Accept", "application/json")
        .header("Authorization", credential.authorization_header()?)
        .call()
        .map_err(|_| "OpenAI model catalog transport failed")?;
    if reply.status() != 200 {
        return Err(format!(
            "OpenAI model catalog returned HTTP {}",
            reply.status().as_u16()
        )
        .into());
    }
    let bytes = reply
        .body_mut()
        .with_config()
        .limit(MAX_CATALOG_BYTES)
        .read_to_vec()
        .map_err(|_| "could not read bounded OpenAI model catalog")?;
    let rendered = render_catalog(&bytes)?;
    output.write_all(rendered.as_bytes())?;
    Ok(())
}

fn render_catalog(bytes: &[u8]) -> Result<String> {
    use std::fmt::Write as _;

    let catalog: Catalog =
        serde_json::from_slice(bytes).map_err(|_| "invalid OpenAI model catalog")?;
    if catalog.models.len() > MAX_MODELS {
        return Err("OpenAI model catalog exceeds its entry limit".into());
    }
    let mut rendered = String::new();
    let mut seen = HashSet::new();
    for model in &catalog.models {
        if model.visibility.as_deref() != Some("list") {
            continue;
        }
        let slug = model
            .slug
            .as_deref()
            .filter(|value| valid_model_slug(value))
            .ok_or("invalid listed OpenAI model slug")?;
        let name = model
            .display_name
            .as_deref()
            .filter(|value| !value.trim().is_empty() && value.len() <= MAX_DISPLAY_NAME_BYTES)
            .ok_or("invalid listed OpenAI model display name")?;
        if !seen.insert(slug) {
            return Err("duplicate listed OpenAI model slug".into());
        }
        writeln!(rendered, "{slug}\t{name:?}")?;
    }
    Ok(rendered)
}

pub(crate) fn probe() -> Result<()> {
    use super::{
        FIXTURE_CLIENT, credentials, enrollment, enrollment_fixture_for_client,
        enrollment_fixture_with_scope, session,
    };
    use zeroize::Zeroizing;

    const SECOND_CLIENT: &str = "oaiapp_synthetic_other_workspace";
    const SHARED_SUBJECT: &str = "synthetic-model-user-shared";
    const DISABLED_CLIENT: &str = "oaiapp_synthetic_plan_disabled";
    credentials::with_fixture(|open| {
        let directory = tempfile::Builder::new()
            .permissions(enrollment::private_permissions())
            .tempdir()?;
        let profiles = enrollment::Profiles::open(directory.path())?;
        let store = open()?;
        for (name, client, bearer) in [
            ("first", FIXTURE_CLIENT, "synthetic-model-bearer-a"),
            ("second", SECOND_CLIENT, "synthetic-model-bearer-b"),
            (
                "expired",
                "oaiapp_synthetic_expired_workspace",
                "synthetic-model-bearer-expired",
            ),
        ] {
            enrollment::enroll(&profiles, &store, name, false, |attempt, host| {
                let mut record =
                    enrollment_fixture_for_client(attempt, host, SHARED_SUBJECT, client, None)?;
                record.tokens.access_token = Zeroizing::new(bearer.to_owned());
                if name == "expired" {
                    record.received_at = 0;
                }
                Ok(record)
            })?;
        }
        let first = profiles
            .account("first")?
            .ok_or("missing first fixture profile")?;
        let second = profiles
            .account("second")?
            .ok_or("missing second fixture profile")?;
        if first.subject != second.subject || first.locator()? == second.locator()? {
            return Err("same-subject registrations did not retain separate credentials".into());
        }
        let crossed = enrollment::enroll(&profiles, &store, "first", true, |attempt, host| {
            enrollment_fixture_for_client(
                attempt,
                host,
                SHARED_SUBJECT,
                FIXTURE_CLIENT,
                Some(SECOND_CLIENT),
            )
        });
        if !crossed.is_err_and(|error| {
            error.to_string() == "OAuth client ID does not match its registration"
        }) || profiles.account("first")?.as_ref() != Some(&first)
            || profiles.account("second")?.as_ref() != Some(&second)
        {
            return Err("crossed reauthorization changed a same-subject profile".into());
        }
        enrollment::enroll(
            &profiles,
            &store,
            "plan-disabled",
            false,
            |attempt, host| {
                if attempt.request_plan_consent {
                    return Err("initial enrollment explicitly forced consent".into());
                }
                enrollment_fixture_with_scope(
                    attempt,
                    host,
                    SHARED_SUBJECT,
                    DISABLED_CLIENT,
                    None,
                    "openid profile email offline_access",
                )
            },
        )?;
        let disabled = profiles
            .account("plan-disabled")?
            .ok_or("verified plan-disabled registration was not retained")?;
        let saved = open()?
            .load(&disabled)?
            .ok_or("verified plan-disabled identity missing")?;
        if session::status_projection(
            "plan-disabled",
            Some(&saved),
            jsonwebtoken::get_current_timestamp(),
        ) != "Director profile plan-disabled: ChatGPT plan use disabled. Reauthorize to enable it."
        {
            return Err("saved plan-disabled registration did not report disabled status".into());
        }

        let mut request = 0;
        let (endpoint, agent, handle) = tls_fixture::start_models(5, move |authorization| {
            request += 1;
            match (request, authorization) {
                (1, "Bearer synthetic-model-bearer-a") => Ok(tls_fixture::Reply::json(
                    br#"{"models":[{"visibility":"list","slug":"model-z","display_name":"First model"},{"visibility":"hidden","slug":"hidden-canary"},{"visibility":"list","slug":"model-a","display_name":"Second\nline\u001b\u202e"}]}"#.to_vec(),
                )),
                (2, "Bearer synthetic-model-bearer-b") => Ok(tls_fixture::Reply::json(
                    br#"{"models":[{"visibility":"list","slug":"only-b","display_name":"Other account"}]}"#.to_vec(),
                )),
                (3, "Bearer synthetic-model-bearer-b") => Ok(tls_fixture::Reply::forbidden(
                    br#"{"error":{"code":"subscription_sharing_user_not_eligible"}}"#.to_vec(),
                )),
                (4, "Bearer synthetic-model-bearer-a") => Ok(tls_fixture::Reply::unavailable()),
                (5, "Bearer synthetic-access") => Ok(tls_fixture::Reply::json(
                    br#"{"models":[{"visibility":"list","slug":"reconsented","display_name":"Enabled plan"}]}"#.to_vec(),
                )),
                _ => Err("synthetic model catalog credential or request order differed".into()),
            }
        })?;
        let fetch = |name: &str, out: &mut Vec<u8>| {
            with_profile_inference(&profiles, name, open, |_, load| {
                write_catalog(&agent, &endpoint, load()?, out)
            })
        };
        let mut out = Vec::new();
        for profile in ["missing", "expired"] {
            if fetch(profile, &mut out).is_ok() || !out.is_empty() {
                return Err("unavailable catalog profile produced output".into());
            }
        }
        if !fetch("plan-disabled", &mut out).is_err_and(|error| {
            error.to_string() == "ChatGPT plan use is disabled for the selected Director profile"
        }) || !out.is_empty()
        {
            return Err("plan-disabled catalog fixture was not denied locally".into());
        }
        fetch("first", &mut out)?;
        if out != b"model-z\t\"First model\"\nmodel-a\t\"Second\\nline\\u{1b}\\u{202e}\"\n" {
            return Err("synthetic catalog ordering, filtering or display safety failed".into());
        }
        out.clear();
        fetch("second", &mut out)?;
        if out != b"only-b\t\"Other account\"\n" {
            return Err("synthetic catalog switched account or retained old results".into());
        }
        out.clear();
        let denied = fetch("second", &mut out);
        if !out.is_empty()
            || !denied
                .is_err_and(|error| error.to_string() == "OpenAI model catalog returned HTTP 403")
        {
            return Err("synthetic workspace policy denial did not remain scoped".into());
        }
        let failure = fetch("first", &mut out);
        if !out.is_empty()
            || !failure
                .is_err_and(|error| error.to_string() == "OpenAI model catalog returned HTTP 503")
        {
            return Err("synthetic catalog failure did not remain scoped".into());
        }
        enrollment::enroll(&profiles, &store, "plan-disabled", true, |attempt, host| {
            if !attempt.request_plan_consent {
                return Err("explicit reauthorization did not request plan consent".into());
            }
            enrollment_fixture_for_client(attempt, host, SHARED_SUBJECT, DISABLED_CLIENT, None)
        })?;
        if profiles.account("plan-disabled")?.as_ref() != Some(&disabled) {
            return Err("explicit plan consent changed the registration".into());
        }
        fetch("plan-disabled", &mut out)?;
        if out != b"reconsented\t\"Enabled plan\"\n" {
            return Err("same-client plan consent did not enable the selected catalog".into());
        }
        handle
            .join()
            .map_err(|_| "synthetic model catalog server panicked")??;
        println!(
            "Plan consent isolation passed: retained sign-in, denied catalog without plan permission, and enabled the same registration after explicit reauthorization."
        );
        println!(
            "Model catalog passed same-subject workspace registration, crossed reauthorization and policy denial checks."
        );
        println!(
            "Model catalog passed selected profile, safe display, provider failure and no fallback checks."
        );
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejected_catalogs_do_not_render_partial_choices() {
        for bytes in [
            br#"{"data":[]}"#.to_vec(),
            json!({"models": vec![json!({}); MAX_MODELS + 1]}).to_string().into_bytes(),
            json!({"models": [
                {"visibility":"list", "slug":"same", "display_name":"First"},
                {"visibility":"list", "slug":"same", "display_name":"Second"},
            ]}).to_string().into_bytes(),
            json!({"models": [{"visibility":"list", "slug":"valid", "display_name":"x".repeat(MAX_DISPLAY_NAME_BYTES + 1)}]}).to_string().into_bytes(),
        ] {
            assert!(render_catalog(&bytes).is_err());
        }
    }
}
