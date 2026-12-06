//! Persist a route choice separately from chat records and reusable credentials.

use std::{
    fs::{self, File, Permissions},
    io::{self, Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
};

use serde::{Deserialize, Serialize};

use super::{assistant::Assistant, local_sessions::Session, open_record, with_verified_state};
use crate::Result;

const RECORD: &str = "assistant-preference.json";
const MAX_BYTES: u64 = 2048;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Preference {
    schema: u8,
    director: [u8; 16],
    selection: String,
    binding: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    help_disabled: bool,
}

impl Preference {
    fn read(path: &Path, director: [u8; 16]) -> Result<Option<Self>> {
        let Some(file) = open_record(&path.join(RECORD))? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err("The saved assistant preference is too large.".into());
        }
        let record: Preference = serde_json::from_slice(&bytes)
            .map_err(|_| "The saved assistant preference is invalid.")?;
        check_director(director, record.director)?;
        if record.schema != 1
            || record.selection.is_empty()
            || record.selection.len() > 256
            || record.selection.contains(['\n', '\r'])
        {
            return Err("The saved assistant preference is invalid.".into());
        }
        Ok(Some(record))
    }

    fn write(&self, path: &Path) -> Result<()> {
        let mut staging = tempfile::NamedTempFile::new_in(path)?;
        staging
            .as_file()
            .set_permissions(Permissions::from_mode(0o600))?;
        serde_json::to_writer(&mut staging, self)?;
        staging.write_all(b"\n")?;
        staging.as_file().sync_all()?;
        staging.persist(path.join(RECORD))?;
        File::open(path)?.sync_all()?;
        Ok(())
    }
}

pub(super) fn restore(state: &Path, director: [u8; 16]) -> Result<Option<Assistant>> {
    let record = with_verified_state(state, false, |path, current| {
        check_director(director, current)?;
        Preference::read(path, director)
    })?;
    let Some(record) = record else {
        return Ok(None);
    };
    let mut assistant = Assistant::default();
    if let Some(name) = record.selection.strip_prefix("use ") {
        if record.binding.is_none() {
            return Err("The saved CLI account could not be verified.".into());
        }
        assistant.use_local(Session::restore(name)?, &mut io::sink())?;
    } else {
        assistant.configure(&record.selection, &mut io::sink())?;
    }
    if !assistant.is_enabled() || assistant.preference_binding() != record.binding {
        return Err("The saved assistant credential or CLI account changed.".into());
    }
    if record.help_disabled {
        assistant.set_help_tools(false, &mut io::sink())?;
    }
    Ok(Some(assistant))
}

// Returns false for a CLI that cannot confirm a stable account identity.
pub(super) fn remember(
    state: &Path,
    director: [u8; 16],
    selection: &str,
    assistant: &Assistant,
) -> Result<bool> {
    let binding = assistant.preference_binding();
    if selection.starts_with("use ") && binding.is_none() {
        forget(state, director)?;
        return Ok(false);
    }
    with_verified_state(state, true, |path, current| {
        check_director(director, current)?;
        let preference = Preference {
            schema: 1,
            director,
            selection: selection.into(),
            binding,
            help_disabled: false,
        };
        preference.write(path)?;
        Ok(true)
    })
}

pub(super) fn remember_help(
    state: &Path,
    director: [u8; 16],
    assistant: &Assistant,
    enabled: bool,
) -> Result<bool> {
    with_verified_state(state, true, |path, current| {
        check_director(director, current)?;
        let Some(mut preference) = Preference::read(path, director)? else {
            return Ok(false);
        };
        if !assistant.matches_local_selection(&preference.selection) {
            return Ok(false);
        }
        preference.help_disabled = !enabled;
        preference.write(path)?;
        Ok(true)
    })
}

pub(super) fn forget(state: &Path, director: [u8; 16]) -> Result<()> {
    with_verified_state(state, true, |path, current| {
        check_director(director, current)?;
        match fs::remove_file(path.join(RECORD)) {
            Ok(()) => File::open(path)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    })
}

fn check_director(expected: [u8; 16], current: [u8; 16]) -> Result<()> {
    if expected != current {
        return Err("Director identity changed. Reopen the console.".into());
    }
    Ok(())
}
