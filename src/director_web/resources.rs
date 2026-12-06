use super::*;

impl Browser {
    pub(super) fn stage_program_resources(
        &mut self,
        state: &Path,
        identity: [u8; 16],
        program: &str,
    ) -> Result<()> {
        director::with_verified_state(state, false, |path, current| {
            if current != identity {
                return Err("Director identity changed. Reopen the Program browser.".into());
            }
            if !Ledger::director_catalog_exists(path)? {
                return Err("synthetic Program does not exist".into());
            }
            // An unconfigured limit is valid; the lookup fails for a missing Program.
            Ledger::open_read_only(path)?.program_worker_limit(program)?;
            Ok(())
        })?;
        self.resource_program = Some(program.to_owned());
        Ok(())
    }

    pub(super) fn program_resources(&self, source: &ArchiveSource<'_>) -> Reply {
        let (ArchiveSource::Managed { state, identity }, Some(program)) =
            (source, &self.resource_program)
        else {
            return archive_denied();
        };
        director::with_verified_state(state, false, |path, current| {
            if &current != identity {
                return Ok(archive_denied());
            }
            let mut resources = Vec::new();
            if director::write_program_resources_locked(path, current, program, &mut resources)
                .is_err()
            {
                return Ok(Reply::error(
                    "404 Not Found",
                    "Program resources unavailable",
                ));
            }
            let rendered = escape(std::str::from_utf8(&resources)?);
            Ok(Reply::page(
                "Program resources",
                &format!(
                    "<nav><a href=\"{}checkpoint\">Review a checkpoint</a></nav><h1>Program resources</h1><pre id=\"program-resources\">{rendered}</pre>",
                    self.path,
                ),
            ))
        })
        .unwrap_or_else(|_| archive_denied())
    }
}

#[cfg(test)]
#[test]
fn program_resources_view_requires_staging_and_current_director() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let state = temporary.path().join("state");
    director::report(Some(&state), true)?;
    let ledger = Ledger::create_or_open(&state)?;
    ledger.create_program("Selected")?;
    ledger.create_program("Unrelated")?;
    ledger.set_program_memory_limit("Selected", 768)?;
    ledger.set_program_memory_limit("Unrelated", 1536)?;
    drop(ledger);

    let identity = director::with_verified_state(&state, false, |_, identity| Ok(identity))?;
    let database = state.join("disclosures.sqlite3");
    let before = std::fs::read(&database)?;
    let source = ArchiveSource::Managed {
        state: &state,
        identity,
    };
    let mut browser = Browser::new(SESSION_TIME)?;
    assert_eq!(browser.program_resources(&source).status, "403 Forbidden");
    browser.stage_program_resources(&state, identity, "Selected")?;
    let reply = browser.program_resources(&source);
    assert_eq!(reply.status, "200 OK");
    assert!(reply.body.contains("Program Selected\n"));
    assert!(
        reply
            .body
            .contains("Configured guest RAM reserved 0 MiB | limit 768 MiB")
    );
    assert!(!reply.body.contains("Unrelated") && !reply.body.contains("1536"));
    assert!(!reply.accepts_form);

    let mut replaced = identity;
    replaced[0] ^= 1;
    let stale = ArchiveSource::Managed {
        state: &state,
        identity: replaced,
    };
    assert_eq!(browser.program_resources(&stale).status, "403 Forbidden");
    assert_eq!(std::fs::read(database)?, before);
    assert!(!state.join("worker-runs").exists());
    Ok(())
}

#[cfg(test)]
#[test]
fn program_browser_cannot_stage_a_missing_program_for_later_creation() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let state = temporary.path().join("state");
    director::report(Some(&state), true)?;
    let identity = director::with_verified_state(&state, false, |_, identity| Ok(identity))?;
    let source = ArchiveSource::Managed {
        state: &state,
        identity,
    };

    let mut attempted = Browser::new(SESSION_TIME)?;
    let missing_catalog = attempted
        .stage_program_resources(&state, identity, "Later")
        .unwrap_err();
    assert_eq!(
        missing_catalog.to_string(),
        "synthetic Program does not exist"
    );
    assert!(!Ledger::director_catalog_exists(&state)?);

    let ledger = Ledger::create_or_open(&state)?;
    ledger.create_program("Unrelated")?;
    let denied = attempted
        .stage_program_resources(&state, identity, "Later")
        .unwrap_err();
    assert_eq!(denied.to_string(), "synthetic Program does not exist");
    assert!(attempted.resource_program.is_none());

    ledger.create_program("Later")?;
    assert_eq!(attempted.program_resources(&source).status, "403 Forbidden");

    let mut stale_identity = identity;
    stale_identity[0] ^= 1;
    assert!(
        attempted
            .stage_program_resources(&state, stale_identity, "Later")
            .is_err()
    );
    assert!(attempted.resource_program.is_none());

    let mut fresh = Browser::new(SESSION_TIME)?;
    fresh.stage_program_resources(&state, identity, "Later")?;
    let selected = fresh.program_resources(&source);
    assert_eq!(selected.status, "200 OK");
    assert!(selected.body.contains("Program Later\n"));
    assert!(!selected.body.contains("Unrelated"));
    Ok(())
}
