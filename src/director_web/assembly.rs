use super::*;

impl Browser {
    pub(super) fn assembly_result(
        &self,
        ledger: Option<&Ledger>,
        selection: &str,
    ) -> Result<Reply> {
        let unavailable = || Reply::error("404 Not Found", "Assembly result unavailable");
        let (Some(ledger), Some(id)) = (ledger, proposal_id(selection)) else {
            return Ok(unavailable());
        };
        let Some(result) = ledger.assembly_result(id)? else {
            return Ok(unavailable());
        };
        Ok(result_page(&self.path, id, &result))
    }

    pub(super) fn preview_assembly(&mut self, source: &ArchiveSource<'_>) -> Reply {
        let (ArchiveSource::Managed { state, identity }, Some(selection)) =
            (source, &self.assembly_selection)
        else {
            return archive_denied();
        };
        self.pending = None;
        let Ok(rendered) = director_assembly::preview_for_director(state, selection, *identity)
        else {
            return archive_denied();
        };
        let Ok(code) = random_hex() else {
            return archive_unavailable();
        };
        let mut reply = review_page(&self.path, &rendered, code.as_str());
        self.pending = Some(Confirmation {
            code,
            review: Review::Assembly(rendered),
        });
        reply.accepts_form = true;
        reply
    }

    pub(super) fn approve_assembly(&mut self, body: &[u8], source: &ArchiveSource<'_>) -> Reply {
        let (ArchiveSource::Managed { state, identity }, Some(selection), Some(code)) = (
            source,
            &self.assembly_selection,
            body.strip_prefix(CONFIRMATION_FIELD),
        ) else {
            return archive_denied();
        };
        if !self.pending.as_ref().is_some_and(|pending| {
            matches!(&pending.review, Review::Assembly(_))
                && secure_eq(pending.code.as_bytes(), code)
        }) {
            return archive_denied();
        }
        let Some(Confirmation {
            review: Review::Assembly(rendered),
            ..
        }) = self.pending.take()
        else {
            return archive_denied();
        };
        match director_assembly::approve_for_director(
            state,
            selection,
            *identity,
            &rendered,
            || {
                if Instant::now() >= self.deadline {
                    return Err("Archive session expired before Assembly approval".into());
                }
                Ok(())
            },
        ) {
            Ok(()) => Reply::page(
                "Assembly approved",
                &format!(
                    "<nav><a href=\"{}\">Archive</a></nav><h1>Assembly approved</h1><p>Run the approved selection from the Director terminal.</p>",
                    self.path
                ),
            ),
            Err(_) => Reply::error(
                "409 Conflict",
                "Assembly could not be approved. Review the current selection.",
            ),
        }
    }
}

pub(super) fn event_run_id(event: &str) -> Option<i64> {
    let (id, _) = event.strip_prefix("assembly:")?.split_once(':')?;
    proposal_id(id)
}

fn result_page(path: &str, id: i64, result: &crate::ledger::AssemblyResult) -> Reply {
    let title = format!("Assembly {id}");
    let mut content = format!(
        "<nav><a href=\"{path}operations\">Operations Log</a></nav><h1>{title}</h1>\
         <p id=\"assembly-outcome\">{title} | {} | {}</p>\
         <pre id=\"assembly-manifest\" dir=\"ltr\">{}</pre>",
        escape(&result.mode),
        result.outcome,
        escape(&result.manifest),
    );
    if let Some(diagnostics) = &result.guest_diagnostics {
        content.push_str(&format!(
            "<h2>Guest compiler diagnostic</h2><pre id=\"assembly-diagnostic\" dir=\"ltr\">{}</pre>",
            escape(&director_assembly::display_guest_diagnostic(diagnostics))
        ));
    }
    Reply::page(&title, &content)
}

fn review_page(path: &str, rendered: &str, code: &str) -> Reply {
    let content = format!(
        "<nav><a href=\"{path}\">Archive</a></nav><h1>Assembly review</h1><pre id=\"assembly-manifest\" dir=\"ltr\">{}</pre>\
         <form method=\"post\" action=\"{path}assembly/approve\"><input type=\"hidden\" name=\"confirmation\" value=\"{code}\"><button type=\"submit\">Approve Assembly</button></form>",
        escape(rendered),
    );
    Reply::page("Assembly review", &content)
}

#[cfg(test)]
#[test]
fn assembly_manifest_markup_is_inert() {
    let reply = review_page(
        "/archive/synthetic/",
        "</pre><script>fixture</script>",
        "fixture",
    );
    assert!(
        reply
            .body
            .contains("&lt;/pre&gt;&lt;script&gt;fixture&lt;/script&gt;")
    );
    assert!(!reply.body.contains("<script>"));
    assert!(
        reply
            .body
            .contains("action=\"/archive/synthetic/assembly/approve\"")
    );
}

#[cfg(test)]
#[test]
fn assembly_guest_diagnostic_markup_and_control_bytes_are_inert() {
    let diagnostics = b"</pre><script>forged</script>\n\x1b[31m\\x00\0\xff";
    let rendered = director_assembly::display_guest_diagnostic(diagnostics);
    assert_eq!(
        rendered,
        "</pre><script>forged</script>\n\\x1b[31m\\\\x00\\x00\\xff"
    );
    let result = crate::ledger::AssemblyResult {
        mode: "compile".into(),
        outcome: "failed",
        manifest: "synthetic manifest".into(),
        guest_diagnostics: Some(diagnostics.to_vec()),
    };
    let reply = result_page("/archive/synthetic/", 71, &result);
    assert!(reply.body.contains("id=\"assembly-diagnostic\""));
    assert!(reply.body.contains(&escape(&rendered)));
    assert!(!reply.body.contains("<script>"));
    assert!(!reply.body.contains('\u{1b}'));
    assert!(!reply.body.contains("<form"));
}

#[cfg(test)]
#[test]
fn exact_assembly_result_is_read_only_and_bounded() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("ledger");
    let ledger = Ledger::create_or_open(&path)?;
    let manifest = b"</pre><script>synthetic!</script>";
    ledger.approve_assembly(manifest)?;
    let id = ledger.begin_assembly(manifest, true)?;
    let other = ledger.begin_assembly(manifest, false)?;
    let large = b"x".repeat(32 * 1024 + 1);
    ledger.approve_assembly(&large)?;
    let oversized = ledger.begin_assembly(&large, false)?;
    assert_eq!(ledger.assembly_result(id)?.unwrap().outcome, "unconfirmed");
    ledger.finish_assembly(id, true)?;
    ledger.finish_assembly(other, false)?;

    let ledger = Ledger::open_read_only(&path)?;
    let browser = Browser::new(Duration::from_secs(1))?;
    let reply = browser.assembly_result(Some(&ledger), &id.to_string())?;
    assert_eq!(reply.status, "200 OK");
    assert!(reply.body.contains("compiled and tested"));
    assert!(
        reply
            .body
            .contains("&lt;/pre&gt;&lt;script&gt;synthetic!&lt;/script&gt;")
    );
    assert!(!reply.body.contains("<script>") && !reply.accepts_form);
    assert_eq!(ledger.assembly_result(other)?.unwrap().outcome, "failed");
    assert!(ledger.assembly_result(oversized).is_err());
    assert_eq!(
        browser.assembly_result(Some(&ledger), "0")?.status,
        "404 Not Found"
    );
    assert_eq!(
        browser.assembly_result(None, &id.to_string())?.status,
        "404 Not Found"
    );
    assert_eq!(event_run_id(&format!("assembly:{id}:succeeded")), Some(id));
    assert!(event_run_id("assembly-feedback:1:acknowledged").is_none());
    Ok(())
}
