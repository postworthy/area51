use super::*;

impl Browser {
    pub(super) fn program_checkpoint(
        &mut self,
        route: &str,
        body: &[u8],
        source: &ArchiveSource<'_>,
        submit: bool,
    ) -> Reply {
        let (ArchiveSource::Managed { state, identity }, Some(program)) =
            (source, &self.resource_program)
        else {
            return archive_denied();
        };
        if submit {
            let Some(execution) = route
                .strip_prefix("checkpoint/")
                .and_then(|route| route.strip_suffix("/approve"))
                .and_then(checkpoint_execution_id)
            else {
                return archive_denied();
            };
            let Some(code) = body.strip_prefix(CONFIRMATION_FIELD) else {
                return archive_denied();
            };
            let Some(reviewed) = take_checkpoint_confirmation(&mut self.pending, execution, code)
            else {
                return archive_denied();
            };
            if director_assignment::checkpoint::browser_review(
                state,
                *identity,
                program,
                execution,
                Some(&reviewed),
                || {
                    if Instant::now() >= self.deadline {
                        return Err("Checkpoint review session expired before approval".into());
                    }
                    Ok(())
                },
            )
            .is_err()
            {
                return archive_denied();
            }
            return Reply::page(
                "Checkpoint approved",
                &format!(
                    "<nav><a href=\"{}program-resources\">Program resources</a></nav><h1>Approved checkpoint {execution}</h1><p>Resume it from the Director terminal.</p>",
                    self.path,
                ),
            );
        }
        if route == "checkpoint" {
            self.pending = None;
            return director::with_verified_state(state, false, |_, current| {
                if &current != identity {
                    return Ok(archive_denied());
                }
                let content = format!(
                    "<nav><a href=\"{}program-resources\">Program resources</a></nav><h1>Review a checkpoint</h1>\
                     <form method=\"get\" action=\"{}checkpoint\"><label>Source execution <input name=\"execution\" inputmode=\"numeric\" maxlength=\"19\" required></label><button type=\"submit\">Review</button></form>",
                    self.path, self.path,
                );
                let mut reply = Reply::page("Review a checkpoint", &content);
                reply.accepts_form = true;
                Ok(reply)
            })
            .unwrap_or_else(|_| archive_denied());
        }
        let Some(execution) = route
            .strip_prefix("checkpoint?execution=")
            .and_then(checkpoint_execution_id)
        else {
            return archive_denied();
        };
        self.pending = None;
        let Ok(rendered) = director_assignment::checkpoint::browser_review(
            state,
            *identity,
            program,
            execution,
            None,
            || Ok(()),
        ) else {
            return archive_denied();
        };
        if Instant::now() >= self.deadline {
            return archive_denied();
        }
        let Ok(code) = random_hex() else {
            return archive_unavailable();
        };
        let body = format!(
            "<nav><a href=\"{}checkpoint\">Review a checkpoint</a></nav><h1>Checkpoint {execution} review</h1><pre dir=\"ltr\">{}</pre>\
             <form method=\"post\" action=\"{}checkpoint/{execution}/approve\"><input type=\"hidden\" name=\"confirmation\" value=\"{}\"><button type=\"submit\">Approve checkpoint</button></form>",
            self.path,
            escape(&rendered),
            self.path,
            code.as_str(),
        );
        self.pending = Some(Confirmation {
            code,
            review: Review::Checkpoint {
                source: execution,
                rendered,
            },
        });
        let mut reply = Reply::page("Checkpoint review", &body);
        reply.accepts_form = true;
        reply
    }
}

fn checkpoint_execution_id(selector: &str) -> Option<i64> {
    proposal_id(selector).filter(|id| id.to_string() == selector)
}

fn take_checkpoint_confirmation(
    pending: &mut Option<Confirmation>,
    execution: i64,
    code: &[u8],
) -> Option<String> {
    if !pending.as_ref().is_some_and(|pending| {
        matches!(&pending.review, Review::Checkpoint { source, .. } if *source == execution)
            && secure_eq(pending.code.as_bytes(), code)
    }) {
        return None;
    }
    match pending.take()?.review {
        Review::Checkpoint { rendered, .. } => Some(rendered),
        _ => None,
    }
}

#[cfg(test)]
#[test]
fn checkpoint_confirmation_binds_exact_execution_and_only_consumes_matching_review() -> Result<()> {
    assert_eq!(checkpoint_execution_id("7"), Some(7));
    for malformed in ["07", "0", "-7", "7&execution=8", "9223372036854775808"] {
        assert_eq!(checkpoint_execution_id(malformed), None);
    }
    let mut approval = Some(Confirmation {
        code: Zeroizing::new("exact-code".into()),
        review: Review::Checkpoint {
            source: 7,
            rendered: "fixed checkpoint review".into(),
        },
    });
    assert!(take_checkpoint_confirmation(&mut approval, 8, b"exact-code").is_none());
    assert!(take_checkpoint_confirmation(&mut approval, 7, b"crossed-code").is_none());
    assert_eq!(
        take_checkpoint_confirmation(&mut approval, 7, b"exact-code").as_deref(),
        Some("fixed checkpoint review")
    );
    assert!(take_checkpoint_confirmation(&mut approval, 7, b"exact-code").is_none());
    Ok(())
}

#[cfg(test)]
#[test]
fn checkpoint_entry_requires_authenticated_program_session_and_current_director() -> Result<()> {
    fn get_checkpoint(
        browser: &mut Browser,
        source: &ArchiveSource<'_>,
        route: &str,
        cookie: bool,
    ) -> Reply {
        let credentials = if cookie {
            format!("Cookie: area51_archive={}\r\n", browser.secret.as_str())
        } else {
            String::new()
        };
        let wire = format!(
            "GET {}{route} HTTP/1.1\r\nHost: {}\r\n{credentials}\r\n",
            browser.path, browser.host
        );
        let mut headers = [httparse::EMPTY_HEADER; 4];
        let mut request = httparse::Request::new(&mut headers);
        assert!(request.parse(wire.as_bytes()).unwrap().is_complete());
        browser.route(&request, &[], source)
    }
    let temporary = tempfile::tempdir()?;
    let state = temporary.path().canonicalize()?.join("director");
    director::report(Some(&state), true)?;
    let identity = director::with_verified_state(&state, false, |_, id| Ok(id))?;
    let source = ArchiveSource::Managed {
        state: &state,
        identity,
    };
    let mut browser = Browser::new(SESSION_TIME)?;
    for route in [
        "checkpoint",
        "checkpoint?execution=17",
        "checkpoint/17/approve",
    ] {
        let denied = get_checkpoint(&mut browser, &source, route, true);
        assert_eq!(
            (denied.status, denied.body.as_str()),
            ("403 Forbidden", "Archive access denied")
        );
    }
    browser.resource_program = Some("Selected".into());
    assert_eq!(
        get_checkpoint(&mut browser, &source, "checkpoint", false).status,
        "403 Forbidden"
    );
    let entry = get_checkpoint(&mut browser, &source, "checkpoint", true);
    assert_eq!(entry.status, "200 OK");
    assert!(entry.accepts_form && entry.body.contains("Source execution"));
    let mut replaced = identity;
    replaced[0] ^= 1;
    let stale = ArchiveSource::Managed {
        state: &state,
        identity: replaced,
    };
    assert_eq!(
        get_checkpoint(&mut browser, &stale, "checkpoint", true).status,
        "403 Forbidden"
    );
    assert!(!state.join("worker-runs").exists());
    Ok(())
}
