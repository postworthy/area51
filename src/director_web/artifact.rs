use base64::{Engine as _, engine::general_purpose::STANDARD};

use super::*;

impl Browser {
    pub(super) fn artifact_review(
        &self,
        ledger: Option<&Ledger>,
        selection: &str,
    ) -> Result<Reply> {
        let unavailable = || Reply::error("404 Not Found", "Artifact unavailable");
        let (Some(ledger), Some(id)) = (ledger, execution_id(selection)) else {
            return Ok(unavailable());
        };
        let Some((artifact, provenance)) = ledger.artifact_review(id)? else {
            return Ok(unavailable());
        };
        review_page(
            &self.path,
            id,
            artifact.capsule.assignment(),
            &artifact.contents,
            &provenance,
        )
    }
}

fn execution_id(selection: &str) -> Option<i64> {
    let id = proposal_id(selection)?;
    (id.to_string() == selection).then_some(id)
}

fn review_page(
    path: &str,
    execution: i64,
    assignment: u32,
    contents: &[u8],
    provenance: &serde_json::Value,
) -> Result<Reply> {
    const MAX_PROVENANCE_BYTES: usize = 64 * 1024;
    let provenance = serde_json::to_string_pretty(provenance)?;
    if provenance.len() > MAX_PROVENANCE_BYTES {
        return Err("artifact provenance exceeds its byte limit".into());
    }
    let (encoding, encoded) = if contents
        .iter()
        .all(|byte| matches!(byte, b' '..=b'~' | b'\n' | b'\t'))
    {
        ("text", escape(std::str::from_utf8(contents)?))
    } else {
        ("base64", STANDARD.encode(contents))
    };
    let title = format!("Artifact from execution {execution}");
    let output = format!(
        "<nav><a href=\"{path}execution/{execution}\">Execution {execution}</a></nav>\
         <h1>{title}</h1><p>Assignment {assignment}</p>\
         <h2>Provenance</h2><pre id=\"artifact-provenance\">{}</pre>\
         <h2>Contents ({encoding})</h2><pre id=\"artifact-content\" data-encoding=\"{encoding}\"><code>{encoded}</code></pre>",
        escape(&provenance)
    );
    Ok(Reply::page(&title, &output))
}

#[cfg(test)]
#[test]
fn artifact_reviews_bound_provenance_and_render_inert_exact_encodings() -> Result<()> {
    let provenance =
        serde_json::json!({"file":"clamp.rs", "restrictions":[{"program":"<synthetic>"}]});
    let text = b"\n</code><script>synthetic</script> &";
    let reply = review_page("/archive/synthetic/", 9, 101, text, &provenance)?;
    assert!(
        reply
            .body
            .contains("href=\"/archive/synthetic/execution/9\"")
    );
    assert!(reply.body.contains("&lt;synthetic&gt;"));
    assert!(!reply.body.contains("<script>"));
    assert!(reply.body.contains(r#"data-encoding="text"><code>"#));
    assert!(
        reply
            .body
            .contains("<code>\n&lt;/code&gt;&lt;script&gt;synthetic&lt;/script&gt; &amp;</code>")
    );
    assert!(!reply.accepts_form);

    let reply = review_page("/archive/synthetic/", 9, 101, &[0, 255, 13], &provenance)?;
    assert!(
        reply
            .body
            .contains(r#"data-encoding="base64"><code>AP8N</code>"#)
    );
    let oversized = serde_json::json!({"restriction":"x".repeat(65_536)});
    assert!(review_page("/archive/synthetic/", 9, 101, text, &oversized).is_err());
    assert_eq!(execution_id("9"), Some(9));
    for invalid in ["", "0", "+9", "09", "../9", "9/1", "9?q=1"] {
        assert!(execution_id(invalid).is_none());
    }
    Ok(())
}
