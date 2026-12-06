use std::{fs, net::SocketAddr};

use area51::capsule::{SourceFile, SourceRevision, TaskCapsule};

use crate::ledger::{ArchiveRevision, Scope};

use super::*;

const HOSTILE_TITLE: &str = "</title><img src=x onerror=alert(1)> & private archive\u{202e}";
const HOSTILE_MARKDOWN: &str = concat!(
    r#"# Fixture heading

Private revision two. Directional &#x202E; and &rlm; controls. [Remote link](https://example.test/hidden) and [File link](file:///secret).
![External image](https://example.test/pixel) [Script link](javascript:alert(1)).

<script>alert(1)</script>
<img src="https://example.test/raw">

- Useful **content**
- Inline <iframe src="file:///secret"></iframe>

```rust
fn fixture() {}
```
"#,
    "\nThe inline \x60code \u{2067}text\u{2069}\x60 stays visible.\n",
);

const HOSTILE_PROPOSAL: &str = "Worker proposal \u{202e}<script>fixture</script>\u{1b}[2J\n";

pub fn synthetic_probe(state: &Path) -> Result<()> {
    director::with_verified_state(state, false, |_, _| Ok(()))?;
    let directory = tempfile::tempdir()?;
    let ledger_path = directory.path().join("ledger");
    let scope = Scope {
        program: "browser-fixture",
        cell: "synthetic",
    };
    let capsule = TaskCapsule::new(
        1,
        SourceRevision {
            file: SourceFile::Clamp,
            revision: 1,
        },
        "Synthetic browser probe",
    )?;
    let mut ledger = Ledger::create_or_open(&ledger_path)?;
    ledger.approve_all(&[(&capsule, scope)], None)?;
    for (revision, body) in [(1, "Private revision one."), (2, HOSTILE_MARKDOWN)] {
        ledger.publish_archive(&ArchiveRevision {
            page: 1,
            revision,
            title: HOSTILE_TITLE,
            body,
            director_only: true,
            scope,
        })?;
    }
    ledger.publish_archive(&ArchiveRevision {
        page: 2,
        revision: 1,
        title: "Proposal base",
        body: "Original.",
        director_only: false,
        scope,
    })?;
    ledger.grant_archive(capsule.assignment(), 2, 1)?;
    let execution = ledger.begin_disclosure(&capsule, scope, 100, None)?;
    ledger.acknowledge(execution)?;
    ledger.record_completed_artifact(execution, &capsule, b"synthetic output")?;
    let proposal = ledger
        .propose_archive(execution, 2, 1, HOSTILE_PROPOSAL)?
        .ok_or("synthetic browser proposal was not recorded")?;
    let exact_review = ledger.archive_proposal_preview(proposal)?;
    drop(ledger);
    let database = ledger_path.join("disclosures.sqlite3");
    let before = fs::read(&database)?;
    let ledger = Ledger::open_read_only(&ledger_path)?;
    let mut browser = Browser::new(Duration::from_secs(3))?;
    let address = browser.listener.local_addr()?;
    let entry = browser
        .entry
        .as_ref()
        .ok_or("missing synthetic entry")?
        .clone();
    let path = browser.path.clone();
    let expires = browser.deadline;
    let client = thread::spawn(move || {
        exercise(address, &entry, &path, expires, proposal, &exact_review)
            .map_err(|error| error.to_string())
    });
    browser.serve(ArchiveSource::Fixture(&ledger))?;
    // Drop the listener before the fixture verifies that the session is unreachable.
    drop(browser);
    client
        .join()
        .map_err(|_| "Archive browser fixture panicked")??;
    drop(ledger);
    if before != fs::read(database)? {
        return Err("Archive browse changed the synthetic ledger".into());
    }
    println!(
        "Archive browser passed. One-time loopback authentication, origin checks, exact read-only revision, safe Markdown and expiration verified."
    );
    Ok(())
}

fn exercise(
    address: SocketAddr,
    entry: &str,
    path: &str,
    expires: Instant,
    proposal: i64,
    review: &str,
) -> Result<()> {
    let request = |method: &str, target: &str, headers: &str| {
        exchange(
            address,
            &format!("{method} {target} HTTP/1.1\r\n{headers}\r\n"),
        )
    };
    let host = format!("Host: {address}\r\n");
    let page = format!("{path}revision/1/2");
    let old = format!("{path}revision/1/1");
    let other_origin = format!("{host}Origin: http://127.0.0.1:1\r\n");
    for (target, headers) in [
        (page.as_str(), host.as_str()),
        (entry, other_origin.as_str()),
        (entry, "Host: example.test\r\n"),
    ] {
        response(
            &request("GET", target, headers)?,
            "403",
            "Archive access denied",
        )?;
    }
    let entry_request = format!("GET {entry} HTTP/1.1\r\n{host}Sec-Fetch-Site: none\r\n\r\n");
    let opened = exchange_split(address, &entry_request)?;
    response(&opened, "303", "")?;
    if !opened.contains(&format!("Location: {path}\r\n"))
        || !opened.contains(&format!(
            "; HttpOnly; SameSite=Strict; Path={path}; Max-Age="
        ))
        || opened.contains(entry)
    {
        return Err("Archive entry did not issue the expected scoped session".into());
    }
    let cookie = opened
        .lines()
        .find_map(|line| line.strip_prefix("Set-Cookie: "))
        .and_then(|cookie| cookie.split(';').next())
        .ok_or("Archive session cookie missing")?;
    let signed_in = format!("{host}Cookie: {cookie}\r\n");
    let denied = [
        ("GET", entry, signed_in.clone()),
        ("GET", &page, format!("{other_origin}Cookie: {cookie}\r\n")),
        (
            "GET",
            &page,
            format!("{signed_in}Sec-Fetch-Site: same-site\r\n"),
        ),
        (
            "GET",
            &page,
            format!("{signed_in}Sec-Fetch-Site: cross-site\r\n"),
        ),
        (
            "GET",
            &page,
            format!("Host: example.test\r\nCookie: {cookie}\r\n"),
        ),
        ("GET", &page, format!("{signed_in}Host: {address}\r\n")),
        ("GET", &page, format!("{signed_in}Cookie: {cookie}\r\n")),
        (
            "GET",
            &page,
            format!("{host}Cookie: {cookie}; {cookie}\r\n"),
        ),
        ("GET", &page, format!("{signed_in}Content-Length: 1\r\n")),
        ("POST", &page, signed_in.clone()),
    ];
    for (method, target, headers) in denied {
        response(
            &request(method, target, &headers)?,
            "403",
            "Archive access denied",
        )?;
    }
    let index = request("GET", path, &signed_in)?;
    response(&index, "200", &format!("href=\"{path}revision/1/1\""))?;
    response(&index, "200", "&lt;/title&gt;&lt;img")?;
    response(&index, "200", r"private archive\u202e")?;
    if index.contains('\u{202e}') {
        return Err("Archive index rendered a raw directional override".into());
    }
    let exact = request(
        "GET",
        &page,
        &format!("{signed_in}Sec-Fetch-Site: same-origin\r\n"),
    )?;
    response(&exact, "200", "Private revision two.")?;
    for expected in [
        "Cache-Control: no-store",
        "Referrer-Policy: no-referrer",
        "Content-Security-Policy: default-src 'none'",
        "<h1>Fixture heading</h1>",
        "<strong>content</strong>",
        "<pre><code",
        "&lt;script&gt;alert(1)&lt;/script&gt;",
        "External image",
        r"private archive\u202e",
        r"Directional \u202e and \u200f controls.",
        r"<code>code \u2067text\u2069</code>",
        "Director only",
    ] {
        if !exact.contains(expected) {
            return Err(format!(
                "Archive rendering omitted expected fixture evidence {expected:?}"
            )
            .into());
        }
    }
    for unwanted in [
        "<img",
        "<script",
        "<iframe",
        "href=\"https:",
        "href=\"file:",
        "href=\"javascript:",
        "Private revision one.",
        "\u{202e}",
        "\u{200f}",
        "\u{2067}",
        "\u{2069}",
    ] {
        if exact.contains(unwanted) {
            return Err(format!(
                "Archive response contained unexpected fixture evidence {unwanted:?}"
            )
            .into());
        }
    }
    response(
        &request("GET", &old, &signed_in)?,
        "200",
        "Private revision one.",
    )?;
    response(
        &request("GET", &format!("{path}revision/1/3"), &signed_in)?,
        "404",
        "Archive revision unavailable",
    )?;
    let proposal_path = format!("{path}proposal/{proposal}");
    let page = request("GET", &proposal_path, &signed_in)?;
    response(
        &page,
        "200",
        r"Worker proposal \u{202e}&lt;script&gt;fixture&lt;/script&gt;\u{1b}[2J",
    )?;
    if page.contains(['\u{202e}', '\u{1b}']) || page.contains("<script>") {
        return Err("Archive proposal rendered hidden controls or active markup".into());
    }
    let download = request("GET", &format!("{proposal_path}/review.txt"), &signed_in)?;
    response(&download, "200", "Content-Disposition: attachment")?;
    if download.split_once("\r\n\r\n").map(|(_, body)| body) != Some(review)
        || !review.contains(&format!("{HOSTILE_PROPOSAL:?}"))
    {
        return Err("Archive proposal download differs from its exact stored review".into());
    }
    thread::sleep(expires.saturating_duration_since(Instant::now()) + Duration::from_millis(80));
    if TcpStream::connect_timeout(&address, REQUEST_TIME).is_ok() {
        return Err("Archive browser remained reachable after expiration".into());
    }
    Ok(())
}

fn exchange(address: SocketAddr, request: &str) -> Result<String> {
    let mut stream = TcpStream::connect_timeout(&address, REQUEST_TIME)?;
    stream.set_read_timeout(Some(REQUEST_TIME))?;
    stream.set_write_timeout(Some(REQUEST_TIME))?;
    stream.write_all(request.as_bytes())?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply)?;
    Ok(reply)
}

fn exchange_split(address: SocketAddr, request: &str) -> Result<String> {
    let mut stream = TcpStream::connect_timeout(&address, REQUEST_TIME)?;
    stream.set_read_timeout(Some(REQUEST_TIME))?;
    stream.set_write_timeout(Some(REQUEST_TIME))?;
    // Let the listener accept an idle connection, then split the final CRLF.
    thread::sleep(Duration::from_millis(75));
    let (prefix, tail) = request.as_bytes().split_at(request.len() - 1);
    stream.write_all(prefix)?;
    thread::sleep(Duration::from_millis(25));
    stream.write_all(tail)?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply)?;
    Ok(reply)
}

fn response(reply: &str, status: &str, expected: &str) -> Result<()> {
    if !reply.starts_with(&format!("HTTP/1.1 {status} ")) || !reply.contains(expected) {
        return Err(
            format!("Archive fixture expected HTTP {status} containing {expected:?}").into(),
        );
    }
    Ok(())
}
