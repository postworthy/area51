//! Synthetic fixture for behavioral compatibility qualification.
use std::collections::BTreeSet;
use std::io::{self, Read};
use std::process::ExitCode;

const LIMIT: u64 = 8192;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mode = args.next();
    if !matches!(mode.as_deref(), Some("--count" | "--unique")) || args.next().is_some() {
        eprintln!("usage: record-summary (--count | --unique)");
        return ExitCode::from(2);
    }

    let mut bytes = Vec::new();
    if io::stdin().take(LIMIT + 1).read_to_end(&mut bytes).is_err() {
        eprintln!("record-summary: could not read input");
        return ExitCode::from(1);
    }
    if bytes.len() as u64 > LIMIT {
        eprintln!("record-summary: input exceeds 8192 bytes");
        return ExitCode::from(1);
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        eprintln!("record-summary: input must be UTF-8");
        return ExitCode::from(1);
    };

    let records = text.lines().map(str::trim).filter(|line| !line.is_empty());
    if mode.as_deref() == Some("--count") {
        println!("{}", records.count());
    } else {
        for record in records.collect::<BTreeSet<_>>() {
            println!("{record}");
        }
    }
    ExitCode::SUCCESS
}
