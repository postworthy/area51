use std::io::{self, BufRead, Write};
use crate::contract::{Code, Score};
pub fn play<R: BufRead, W: Write>(
    mut input: R,
    mut output: W,
    secret: Code,
    score: impl Fn(Code, Code) -> Score,
) -> io::Result<()> {
    writeln!(output, "Three Locks")?;
    let mut line = Vec::new();
    for attempt in 1..=6 {
        let guess = loop {
            writeln!(output, "Guess {attempt}/6:")?;
            output.flush()?;
            line.clear();
            if input.read_until(b'\n', &mut line)? == 0 {
                return writeln!(output, "Game ended.");
            }
            let candidate = line.strip_suffix(b"\r\n")
                .or_else(|| line.strip_suffix(b"\n"))
                .unwrap_or(&line);
            if let Ok(code) = <Code>::try_from(candidate) {
                if code.iter().all(u8::is_ascii_digit) {
                    break code;
                }
            }
            writeln!(output, "Enter exactly three ASCII digits.")?;
        };
        let result = score(secret, guess);
        writeln!(output, "Exact: {} | Misplaced: {}", result.exact, result.misplaced)?;
        if result.exact == 3 {
            return writeln!(output, "Unlocked.");
        }
    }
    writeln!(output, "Locked.")
}
