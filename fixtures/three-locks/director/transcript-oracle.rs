//! Independent Director checks for the ordinary Three Locks executable.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(15);
const POLL_INTERVAL: Duration = Duration::from_millis(5);

type Code = [u8; 3];

fn secret(seed: u64) -> Code {
    let arithmetic = u128::from(seed) * 6_364_136_223_846_793_005 + 1_442_695_040_888_963_407;
    let upper = (arithmetic >> 32) & u128::from(u32::MAX);
    format!("{:03}", upper % 1000)
        .into_bytes()
        .try_into()
        .unwrap()
}

fn repeated_digit_seed(base: u64) -> io::Result<u64> {
    (1..=4096_u64)
        .map(|offset| base.wrapping_add(offset))
        .find(|&candidate| {
            let [first, second, third] = secret(candidate);
            first == second && second != third
        })
        .ok_or_else(|| io::Error::other("challenge could not select a repeated-digit puzzle"))
}

fn capture(
    stream: impl Read + Send + 'static,
    limit: usize,
    label: &'static str,
    sender: Sender<io::Result<(&'static str, Vec<u8>)>>,
) {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = stream
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .and_then(|_| {
                if bytes.len() > limit {
                    return Err(io::Error::other(format!("{label} exceeded {limit} bytes")));
                }
                Ok((label, bytes))
            });
        let _ = sender.send(result);
    });
}

fn check_game(
    command: &[OsString],
    seed: u64,
    name: &str,
    input: &[u8],
    expected: &[u8],
) -> io::Result<()> {
    // These fixed transcripts fit in the child pipe before the child reads it.
    assert!(input.len() <= 128);
    let started = Instant::now();
    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .arg(seed.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let result = (|| {
        let (send, receive) = mpsc::channel();
        capture(
            child.stdout.take().unwrap(),
            expected.len(),
            "stdout",
            send.clone(),
        );
        capture(child.stderr.take().unwrap(), 0, "stderr", send);
        child.stdin.take().unwrap().write_all(input)?;

        let mut stdout = None;
        let mut stderr_closed = false;
        loop {
            if let Some(status) = child.try_wait()? {
                if !status.success() {
                    return Err(io::Error::other(format!("{name}: child {status}")));
                }
                if stderr_closed {
                    if let Some(bytes) = &stdout {
                        if bytes != expected {
                            return Err(io::Error::other(format!(
                                "{name}: stdout transcript differs"
                            )));
                        }
                        println!(
                            "{name}: verified {} stdout bytes, empty stderr, {status}",
                            expected.len()
                        );
                        return Ok(());
                    }
                }
            }

            let remaining = DEADLINE.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{name}: exceeded {} seconds", DEADLINE.as_secs()),
                ));
            }
            let poll = POLL_INTERVAL.min(remaining);
            match receive.recv_timeout(poll) {
                Ok(observation) => {
                    let (label, bytes) = observation.map_err(|error| {
                        io::Error::new(error.kind(), format!("{name}: {error}"))
                    })?;
                    if label == "stdout" {
                        stdout = Some(bytes);
                    } else {
                        stderr_closed = true;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => thread::sleep(poll),
            }
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn run() -> io::Result<()> {
    let mut arguments = std::env::args_os().skip(1);
    let seed = arguments
        .next()
        .and_then(|value| value.to_str()?.parse::<u64>().ok());
    let command: Vec<_> = arguments.collect();
    let Some(seed) = seed.filter(|_| !command.is_empty()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: transcript-oracle SEED GAME_OR_LAUNCHER [ARGUMENT ...]",
        ));
    };

    let win_seed = repeated_digit_seed(seed)?;
    let [a, _, b] = secret(win_seed);
    let mut winning = b"1 2\n\xff02\n".to_vec();
    winning.extend([b, a, a, b'\n', b, b, b, b'\n', a, a, b, b'\r', b'\n']);
    let expected_win = concat!(
        "Three Locks\n",
        "Guess 1/6:\nEnter exactly three ASCII digits.\n",
        "Guess 1/6:\nEnter exactly three ASCII digits.\n",
        "Guess 1/6:\nExact: 1 | Misplaced: 2\n",
        "Guess 2/6:\nExact: 1 | Misplaced: 0\n",
        "Guess 3/6:\nExact: 3 | Misplaced: 0\nUnlocked.\n",
    );
    check_game(
        &command,
        win_seed,
        "repeat-digit win",
        &winning,
        expected_win.as_bytes(),
    )?;

    let answer = secret(seed);
    let miss = (b'0'..=b'9').find(|digit| !answer.contains(digit)).unwrap();
    let mut losing = [miss, miss, miss, b'\n'].repeat(6);
    losing.extend(answer);
    losing.push(b'\n');
    let mut expected_loss = String::from("Three Locks\n");
    for attempt in 1..=6 {
        writeln!(expected_loss, "Guess {attempt}/6:\nExact: 0 | Misplaced: 0").unwrap();
    }
    expected_loss.push_str("Locked.\n");
    check_game(
        &command,
        seed,
        "six-guess loss",
        &losing,
        expected_loss.as_bytes(),
    )
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Director transcript oracle: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
