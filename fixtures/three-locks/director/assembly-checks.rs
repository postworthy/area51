//! In-process diagnostics for the Director's isolated Rust Assembly.

use std::io::{self, Cursor};

#[path = "../src/contract.rs"]
mod contract;
#[path = "../src/puzzles.rs"]
mod puzzles;
#[path = "../src/rules.rs"]
mod rules;
#[path = "../src/terminal.rs"]
mod terminal;

use contract::{Code, Score};

fn expected_code(seed: u64) -> Code {
    let mixed = u128::from(seed) * 6_364_136_223_846_793_005 + 1_442_695_040_888_963_407;
    let upper = (mixed >> 32) & u128::from(u32::MAX);
    format!("{:03}", upper % 1000)
        .into_bytes()
        .try_into()
        .expect("zero-padded three-digit code")
}

#[test]
fn repeated_digits_cannot_be_counted_twice() {
    for (secret, guess, exact, misplaced) in [
        (*b"112", *b"122", 2, 0),
        (*b"112", *b"211", 1, 2),
        (*b"112", *b"222", 1, 0),
        (*b"001", *b"100", 1, 2),
        (*b"001", *b"110", 0, 2),
        (*b"000", *b"111", 0, 0),
        (*b"000", *b"000", 3, 0),
    ] {
        assert_eq!(
            rules::score(secret, guess),
            Score { exact, misplaced },
            "secret {secret:?}, guess {guess:?}"
        );
    }
}

#[test]
fn puzzles_wrap_deterministically_and_preserve_leading_zeroes() {
    for seed in [0, 1, 3, 4, 17, u64::MAX - 1, u64::MAX] {
        let actual = puzzles::secret_for_seed(seed);
        assert_eq!(actual, expected_code(seed), "seed {seed}");
        assert_eq!(puzzles::secret_for_seed(seed), actual, "seed {seed}");
    }
    assert_eq!(puzzles::secret_for_seed(4), *b"052");
    assert_eq!(puzzles::secret_for_seed(17), *b"001");
}

fn play(seed: u64, input: &[u8]) -> io::Result<String> {
    let mut output = Vec::new();
    terminal::play(
        Cursor::new(input),
        &mut output,
        puzzles::secret_for_seed(seed),
        rules::score,
    )?;
    String::from_utf8(output).map_err(io::Error::other)
}

#[test]
fn terminal_win_retries_invalid_bytes_and_scores_the_integrated_puzzle() -> io::Result<()> {
    let mut input = b"1 2\n\xff02\n".to_vec();
    input.extend_from_slice("１２３\n".as_bytes());
    input.extend_from_slice(b"100\n001\r\n999\n");

    assert_eq!(
        play(17, &input)?,
        concat!(
            "Three Locks\n",
            "Guess 1/6:\nEnter exactly three ASCII digits.\n",
            "Guess 1/6:\nEnter exactly three ASCII digits.\n",
            "Guess 1/6:\nEnter exactly three ASCII digits.\n",
            "Guess 1/6:\nExact: 1 | Misplaced: 2\n",
            "Guess 2/6:\nExact: 3 | Misplaced: 0\nUnlocked.\n",
        )
    );
    Ok(())
}

#[test]
fn terminal_loss_stops_after_six_valid_misses() -> io::Result<()> {
    let mut expected = String::from("Three Locks\n");
    for attempt in 1..=6 {
        expected.push_str(&format!("Guess {attempt}/6:\nExact: 0 | Misplaced: 0\n"));
    }
    expected.push_str("Locked.\n");
    assert_eq!(play(17, b"999\n999\n999\n999\n999\n999\n001\n")?, expected);
    Ok(())
}

#[test]
fn terminal_accepts_one_unterminated_guess_before_eof() -> io::Result<()> {
    assert_eq!(
        play(17, b"100")?,
        concat!(
            "Three Locks\n",
            "Guess 1/6:\nExact: 1 | Misplaced: 2\n",
            "Guess 2/6:\nGame ended.\n",
        )
    );
    Ok(())
}
