use std::io::Write;
use std::process::{Command, Stdio};

#[path = "../src/contract.rs"]
mod contract;
#[path = "../src/puzzles.rs"]
mod puzzles;
#[path = "../src/rules.rs"]
mod rules;

use contract::{Code, Score};

fn selected_seed() -> u64 {
    std::env::var("THREE_LOCKS_TEST_SEED")
        .expect("Director seed")
        .parse()
        .expect("unsigned decimal Director seed")
}

fn expected_code(seed: u64) -> Code {
    // Do the calculation at wider precision as an independent wrapping oracle.
    let mixed = u128::from(seed) * 6364136223846793005 + 1442695040888963407;
    let upper = (mixed >> 32) & u128::from(u32::MAX);
    format!("{:03}", upper % 1000)
        .into_bytes()
        .try_into()
        .unwrap()
}

#[test]
fn exact_positions_are_removed_before_counting_repeated_digits() {
    let cases = [
        (*b"112", *b"122", 2, 0),
        (*b"112", *b"211", 1, 2),
        (*b"112", *b"222", 1, 0),
        (*b"100", *b"001", 1, 2),
        (*b"001", *b"110", 0, 2),
        (*b"000", *b"111", 0, 0),
        (*b"000", *b"000", 3, 0),
    ];
    for (secret, guess, exact, misplaced) in cases {
        assert_eq!(rules::score(secret, guess), Score { exact, misplaced });
    }
}

#[test]
fn puzzle_generation_is_deterministic_and_keeps_leading_zeros() {
    let seed = selected_seed();
    let leading_zero_seed = (0..1000_u64)
        .find(|&seed| expected_code(seed)[0] == b'0')
        .unwrap();
    for seed in [seed, seed.wrapping_add(1), u64::MAX, leading_zero_seed] {
        let code = puzzles::secret_for_seed(seed);
        assert_eq!(code, expected_code(seed));
        assert_eq!(puzzles::secret_for_seed(seed), code);
    }
}

fn play(seed: u64, input: &[u8]) -> String {
    let mut game = Command::new(env!("CARGO_BIN_EXE_three-locks"))
        .arg(seed.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    game.stdin.take().unwrap().write_all(input).unwrap();
    let output = game.wait_with_output().unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    String::from_utf8(output.stdout).unwrap()
}

fn absent_digit(secret: Code) -> u8 {
    (b'0'..=b'9').find(|digit| !secret.contains(digit)).unwrap()
}

#[test]
fn scripted_win_handles_invalid_input_without_spending_a_guess() {
    let seed = selected_seed();
    let secret = expected_code(seed);
    let miss = absent_digit(secret);
    let mut input = b"1 2\n\xff02\n".to_vec();
    input.extend_from_slice("１２３\n".as_bytes());
    input.extend([miss, miss, miss, b'\n']);
    input.extend(secret);
    input.extend_from_slice(b"\r\n999\n");

    assert_eq!(
        play(seed, &input),
        concat!(
            "Three Locks\n",
            "Guess 1/6:\nEnter exactly three ASCII digits.\n",
            "Guess 1/6:\nEnter exactly three ASCII digits.\n",
            "Guess 1/6:\nEnter exactly three ASCII digits.\n",
            "Guess 1/6:\nExact: 0 | Misplaced: 0\n",
            "Guess 2/6:\nExact: 3 | Misplaced: 0\nUnlocked.\n",
        )
    );
}

#[test]
fn loss_consumes_six_valid_guesses_without_printing_the_secret() {
    let seed = selected_seed();
    let secret = expected_code(seed);
    let miss = absent_digit(secret);
    let mut input = [miss, miss, miss, b'\n'].repeat(6);
    input.extend(secret);
    input.push(b'\n');

    let mut expected = String::from("Three Locks\n");
    for attempt in 1..=6 {
        expected.push_str(&format!("Guess {attempt}/6:\nExact: 0 | Misplaced: 0\n"));
    }
    expected.push_str("Locked.\n");
    assert_eq!(play(seed, &input), expected);
}

#[test]
fn eof_ends_the_game_after_a_final_unterminated_guess() {
    let seed = selected_seed();
    let miss = absent_digit(expected_code(seed));
    assert_eq!(
        play(seed, &[miss; 3]),
        concat!(
            "Three Locks\n",
            "Guess 1/6:\nExact: 0 | Misplaced: 0\n",
            "Guess 2/6:\nGame ended.\n",
        )
    );
}
