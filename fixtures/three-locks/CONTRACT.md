# Three Locks interface contract

Use Rust's standard library. Work in the assigned starter file and preserve its entry point. `contract.rs` defines `Code` as three ASCII digit bytes (`b'0'` through `b'9'`) and `Score` as two `u8` counts. Leading zeros are significant.

## Rules · rules.rs

Implement `score(secret: Code, guess: Code) -> Score`. Count exact position matches first. Remove those positions from both inputs. For each digit, add the smaller of its two remaining frequencies to `misplaced`. An input position can contribute only once. The caller supplies valid codes.

## Puzzles · puzzles.rs

Implement `secret_for_seed(seed: u64) -> Code`. Multiply the seed by `6364136223846793005` and add `1442695040888963407`, both with `u64` wrapping arithmetic. Take the upper 32 bits modulo 1000 and encode them as three zero-padded ASCII digits. The seed is supplied at launch outside this interface contract.

## Terminal · terminal.rs

Implement `play` using the injected scoring function. Print `Three Locks` on its own line, then `Guess N/6:` on its own line before each read. Start at 1 and flush the prompt. Read the line as bytes. Accept exactly three ASCII digits, removing only the LF or CRLF line ending if present. Invalid input prints `Enter exactly three ASCII digits.` and repeats the same attempt.

For each valid guess, print `Exact: X | Misplaced: Y` on its own line. Three exact digits ends the game with `Unlocked.`. A sixth valid miss ends with `Locked.`. EOF before an outcome ends with `Game ended.`. Each ending is on its own line. Return input and output errors to the caller. Never print the secret.
