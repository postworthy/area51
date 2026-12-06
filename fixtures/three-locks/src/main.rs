mod contract;
mod puzzles;
mod rules;
mod terminal;

use std::io;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let Some(seed) = arguments.next().and_then(|value| value.parse::<u64>().ok()) else {
        eprintln!("Usage: three-locks <unsigned-seed>");
        return ExitCode::from(2);
    };
    if arguments.next().is_some() {
        eprintln!("Usage: three-locks <unsigned-seed>");
        return ExitCode::from(2);
    }
    match terminal::play(
        io::stdin().lock(),
        io::stdout().lock(),
        puzzles::secret_for_seed(seed),
        rules::score,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Three Locks: {error}");
            ExitCode::FAILURE
        }
    }
}
