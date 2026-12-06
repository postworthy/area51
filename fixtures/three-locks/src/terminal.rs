use std::io::{self, BufRead, Write};

use crate::contract::{Code, Score};

pub fn play<R: BufRead, W: Write>(
    _input: R,
    _output: W,
    _secret: Code,
    _score: impl Fn(Code, Code) -> Score,
) -> io::Result<()> {
    todo!("implement the Terminal entry point from CONTRACT.md")
}
