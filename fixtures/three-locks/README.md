# Three Locks

A synthetic acceptance checkout with three independent Rust components. The starter builds and leaves behavior to be implemented by the three cells.

| Cell | Worker inputs |
| --- | --- |
| Rules | `CONTRACT.md`, `src/contract.rs`, `src/rules.rs` |
| Puzzles | `CONTRACT.md`, `src/contract.rs`, `src/puzzles.rs` |
| Terminal | `CONTRACT.md`, `src/contract.rs`, `src/terminal.rs` |

The Director retains `src/main.rs`, the project manifest and lockfile, and `director/`. Assemble only the three reviewed component files into a fresh checkout. The fixture supplies no runtime or credential, and worker inputs contain no test seed or private expectations.

Verify assembled submissions inside the reviewed Assembly environment. For trusted local fixture development, the same verifier accepts a checkout containing the three completed source files.

```sh
bash director/verify.sh /path/to/assembled/three-locks
```

The verifier stages the three files with the Director's own harness. An independently compiled oracle checks the ordinary game executable's exact output, empty stderr, and successful process exit for both a repeated-digit win and a six-guess loss. The existing reference tests then check the individual rules, puzzle generation, and terminal behavior. The verifier chooses a fresh test seed by default. Supply an unsigned 64-bit seed as the second argument to replay the same test run.

For a separate pilot run, build the oracle from trusted Director sources outside the game build. Invoke it with a fresh Director seed and the reviewed game executable or isolated launcher. Any launcher arguments precede the seed appended by the oracle. The launcher must preserve the game's input, output and exit status.

```sh
rustc --edition 2021 director/transcript-oracle.rs -o "$director_workspace/transcript-oracle"
"$director_workspace/transcript-oracle" "$director_seed" "$reviewed_game_or_launcher"
```

The oracle limits each launch to fifteen seconds and bounds the output it reads. The reviewed launcher controls the execution boundary and owns cleanup of its workers.
