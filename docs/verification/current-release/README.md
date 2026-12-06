# Verify the current AREA51 candidate

Use the portable review tar recorded in the handoff notes. Obtain its expected SHA-256, the trusted AREA51 verifier and both hosts' public trust material separately from the bundle. The extracted captured runner pins are present for comparison only. The `review-pins` directory needs these exact names for each platform prefix, `linux` and `macos`.

| Filename suffix | Independent input |
| --- | --- |
| `-publisher.pub` | Synthetic package publisher public key |
| `-reviewer.pub` | Synthetic handoff reviewer public key |
| `-protected-publisher.pub` | Protected-format rehearsal publisher public key |
| `-protected-release-sha256` | Expected protected-format release receipt SHA-256, not the archive digest |

Check the tar with `sha256sum` on Linux or `shasum -a 256` on macOS before extracting it into a new private directory. Start at `REVIEW-START.md` if present. It names the exact bundle candidate, its raw evidence and its unsigned review draft. From the extracted `area51-*-review` directory, run the following using your independently obtained files.

```sh
sh docs/verification/current-release/verify.sh /absolute/path/to/area51 /absolute/path/to/review-pins
```

The verifier checks the portable manifest, matching Linux and Mac completion records, and the recorded Native rehearsal on both hosts. It authenticates the synthetic and protected-format archive pairs for the exact source. Review the retained log index and per-host conformance records alongside the [eight acceptance criteria](../../../GOALS/AREA51-MVP.md#acceptance). See the [security test report](../../../SECURITY_TEST_REPORT.md) for the scope and limits of the checks. Open the [Linux operator manual](../../man/man1/area51.1) with `man -l docs/man/man1/area51.1`.

After authenticating the bundle, replay its raw-log index from the extracted directory. Set `$candidate` to the extracted `target/area51-final-*` evidence directory for the exact review. This check runs only the indexer matching the reviewed source inventory and compares its output with the archived index.

```sh
python3 -I docs/verification/current-release/replay-index.py "$candidate" "$reviewed_source" "$reviewed_transfer"
```

Copy `director-review-draft.md` from the candidate's `independent-review` directory to a separate review workspace, then complete and sign the copy using your review process. Do not edit the hashed template or any other bundled file. The exact decision should state the reviewer and date, full source and transfer SHA-256, policy version, four archive SHA-256 values, exact outer tar and review manifest SHA-256 values, any follow-up evidence digests relied on, the provenance of the trusted pins, outstanding gates and decision. Review of synthetic deployments supplies evidence for release qualification. Protected activation requires independent operational evidence and explicit authorization.
