# Review the AREA51 release candidate

This bundle contains the exact `73546aad` frozen source, both synthetic packages, both protected-format synthetic rehearsal packages, their signed records, the paired verification evidence, and the [Linux operator manual](../man/man1/area51.1). The bundle has no live Director database or operational credentials.

1. Obtain the expected SHA-256 of the outer tar, the reviewer and publisher public keys, and the exact protected receipt digests through the agreed review channels. Obtain an AREA51 verifier through a trusted route. The `captured-review-pins` directory records candidate-run provenance for comparison during review. It is a record supplied by the candidate's runner.
2. Check the outer tar before extracting it into a new private directory. On Linux run `sha256sum area51-73546aad-review.tar`. On macOS use `shasum -a 256 area51-73546aad-review.tar`. Compare the value with the expected SHA-256.
3. Extract with `tar -xf area51-73546aad-review.tar` and change into `area51-73546aad-review`. Run the verification script with the absolute paths to the trusted executable and the separately obtained pin directory.

   ```sh
   sh docs/verification/verify-review-bundle.sh /absolute/path/to/area51 /absolute/path/to/review-pins
   ```

   The script checks the portable inventory and the signatures of all four archives. The pin directory uses the filenames shown in `target/area51-final-73546aad/captured-review-pins`. Keep your private signing keys outside both directories.

4. Read `target/area51-final-73546aad/independent-review/review-bindings.json`, then compare the host outcomes and evidence index with the raw logs and the [eight acceptance criteria](../../GOALS/AREA51-MVP.md#acceptance). The [security test report](../../SECURITY_TEST_REPORT.md#verified-73546aad-pair) records timing, skipped or failed cases, and scope limits. The original evidence manifests preserve their historical paths. `REVIEW-BUNDLE.sha256` binds the same file contents at portable bundle paths.
5. Complete the unsigned `director-review-draft.md` in the candidate's `independent-review` directory. Record your identity, the trusted pins, the exact scope reviewed, the remaining gaps and your decision. Deliver the signed review separately through the agreed review channel. A synthetic qualification review does not authorize activation of a protected deployment.
