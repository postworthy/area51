#!/usr/bin/env python3
"""Verify protected entry-point denials with signed synthetic declarations."""

from pathlib import Path
import socket
import subprocess
import sys


def verify(cli, publisher, fixture, scratch, host):
    review = fixture / f"{host}-review.json"
    signature = fixture / f"{host}-review.sig"
    wrong_signature = scratch / "bad-signature"
    altered = bytearray(signature.read_bytes())
    altered[-1] ^= 1
    wrong_signature.write_bytes(altered)
    state = scratch / "unused-director"
    profiles = scratch / "unused-profiles"
    reviewer = fixture / "reviewer.pub"
    crossed_reviewer = fixture / "crossed-reviewer.pub"

    def deny(mode, key, proof, expected, consent=True):
        app, authority = socket.socketpair()
        with app, authority:
            descriptor = str(app.fileno())
            common = [publisher, key, review, proof, review, "--authority-fd", descriptor]
            if mode == "verify":
                arguments = [cli, "admission", "verify-deployment", state, *common]
            else:
                consent_arg = "--accept-provider-usage-without-hard-cap" if consent else "--invalid-consent"
                arguments = [cli, "commission", "protected-run", state, "1", "1", profiles,
                             "synthetic-test", "synthetic-test-model", "1", "1", *common, consent_arg]
            result = subprocess.run(arguments, pass_fds=(app.fileno(),), capture_output=True,
                                    timeout=10, env={"PATH": "/usr/bin:/bin"})
            app.close()
            authority.settimeout(3)
            assert authority.recv(1) == b"", "Authority channel received data"
            assert result.returncode == 1 and result.stdout == b"", result
            assert expected in result.stderr, result.stderr
            assert not state.exists() and not profiles.exists()
            print(f"{mode}: {result.stderr.decode().strip()}; zero authority bytes or state")

    for route in ("verify", "commission"):
        deny(route, reviewer, signature, b"invalid protected deployment document or purpose")
        deny(route, reviewer, wrong_signature, b"invalid protected deployment reviewer signature")
        deny(route, crossed_reviewer, signature, b"invalid protected deployment reviewer signature")
    deny("commission", reviewer, signature, b"explicit provider usage consent", consent=False)


if __name__ == "__main__":
    cli, public, fixture, scratch, platform = sys.argv[1:]
    verify(Path(cli), Path(public), Path(fixture), Path(scratch), platform)
