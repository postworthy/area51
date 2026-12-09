#!/usr/bin/env python3
"""Assemble a synthetic OCI graph from two exact public Debian data layers.

The packaging tool only decodes public data archives. No maintainer scripts
or target executables run here. AREA51 imports and reviews the resulting
digest independently before any assignment may use it.
"""
import gzip
import hashlib
import io
import json
import pathlib
import shutil
import subprocess
import sys
import tarfile

PINS = (
    "0dddf90e217e38a6a658881b9ec7e217198487c75b7f82a332b3cbd30834636f",
    "c553b2d0402d0568140934397e8f13ef9596aee56a760dba5bea88248c2a6305",
)


def stage(base, binary, plugin, new):
    index = json.loads((base / "index.json").read_bytes())
    entries = index["manifests"]
    if len(entries) != 1 or entries[0]["platform"] != {"os": "linux", "architecture": "amd64"}:
        raise ValueError("fixture requires a single approved x86-64 Linux base")
    shutil.copytree(base, new)
    blobs = new / "blobs" / "sha256"

    def get_obj(desc):
        alg, digest = desc["digest"].split(":")
        if alg != "sha256" or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("invalid OCI fixture descriptor")
        raw = (blobs / digest).read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest or len(raw) != desc["size"]:
            raise ValueError("changed base descriptor")
        return json.loads(raw)

    def store(raw, media):
        digest = hashlib.sha256(raw).hexdigest()
        with (blobs / digest).open("xb") as stream:
            stream.write(raw)
        return dict(mediaType=media, digest=f"sha256:{digest}", size=len(raw))

    def dump(value):
        return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()

    manifest = get_obj(entries[0])
    config = get_obj(manifest["config"])
    for path, expected in zip((binary, plugin), PINS):
        with path.open("rb") as stream:
            public_package = stream.read(32 * 1024 * 1024 + 1)
        if len(public_package) > 32 * 1024 * 1024 or hashlib.sha256(public_package).hexdigest() != expected:
            raise ValueError("changed analysis payload package")
        # Unpack the bytes we just validated, not a later open of the path.
        layer = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", "-"], input=public_package)
        if not 1 <= len(layer) <= 100 * 1024 * 1024:
            raise ValueError("unexpected pinned analysis layer size")
        config["rootfs"]["diff_ids"].append("sha256:" + hashlib.sha256(layer).hexdigest())
        config.setdefault("history", []).append(dict(created_by="AREA51 pinned synthetic data layer"))
        manifest["layers"].append(store(gzip.compress(layer, mtime=0), "application/vnd.oci.image.layer.v1.tar+gzip"))
    slot = io.BytesIO()
    with tarfile.open(fileobj=slot, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        item = tarfile.TarInfo("run/area51-opaque.elf")
        item.mode = 0o444
        archive.addfile(item)
    layer = slot.getvalue()
    config["rootfs"]["diff_ids"].append("sha256:" + hashlib.sha256(layer).hexdigest())
    config.setdefault("history", []).append(dict(created_by="AREA51 inert analysis input slot"))
    manifest["layers"].append(store(gzip.compress(layer, mtime=0), "application/vnd.oci.image.layer.v1.tar+gzip"))
    manifest["config"] = store(dump(config), "application/vnd.oci.image.config.v1+json")
    desc = store(dump(manifest), "application/vnd.oci.image.manifest.v1+json")
    desc.update(platform=entries[0]["platform"], annotations={"org.opencontainers.image.ref.name": "synthetic-elf-main"})
    (new / "index.json").write_bytes(dump(dict(schemaVersion=2, manifests=[desc])))
    print(desc["digest"])


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit("usage: stage-elf-analysis-fixture.py BASE_LAYOUT PINNED_R2_DEB PINNED_PLUGIN_DEB NEW_LAYOUT")
    stage(*[pathlib.Path(arg).resolve() for arg in sys.argv[1:]])
