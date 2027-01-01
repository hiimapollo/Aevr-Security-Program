"""Pipe locked Cargo metadata here. Emit only allowlisted public fields."""
import hashlib
import json
from pathlib import Path
import sys
import tomllib

lock = Path("Cargo.lock").read_bytes()
packages = tomllib.loads(lock.decode())["package"]
metadata = json.load(sys.stdin)
resolved = {(p["name"], p["version"]): p for p in metadata["packages"]}
if len(packages) != len(resolved):
    raise ValueError("unexpected package graph")
records = []
for item in packages:
    package = resolved[item["name"], item["version"]]
    if item["name"] == "aevr" and package["source"] is None:
        version = item["version"]
        continue
    source = "registry+https://github.com/rust-lang/crates.io-index"
    if package["source"] != source or item["source"] != source or not package["license"]:
        raise ValueError("unreviewed origin or missing license")
    root = Path(package["manifest_path"]).parent
    archive = root.parents[2] / "cache" / root.parent.name / (root.name + ".crate")
    with archive.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != item["checksum"]:
            raise ValueError("archive mismatch")
    records.append(dict(name=item["name"], version=item["version"], registry="crates.io",
                        sha256=item["checksum"], declared_license=package["license"]))
print(json.dumps(dict(schema=1, component="aevr", version=version, project_license="pending",
                      scope="Cargo.lock including target-specific and build dependencies",
                      lock_sha256=hashlib.sha256(lock).hexdigest(), packages=records),
                 sort_keys=True, indent=2))
