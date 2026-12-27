"""Checks the Rust core's release archives against native.json and extracts each platform's C
library into <out>/<platform>/<file>, as the Gradle build's pqca.nativeDir expects.

    python3 -I ci/native-libraries.py native.json <archives> <out>
"""
import hashlib
import json
import pathlib
import sys
import tarfile

FILES = {"windows": "pqc_agility.dll", "macos": "libpqc_agility.dylib"}

native, archives, out = (pathlib.Path(a) for a in sys.argv[1:4])
spec = json.loads(native.read_text())
release = spec["release"].removeprefix("v")
if len(spec["sha256"]) != 7:
    sys.exit("native.json lacks a platform's SHA-256")
for plat, want in sorted(spec["sha256"].items()):
    archive = archives / f"pqc-agility-c-{release}-{plat}.tar.gz"
    got = hashlib.sha256(archive.read_bytes()).hexdigest()
    if got != want:
        sys.exit(f"{archive.name}: SHA-256 {got}, native.json lists {want}")
    lib = next((f for k, f in FILES.items() if k in plat), "libpqc_agility.so")
    with tarfile.open(archive) as t:
        members = [m for m in t.getmembers() if m.isfile() and m.name.rsplit("/", 1)[-1] == lib]
        if len(members) != 1:
            sys.exit(f"{archive.name}: expected one {lib}")
        target = out / plat / lib
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(t.extractfile(members[0]).read())
    print(f"{plat}: archive SHA-256 checked, {lib} extracted")
