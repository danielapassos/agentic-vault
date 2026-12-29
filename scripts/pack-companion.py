"""Build the owner-downloadable companion from an explicit source list only.

The source build uses a fixed file list and uncompressed ZIP entries so
its digest does not depend on the platform compression library.
"""
import argparse
import json
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile, ZipInfo

MODULES = """
__init__ __main__ authenticator authenticator_demo autofill cli consent handoff
device hosted html meta private_code relay report rounds safety standby state
""".split()
TESTS = """
__init__ conftest test_authenticator test_autofill test_hosted test_meta
test_safety test_device test_linux test_private_code test_standby test_state
""".split()
FILES = ["STANDBY.md", "creator-standby@.service", "pyproject.toml", "requirements-tested.txt", "recovery.py", "test_recovery.py"]
FILES += ["LINUX.md","creator-link@.service", "host_runner.py", "linux_setup.py", "linux-runtime.lock"]
FILES += ["creator_access/" + m + ".py" for m in MODULES]
FILES += ["tests/" + m + ".py" for m in TESTS]
parser = argparse.ArgumentParser()
parser.add_argument("source", type=Path)
args = parser.parse_args()
root = args.source.resolve(strict=True)
out = Path(__file__).resolve().parents[1] / "companion" / "Creator-Access.zip"
out.parent.mkdir(exist_ok=True)
buffer = BytesIO()
with ZipFile(buffer, "w") as z:
    manifest = {}
    for path in ["LICENSE", "README.md", *sorted(FILES)]:
        src = out.parent.parent / path if path == "LICENSE" else root / path
        if src.resolve(strict=True) != src or not src.is_file() or src.stat().st_size > 100_000:
            raise ValueError("Unexpected source file")
        loc = path
        name = ZipInfo("Creator-Access/" + loc, (2026, 12, 27, 0, 0, 0))
        name.external_attr = 0o100644 << 16
        data = src.read_text("utf-8").encode()
        if path.startswith("creator_access/") or path.endswith(".service") or path in {"linux_setup.py","host_runner.py","linux-runtime.lock"}:
            manifest[path] = sha256(data).hexdigest()
        z.writestr(name, data, compress_type=ZIP_STORED)
    info = ZipInfo("Creator-Access/linux-release.json", (2026, 12, 27, 0, 0, 0))
    info.external_attr = 0o100644 << 16
    z.writestr(info,(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode(),compress_type=ZIP_STORED)
data = buffer.getvalue()
out.write_bytes(data)
print(f"Wrote {len(FILES)+2} tracked release files, {len(data)} bytes, SHA-256 {sha256(data).hexdigest()}")
