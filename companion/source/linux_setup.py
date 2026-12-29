"""Prepare a fresh, private Creator Access host on Linux. See LINUX.md.

Preparation needs no privileges, service token or API key. Installation is a
separate operation for the trusted machine's administrator. No command here
enables a service, creates an API session or opens an inbound port.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import io
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import warnings
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parent
BASE = ROOT / "linux-stage"
DEST = Path("/opt/creator-access")
UNITS = ("creator-link@.service", "creator-standby@.service")
ACCOUNT = "creator-access"
PROFILES = ("instagram", "threads", "tiktok")
SYSTEM = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": "/nonexistent"}


class SetupError(Exception):
    """Approved messages without paths, local values or provider errors."""


def require(ok, reason):
    if not ok:
        raise SetupError(reason)


def compatibility():
    require(
        sys.platform == "linux" and sys.implementation.name == "cpython", "Use CPython on Linux."
    )
    require(
        (3, 11) <= sys.version_info[:2] <= (3, 14) and platform.machine() in {"x86_64", "aarch64"},
        "Use 64-bit CPython 3.11–3.14 on x86_64 or ARM64.",
    )
    libc, version = platform.libc_ver()
    require(
        libc == "glibc" and tuple(map(int, version.split(".")[:2])) >= (2, 34),
        "Use glibc 2.34 or newer.",
    )
    require(getattr(sys, "_is_gil_enabled", lambda: True)(), "Use the standard CPython build.")


def private_bytes(path, limit=25_000_000):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, "Unexpected release file.")
        data = f.read(limit + 1)
        require(len(data) == info.st_size, "File changed during verification.")
        return data


def verified_source(root):
    table = json.loads(private_bytes(root / "linux-release.json", 20000))
    required = {"linux-runtime.lock", "host_runner.py", "linux_setup.py", *UNITS}
    require(
        type(table) is dict and required.issubset(table) and "creator_access/standby.py" in table,
        "Use a complete release.",
    )
    source = {}
    for name, digest in table.items():
        require(
            name in required or re.fullmatch(r"creator_access/[a-z_]+\.py", name),
            "Unexpected source path.",
        )
        data = private_bytes(root / name, 200000)
        require(
            hashlib.sha256(data).hexdigest() == digest,
            "Release file changed. Start with a verified download.",
        )
        source[name] = data
    return source


def locks(data):
    expected = {}
    for line in data.decode("utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        name, *hashes = line.split()
        require(
            re.fullmatch(r"[a-z0-9_-]+==[a-zA-Z0-9.]+", name)
            and hashes
            and all(re.fullmatch(r"--hash=sha256:[a-f0-9]{64}", token) for token in hashes),
            "Invalid runtime lock.",
        )
        key = name.replace("-", "_").replace("==", "-")
        require(key not in expected, "Duplicate dependency.")
        expected[key] = {token.split(":")[-1] for token in hashes}
    require(len(expected) == 21, "Incomplete dependency lock.")
    return expected


def wheels(source, directory):
    require(
        not directory.is_symlink() and directory.is_dir(), "Run prepare on the target host first."
    )
    expected = locks(source["linux-runtime.lock"])
    for whl in sorted(directory.iterdir()):
        fields = whl.name.split("-")
        require(len(fields) == 5 and whl.suffix == ".whl", "Unexpected file in the wheel set.")
        ident = "-".join(fields[:2])
        data = private_bytes(whl)
        require(
            ident in expected and hashlib.sha256(data).hexdigest() in expected.pop(ident),
            "Unrecognized or changed wheel. Rebuild the stage.",
        )
        yield data
    require(not expected, "Missing runtime wheel. Rebuild the stage.")


def put(path, data, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as out:
        out.write(data)
        out.flush()
        os.fchmod(out.fileno(), mode)


def build_runtime(source, directory, dest):
    """Only the pinned flat purelib/platlib files. No .pth, scripts or installers."""
    dest.mkdir(mode=0o700)
    for name, data in source.items():
        if name == "host_runner.py" or name.startswith("creator_access/"):
            put(dest / name, data)
    put(dest / "python.version", (sys.implementation.cache_tag + "\n").encode("ascii"))
    for data in wheels(source, directory):
        with ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                p = PurePosixPath(info.filename)
                require(
                    not p.is_absolute()
                    and p.as_posix() == info.filename
                    and ".." not in p.parts
                    and "\\" not in info.filename
                    and not p.parts[0].endswith(".data")
                    and p.suffix not in (".pth", ".pyc")
                    and not stat.S_ISLNK(info.external_attr >> 16)
                    and info.file_size < 40_000_000,
                    "Unsupported wheel layout.",
                )
                put(dest / "packages" / p, archive.read(info))
    for folder, _, _ in os.walk(dest):
        Path(folder).chmod(0o755)


def run_checked(argv, reason):
    result = subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        env=SYSTEM,
        cwd="/",
    )
    require(result.returncode == 0, reason)


def prepare(source, base, wheel_dir=None):
    require(os.geteuid() != 0, "Run prepare as an ordinary user on the target host.")
    require(
        not os.path.lexists(base),
        "An existing stage was preserved. Use a fresh release directory.",
    )
    with tempfile.TemporaryDirectory(prefix=".host-build-", dir=base.parent) as temp:
        build = Path(temp)
        output = build / "wheels"
        output.mkdir()
        put(build / "linux-runtime.lock", source["linux-runtime.lock"])
        cmd = [
            sys.executable,
            "-I",
            "-m",
            "pip",
            "--isolated",
            "download",
            "--disable-pip-version-check",
            "--no-cache-dir",
            "--only-binary=:all:",
            "--require-hashes",
            "--dest",
            str(output),
            "-r",
            str(build / "linux-runtime.lock"),
        ]
        if wheel_dir is not None:
            cmd.extend(["--no-index", "--find-links", str(wheel_dir.resolve(strict=True))])
        else:
            cmd.extend(["--index-url", "https://pypi.org/simple"])
        run_checked(
            cmd, "Wheel preparation failed. Check pip, package availability and the network."
        )
        app = build / "runtime"
        build_runtime(source, output, app)
        run_checked(
            [sys.executable, "-I", "-B", "-S", str(app / "host_runner.py"), "check-runtime"],
            "The runtime self-check failed.",
        )
        put(build / "stamp", stamp())
        # Move only the verified wheel set and the runtime used for offline review.
        build.rename(base)


def stamp():
    return (sys.implementation.cache_tag + "|" + platform.machine() + "\n").encode("ascii")


def administrator():
    require(
        os.geteuid() == 0 and sys.flags.isolated,
        "Use sudo /usr/bin/python3 -I for this admin step.",
    )
    require(Path("/run/systemd/system").is_dir(), "Use a machine booted with systemd.")
    for name in ("systemd-creds", "systemd-sysusers", "systemctl", "runuser"):
        require(
            shutil.which(name, path=SYSTEM["PATH"]),
            "Required systemd or user management tool missing.",
        )
    release = subprocess.check_output(["systemctl", "--version"], env=SYSTEM, cwd="/", text=True)
    require(int(release.split()[1]) >= 252, "Use systemd 252 or newer.")


def install(source):
    import grp
    import pwd

    administrator()
    require(
        private_bytes(BASE / "stamp", 100) == stamp(),
        "Prepare with /usr/bin/python3 on this host first.",
    )
    service_dir = Path("/etc/systemd/system")
    require(
        not any(
            os.path.lexists(p)
            for p in [
                DEST,
                Path("/var/lib/creator-access"),
                *(service_dir / name for name in UNITS),
            ]
        ),
        "An existing installation or state was preserved. Use the manual upgrade procedure.",
    )
    for lookup in (pwd.getpwnam, grp.getgrnam):
        try:
            lookup(ACCOUNT)
        except KeyError:
            continue
        raise SetupError(
            "An account or group already exists. Review ownership before manual installation."
        )
    # Rebuild from the reviewed source and verified wheel bytes. Never run
    # staged scripts, pip, downloaded setup hooks or a user-writable venv as root.
    with tempfile.TemporaryDirectory(dir=DEST.parent, prefix=".creator-install-") as tmp:
        runtime = Path(tmp) / "runtime"
        build_runtime(source, BASE / "wheels", runtime)
        run_checked(
            [
                "systemd-sysusers",
                "--inline",
                'u creator-access - "Creator Access" /var/lib/creator-access /usr/sbin/nologin',
            ],
            "Service account setup failed. Review the host before continuing.",
        )
        acct = pwd.getpwnam(ACCOUNT)
        require(
            acct.pw_uid != 0
            and acct.pw_gid == grp.getgrnam(ACCOUNT).gr_gid
            and acct.pw_shell.endswith("nologin"),
            "Unexpected service identity. Nothing was started.",
        )
        runtime.rename(DEST)
    run_checked(
        [
            "runuser",
            "-u",
            ACCOUNT,
            "--",
            "/usr/bin/python3",
            "-I",
            "-B",
            "-S",
            str(DEST / "host_runner.py"),
            "check-runtime",
        ],
        "Host self-check failed. Inspect the installation. No service was started.",
    )
    for name in UNITS:
        put(service_dir / name, source[name])
    run_checked(
        ["systemctl", "daemon-reload"], "Unit reload failed. The services have not been enabled."
    )


def store_site_token():
    administrator()
    require(
        sys.stdin.isatty() and sys.stderr.isatty() and (DEST / "host_runner.py").is_file(),
        "Use the trusted host terminal after installation.",
    )
    directory = Path("/etc/credstore.encrypted")
    directory.mkdir(mode=0o700, exist_ok=True)
    require(
        not directory.is_symlink()
        and directory.stat().st_uid == 0
        and not directory.stat().st_mode & 0o022,
        "Review encrypted credential directory ownership.",
    )
    path = directory / "creator-site-token"
    require(not os.path.lexists(path), "An existing credential was preserved.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        value = getpass.getpass("Existing private Site service credential (hidden): ")
    require(
        not value.startswith("sk-") and re.fullmatch(r"[A-Za-z0-9._~+/=-]{20,8192}", value),
        "Wrong Site credential format. Nothing was stored.",
    )
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        sealed = Path(tmp) / "credential"
        result = subprocess.run(
            ["systemd-creds", "encrypt", "--name=site-token", "-", str(sealed)],
            input=value.encode("ascii"),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            env=SYSTEM,
            cwd="/",
        )
        require(
            result.returncode == 0 and sealed.is_file(),
            "Encryption unavailable. No credential installed.",
        )
        sealed.chmod(0o600)
        os.link(sealed, path)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("check", "prepare", "install", "seal-site", "host-id"))
    p.add_argument("--wheel-dir", type=Path, help="Existing offline wheel source for prepare")
    p.add_argument("--platform", choices=PROFILES, default="instagram")
    args = p.parse_args()
    try:
        compatibility()
        source = verified_source(ROOT)
        if args.action == "prepare":
            prepare(source, BASE, args.wheel_dir)
            print("Runtime verified. Nothing has been installed or started.")
        elif args.action == "install":
            install(source)
            print("Installed. Both units are disabled. No secrets were added.")
        elif args.action == "seal-site":
            store_site_token()
            print("Encrypted Site credential installed. No service was started.")
        elif args.action == "host-id":
            administrator()
            require(sys.stdout.isatty(), "Use the trusted host terminal.")
            os.execve(
                shutil.which("runuser", path=SYSTEM["PATH"]),
                [
                    "runuser",
                    "-u",
                    ACCOUNT,
                    "--",
                    "/usr/bin/python3",
                    "-I",
                    "-B",
                    "-S",
                    str(DEST / "host_runner.py"),
                    "--state-dir",
                    "/var/lib/creator-access",
                    "host-id",
                    args.platform,
                    "--task",
                    "creator",
                ],
                SYSTEM,
            )
        else:
            locks(source["linux-runtime.lock"])
            print("Release files and Linux architecture verified. No network or system changes.")
        return 0
    except SetupError as problem:
        print(str(problem), file=sys.stderr)
    except (Exception, KeyboardInterrupt):  # noqa: BLE001 - never echo provider or private input
        print(
            "Setup incomplete. Check the host prerequisites privately before continuing.",
            file=sys.stderr,
        )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
