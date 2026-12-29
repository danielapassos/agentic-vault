"""Unprivileged Linux release tests. Never modify a machine or contact a provider."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

import linux_setup as setup

ROOT = Path(__file__).resolve().parents[1]


def files(tmp_path):
    release = tmp_path / "app"
    release.mkdir()
    paths = (
        "linux-runtime.lock",
        "linux_setup.py",
        "host_runner.py",
        "creator_access/standby.py",
        *setup.UNITS,
    )
    manifest = {}
    for name in paths:
        path = release / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes((ROOT / name).read_bytes())
        manifest[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    (release / "linux-release.json").write_text(json.dumps(manifest))
    return release


def test_lock_excludes_unapproved_executables_and_development_tools():
    dependencies = setup.locks((ROOT / "linux-runtime.lock").read_bytes())
    assert len(dependencies) == 21
    assert all(
        name.split("-")[0] not in {"pytest", "coverage", "trustme", "ruff"}
        for name in dependencies
    )
    assert all(len(item) == 64 for items in dependencies.values() for item in items)
    assert len(dependencies["pydantic_core-2.50.5"]) == 8


def test_linux_units_are_separate_and_inactive_by_default():
    link, live = ((ROOT / name).read_text() for name in setup.UNITS)
    assert "openai-key" not in link and "--accept-costs" not in link and "link-only" in link
    assert "--linked" in live and "--allow-code" not in live and "live-approved" in live
    for body in (link, live):
        assert "User=creator-access" in body and "UMask=0077" in body
        assert "NoNewPrivileges=yes" in body and "ProtectSystem=strict" in body
        assert "LoadCredentialEncrypted=site-token:" in body
        assert "Environment=" not in body and "EnvironmentFile" not in body
        assert "LimitCORE=0" in body and "MemorySwapMax=0" in body
        assert "ExecStart=/usr/bin/python3 -I -B -S " in body
        assert "Conflicts=" in body and "provision " not in body
    assert (ROOT / "host_runner.py").is_file()


def test_source_integrity_rejects_changed_or_injected_paths(tmp_path):
    root = files(tmp_path)
    assert "creator_access/standby.py" in setup.verified_source(root)
    path = root / "linux-release.json"
    table = json.loads(path.read_bytes())
    path.write_text(json.dumps({**table, "../ignore": "0"}))
    with pytest.raises(setup.SetupError, match="Unexpected source"):
        setup.verified_source(root)
    path.write_text(json.dumps(table))
    (root / "creator_access/standby.py").write_bytes(b"not the release")
    with pytest.raises(setup.SetupError, match="changed"):
        setup.verified_source(root)


def test_existing_stage_rejected_before_install_or_download(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)

    def reject(*a, **kw):
        pytest.fail("No subprocess permitted")

    monkeypatch.setattr(subprocess, "run", reject)
    root = files(tmp_path)
    with pytest.raises(setup.SetupError, match="preserved"):
        setup.prepare(setup.verified_source(root), root)
    assert (root / "linux_setup.py").exists()
    with pytest.raises(setup.SetupError, match="admin"):
        setup.administrator()


def test_fake_wheel_and_forged_release_rejected(tmp_path):
    root = files(tmp_path)
    source = setup.verified_source(root)
    wheel_dir = tmp_path / "wheels"
    wheel_dir.mkdir()
    with pytest.raises(setup.SetupError, match="Missing"):
        list(setup.wheels(source, wheel_dir))
    (wheel_dir / "httpx-0.29.0-py3-none-any.whl").write_bytes(b"test")
    with pytest.raises(setup.SetupError, match="changed"):
        list(setup.wheels(source, wheel_dir))


@pytest.mark.parametrize(
    "path",
    ["../escape", "/tmp/test", "package/surprise.pth", "abc.data/scripts/secret", r"ABC\bad"],
)
def test_wheel_extraction_refuses_scripts_and_unexpected_paths(tmp_path, path, monkeypatch):
    file = tmp_path / "bad.whl"
    with ZipFile(file, "w") as archive:
        archive.writestr(path, b"blocked")
    monkeypatch.setattr(setup, "wheels", lambda *_: [file.read_bytes()])
    with pytest.raises(setup.SetupError, match="Unsupported"):
        setup.build_runtime({}, tmp_path, tmp_path / "runtime")
    assert not (tmp_path / "runtime" / "escape").exists()


def test_release_assembles_only_selected_files(tmp_path, monkeypatch):
    file = tmp_path / "wheel.zip"
    with ZipFile(file, "w") as archive:
        archive.writestr("sample/library.py", b"offline")
    monkeypatch.setattr(setup, "wheels", lambda *_: [file.read_bytes()])
    rt = tmp_path / "runtime"
    setup.build_runtime({"creator_access/standby.py": b"ok", "unrelated": b"no"}, tmp_path, rt)
    assert (rt / "packages/sample/library.py").read_bytes() == b"offline"
    assert (rt / "creator_access/standby.py").read_bytes() == b"ok"
    assert (rt / "python.version").read_text().strip() == sys.implementation.cache_tag
    assert not (rt / "unrelated").exists()
    assert not any(p.stat().st_mode & 0o022 for p in rt.rglob("*"))


def test_no_credential_prompt_without_an_interactive_admin_terminal(monkeypatch):
    monkeypatch.setattr(setup, "administrator", lambda: None)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    monkeypatch.setattr("getpass.getpass", lambda *_: pytest.fail("Refuse stdin"))
    with pytest.raises(setup.SetupError, match="terminal"):
        setup.store_site_token()
