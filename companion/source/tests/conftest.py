"""Offline suite. No real credentials, public DNS or non-loopback sockets."""

import ipaddress
import socket
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in (
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "OPENAI_LOG",
        "OPENAI_PROJECT_ID",
        "OPENAI_ORG_ID",
        "CREATOR_TOKEN_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    for name in ("THREADS", "INSTAGRAM"):
        for field in ("APP_ID", "APP_SECRET", "REDIRECT_URI", "USERNAME"):
            monkeypatch.delenv(name + "_" + field, raising=False)
    connect = socket.socket.connect
    dns = socket.getaddrinfo

    def local(host):
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return host == "localhost"

    def deny_remote(sock, address):
        if (
            sock.family == socket.AF_UNIX
            and isinstance(address, str)
            and Path(address).resolve().is_relative_to(tmp_path)
        ):
            return connect(sock, address)
        assert isinstance(address, tuple) and local(address[0]), (
            "Remote connections disabled during tests"
        )
        return connect(sock, address)

    def deny_remote_dns(host, *args, **kwargs):
        assert local(host), "Public DNS disabled during tests"
        return dns(host, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", deny_remote)
    monkeypatch.setattr(socket, "getaddrinfo", deny_remote_dns)
