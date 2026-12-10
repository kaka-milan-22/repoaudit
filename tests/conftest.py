import socket

import pytest


@pytest.fixture(autouse=True)
def isolation(monkeypatch, tmp_path):
    def blocked(*args, **kwargs):
        raise AssertionError("test attempted external network access")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setenv("REPOAUDIT_HOME", str(tmp_path / "state"))
