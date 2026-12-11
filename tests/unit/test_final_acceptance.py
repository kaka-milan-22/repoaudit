import asyncio
import hashlib
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from repoaudit.acquisition import Snapshot
from repoaudit.analysis import analyze
from repoaudit.codeql_runner import command
from repoaudit.scanners import capture


def inspect(files):
    return analyze(Snapshot("memory", files=files), "deep")


@pytest.mark.parametrize(
    "body,linked",
    [
        (
            "if flag:\n        x = os.getenv('FIXTURE')\n    else:\n        x = 'plain'\n    logging.info(x)",
            True,
        ),
        (
            "if flag:\n        x = os.getenv('FIXTURE')\n        return\n    logging.info(x)",
            False,
        ),
        (
            "if flag:\n        x = os.getenv('FIXTURE')\n    if flag:\n        return\n    logging.info(x)",
            False,
        ),
        (
            "flag = False\n    if flag:\n        logging.info(os.getenv('FIXTURE'))",
            False,
        ),
    ],
)
def test_branch_join(body, linked):
    r = inspect(
        {
            "check.py": "import logging, os\ndef inspect(flag):\n    x='plain'\n    "
            + body
            + "\n"
        }
    )
    assert (
        any(
            f.sink and f.sink.indicator == "logging" and f.status == "verified"
            for f in r.flows
        )
        == linked
    )


@pytest.mark.parametrize(
    "expression,category",
    [
        (
            "paramiko.Agent().get_keys()[0].sign_ssh_data(b'fixture')",
            "SSH agent signature",
        ),
        (
            "keyring.backends.macOS.Keyring().get_password('unit', 'fixture')",
            "Keychain password",
        ),
        (
            "subprocess.check_output(['/usr/bin/security','find-generic-password','-w'])",
            "Keychain password",
        ),
        (
            "sqlite3.connect('fixtures/Cookies').execute('SELECT encrypted_value FROM cookies').fetchall()",
            "Browser credential record",
        ),
    ],
)
def test_store_source_requires_sink(expression, category):
    source = (
        "import paramiko, keyring, sqlite3, subprocess, logging\ndef inspect():\n    value = "
        + expression
        + "\n"
    )
    local = inspect({"data.py": source})
    assert not any(f.sink for f in local.flows)
    logged = inspect({"data.py": source + "    logging.warning(value)\n"})
    assert any(
        f.data_type == category and f.sink and f.sink.line == 4 for f in logged.flows
    )


def test_agent_identity_enumeration_only():
    r = inspect(
        {
            "check.py": "import paramiko\ndef ids():\n    return paramiko.Agent().get_keys()\n"
        }
    )
    assert any(
        c.id == "RA-STORE-ACCESS" and c.severity == "INFO" for c in r.capabilities
    )
    assert not any(f.sink for f in r.flows)


def test_nested_hook_chain_and_cycles():
    r = inspect(
        {
            "pkg/package.json": json.dumps(
                {
                    "scripts": {
                        "postinstall": "npm run setup",
                        "setup": "sh scripts/stage.sh",
                        "presetup": "npm run setup",
                    }
                }
            ),
            "pkg/scripts/stage.sh": "#!/bin/sh\nnode lib/install.js\n",
            "pkg/lib/install.js": "const sample = 'fixture';",
        }
    )
    rows = r.metadata["npm_lifecycle"]
    assert any(
        row.get("chain") == ["postinstall", "setup", "pkg/scripts/stage.sh"]
        and row.get("target") == "pkg/lib/install.js"
        and row["status"] == "FILE_SELECTED"
        for row in rows
    )
    assert any(row["status"] == "UNRESOLVED" for row in rows)


@pytest.mark.parametrize(
    "file,oid,hooks",
    [
        ("esbuild", "7e54c6fc979b490baba9937b3893d1390473dde2", ["postinstall"]),
        ("run-script", "7cfaaec81966a980b1594a2cddbf62f5dc34fbc4", []),
    ],
)
def test_upstream_manifest_only(file, oid, hooks):
    raw = (
        Path(__file__).parents[1] / "fixtures/upstream-manifests" / (file + ".json")
    ).read_bytes()
    assert hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest() == oid
    rows = inspect({"package.json": raw.decode()}).metadata["npm_lifecycle"]
    assert [r["hook"] for r in rows] == hooks
    if rows:
        assert rows[0]["target"] == "install.js" and rows[0]["status"] == "FILE_ABSENT"


def test_adapter_child_environment(monkeypatch):
    monkeypatch.setenv("REPOAUDIT_UNIT_CANARY", "fixture")
    rc, out = asyncio.run(capture(["/usr/bin/env"], 5))
    assert rc == 0 and set(out.decode().splitlines()) == {
        "HOME=/nonexistent",
        "PATH=" + os.defpath,
    }
    assert asyncio.run(capture(["/bin/pwd"], 5)) == (0, b"/\n")


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS sandbox policy probe")
def test_native_sandbox(tmp_path, monkeypatch):
    work = (tmp_path / "work").resolve()
    work.mkdir()
    canary = work.parent / "harmless-canary"
    canary.write_text("fixture")
    monkeypatch.setenv("REPOAUDIT_UNIT_CANARY", "fixture")
    with (work / "output").open("w+b") as out:
        assert command(["/bin/cat", str(canary)], work, 5, out) != 0
        assert command(["/bin/pwd"], work, 5, out) == 0
        out.seek(0)
        assert out.read().decode().strip() == str(work)
        out.seek(0)
        out.truncate()
        assert command(["/usr/bin/env"], work, 5, out) == 0
        out.seek(0)
        assert b"REPOAUDIT_UNIT_CANARY" not in out.read()
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen(2)
            assert (
                subprocess.run(
                    ["/usr/bin/nc", "-z", "127.0.0.1", str(server.getsockname()[1])],
                    check=False,
                    timeout=5,
                ).returncode
                == 0
            )
            assert (
                command(
                    ["/usr/bin/nc", "-z", "127.0.0.1", str(server.getsockname()[1])],
                    work,
                    5,
                    out,
                )
                != 0
            )


def test_dependency_name_is_not_an_install_hook():
    r = inspect({"package.json": '{"dependencies": {"install": "1"}}'})
    assert not any(f.id == "RA-LIFECYCLE" for f in r.findings)


def test_browser_cookie_value_requires_resolved_promise():
    source = """async function inspect(url) {
  const result = await browser.cookies.get({url});
  fetch(url, {body: result.value});
}
"""
    for code, expected in [(source, True), (source.replace("await ", ""), False)]:
        report = inspect({"check.js": code})
        assert (
            any(f.sink and f.data_type == "Browser cookies" for f in report.flows)
            == expected
        )


@pytest.mark.parametrize(
    "manifest,expected",
    [
        ({}, True),
        ({"gypfile": False}, False),
        ({"scripts": {"preinstall": "echo unit"}}, False),
    ],
)
def test_implicit_native_install(manifest, expected):
    report = inspect({"package.json": json.dumps(manifest), "binding.gyp": "{}"})
    assert (
        any(
            r.get("implicit") and r.get("target") == "binding.gyp"
            for r in report.metadata["npm_lifecycle"]
        )
        == expected
    )
