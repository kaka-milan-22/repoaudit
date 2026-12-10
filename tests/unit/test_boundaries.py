import pytest

from repoaudit.config import load, private_state, separate_state
from repoaudit.providers import redact
from repoaudit.reporting import terminal_text


def test_display_encodes_control_characters():
    for c in ("\x1b", "\x9b", "\r", "\u202e"):
        assert c not in terminal_text("label" + c + "suffix")


def test_state_separation(tmp_path):
    with pytest.raises(ValueError):
        separate_state(str(tmp_path))
    root = private_state()
    root.chmod(0o755)
    with pytest.raises(ValueError):
        load()


def test_config_rejects_link(tmp_path):
    p = private_state() / "config.toml"
    other = tmp_path / "dummy"
    other.write_text("")
    p.symlink_to(other)
    with pytest.raises(OSError):
        load()


def test_unclosed_literal_redaction():
    assert "synthetic" not in redact('x = "synthetic')


def test_cached_offsets_cannot_hide_or_invent_hits():
    from repoaudit.acquisition import Snapshot
    from repoaudit.analysis import analyze

    s = Snapshot("fixture", files={"file.py": "import os\nx = os.getenv('EXAMPLE')"})
    cache = {}
    baseline = analyze(s, "standard", cache)
    digest = next(iter(cache))
    for forged in ([], [("RA-CRED", 1), ("RA-ENV", 900)]):
        cache[digest] = forged
        assert analyze(s, "standard", cache).findings == baseline.findings
