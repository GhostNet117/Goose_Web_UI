"""Spec 046 C: one place to update both halves, and force when the administrator says so."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from goose_web import gooseupdate as GU
from goose_web import selfupdate as SU
from goose_web import updates as UP

import test_team_profiles as _tp
from test_team_profiles import user

env = _tp.env

# The Windows goose updater: the box's installer script (goose_update.script), the program folder GOOSE_DIR (P16) and
# its PowerShell launcher. The Linux updater (spec 049) has neither; it is tested in test_goose_update_linux.py.
windows_goose = pytest.mark.skipif(not GU.IS_WINDOWS, reason="the Windows goose installer (goose_update.script, "
                                   "PowerShell launcher); Linux: tests/test_goose_update_linux.py")


# ----------------------------------------------------------------------------- what each product describes
def test_describe_lists_both_products(env):
    s, db, pr, c = env
    d = UP.describe(s)
    assert d["products"] == ["web", "goose"]
    assert "supported" in d["web"] and "supported" in d["goose"]
    # Windows: the program folder GOOSE_DIR (P16); Linux (spec 049): the folder of goose.binary, the file it replaces
    assert d["goose"]["programDir"] == (GU.GOOSE_DIR if GU.IS_WINDOWS else os.path.dirname(GU.linux_binary_target(s)))


@windows_goose
def test_goose_is_not_supported_without_an_installer(env, monkeypatch):
    s, db, pr, c = env
    monkeypatch.setattr(GU, "DEFAULT_SCRIPT", "")
    d = UP.describe(s)
    assert d["goose"]["supported"] is False
    assert "goose_update.script" in d["goose"]["reason"]


def test_goose_is_not_supported_when_the_program_dir_is_not_writable(env, monkeypatch, tmp_path):
    s, db, pr, c = env
    script = tmp_path / "install.ps1"
    script.write_text("# fake", encoding="utf-8")
    s.data.setdefault("goose_update", {})["script"] = str(script)
    monkeypatch.setattr(GU, "GOOSE_DIR", str(tmp_path / "nope"))
    if not GU.IS_WINDOWS:   # spec 049: goose.binary's own folder, and no root-owned worker to replace it instead
        s.data["goose"] = {**s.data.get("goose", {}), "binary": str(tmp_path / "nope" / "goose")}
        monkeypatch.setattr(GU, "linux_worker_config", lambda: {"installed": False, "binary": "", "repo": ""})
    d = UP.describe(s)
    assert d["goose"]["supported"] is False
    assert ("P16" if GU.IS_WINDOWS else "worker is not installed") in d["goose"]["reason"]


# ----------------------------------------------------------------------------- the forced command lines
def test_web_command_line_without_force_waits(env, tmp_path):
    s, db, pr, c = env
    line = SU.command_line(s, commit="a" * 40, log_path=tmp_path / "u.log")
    assert "-Force" not in line
    assert "-WaitHours" in line and "-Detached" in line
    assert line[-1] == str(tmp_path / "u.log")


def test_web_command_line_with_force(env, tmp_path):
    s, db, pr, c = env
    line = SU.command_line(s, commit="a" * 40, log_path=tmp_path / "u.log", force=True)
    assert "-Force" in line
    assert line.index("-Force") < line.index("-WaitHours")


@windows_goose
def test_goose_command_line_pins_the_version(env, tmp_path, monkeypatch):
    s, db, pr, c = env
    script = tmp_path / "install-goose.ps1"
    script.write_text("# fake", encoding="utf-8")
    s.data.setdefault("goose_update", {})["script"] = str(script)
    line = GU.command_line(s, version="1.62.0", log_path=tmp_path / "g.log")
    assert str(script) in line
    assert "-Version" in line and line[line.index("-Version") + 1] == "1.62.0"
    assert "-Force" not in line
    forced = GU.command_line(s, version="1.62.0", log_path=tmp_path / "g.log", force=True)
    assert "-Force" in forced


# ----------------------------------------------------------------------------- refusal before anything runs
def test_goose_start_refuses_without_writable_program_dir(env, monkeypatch, tmp_path):
    s, db, pr, c = env
    script = tmp_path / "install.ps1"
    script.write_text("# fake", encoding="utf-8")
    s.data.setdefault("goose_update", {})["script"] = str(script)
    monkeypatch.setattr(GU, "GOOSE_DIR", str(tmp_path / "missing"))
    if not GU.IS_WINDOWS:   # spec 049: goose.binary's own folder, and no root-owned worker to replace it instead
        s.data["goose"] = {**s.data.get("goose", {}), "binary": str(tmp_path / "missing" / "goose")}
        monkeypatch.setattr(GU, "linux_worker_config", lambda: {"installed": False, "binary": "", "repo": ""})
    started = []
    with pytest.raises(GU.GooseUpdateError) as e:
        GU.start(s, version="9.9.9", by="admin", launch=lambda cmd: started.append(cmd))
    assert ("P16" if GU.IS_WINDOWS else "worker is not installed") in str(e.value)
    assert started == []          # nothing ran


def test_goose_start_refuses_an_unknown_version_shape(env):
    s, db, pr, c = env
    with pytest.raises(GU.GooseUpdateError):
        GU.start(s, version="latest", by="admin", launch=lambda cmd: None)


def test_goose_start_refuses_when_the_check_disagrees(env, monkeypatch, tmp_path):
    s, db, pr, c = env
    script = tmp_path / "install.ps1"
    script.write_text("# fake", encoding="utf-8")
    s.data.setdefault("goose_update", {})["script"] = str(script)
    monkeypatch.setattr(GU, "GOOSE_DIR", str(tmp_path))
    monkeypatch.setattr(GU, "check", lambda settings, force=False: {
        "latest": {"version": "1.62.0"}, "available": True, "current": "1.61.1", "error": ""})
    started = []
    with pytest.raises(GU.GooseUpdateError):
        GU.start(s, version="1.63.0", by="admin", launch=lambda cmd: started.append(cmd))
    assert started == []


def test_goose_start_refuses_when_not_newer(env, monkeypatch, tmp_path):
    s, db, pr, c = env
    script = tmp_path / "install.ps1"
    script.write_text("# fake", encoding="utf-8")
    s.data.setdefault("goose_update", {})["script"] = str(script)
    monkeypatch.setattr(GU, "GOOSE_DIR", str(tmp_path))
    monkeypatch.setattr(GU, "check", lambda settings, force=False: {
        "latest": {"version": "1.61.1"}, "available": False, "current": "1.61.1", "error": ""})
    with pytest.raises(GU.GooseUpdateError):
        GU.start(s, version="1.61.1", by="admin", launch=lambda cmd: None)


@windows_goose
def test_goose_start_runs_the_pinned_installer(env, monkeypatch, tmp_path):
    s, db, pr, c = env
    script = tmp_path / "install.ps1"
    script.write_text("# fake", encoding="utf-8")
    s.data.setdefault("goose_update", {})["script"] = str(script)
    monkeypatch.setattr(GU, "GOOSE_DIR", str(tmp_path))
    monkeypatch.setattr(GU, "check", lambda settings, force=False: {
        "latest": {"version": "1.62.0"}, "available": True, "current": "1.61.1", "error": ""})
    seen = {}

    class _P:
        returncode = 0
        stdout = "started"
        stderr = ""
    st = GU.start(s, version="1.62.0", by="admin", force=True,
                  launch=lambda cmd: (seen.setdefault("cmd", cmd), _P())[1])
    assert seen["cmd"][seen["cmd"].index("-Version") + 1] == "1.62.0"
    assert "-Force" in seen["cmd"]
    assert st["force"] is True and st["to"] == "1.62.0"
    assert GU.status(s)["state"] == "running"


@windows_goose
def test_goose_start_records_a_launch_failure(env, monkeypatch, tmp_path):
    s, db, pr, c = env
    script = tmp_path / "install.ps1"
    script.write_text("# fake", encoding="utf-8")
    s.data.setdefault("goose_update", {})["script"] = str(script)
    monkeypatch.setattr(GU, "GOOSE_DIR", str(tmp_path))
    monkeypatch.setattr(GU, "check", lambda settings, force=False: {
        "latest": {"version": "1.62.0"}, "available": True, "current": "1.61.1", "error": ""})

    class _P:
        returncode = 1
        stdout = "access denied"
        stderr = ""
    with pytest.raises(GU.GooseUpdateError) as e:
        GU.start(s, version="1.62.0", by="admin", launch=lambda cmd: _P())
    assert "access denied" in str(e.value)
    assert GU.status(s)["state"] == "failed"


# ----------------------------------------------------------------------------- one at a time, both products
@windows_goose
def test_a_running_goose_update_refuses_a_second(env, monkeypatch, tmp_path):
    s, db, pr, c = env
    script = tmp_path / "install.ps1"
    script.write_text("# fake", encoding="utf-8")
    s.data.setdefault("goose_update", {})["script"] = str(script)
    monkeypatch.setattr(GU, "GOOSE_DIR", str(tmp_path))
    monkeypatch.setattr(GU, "check", lambda settings, force=False: {
        "latest": {"version": "1.62.0"}, "available": True, "current": "1.61.1", "error": ""})

    class _P:
        returncode = 0
        stdout = ""
        stderr = ""
    GU.start(s, version="1.62.0", by="admin", launch=lambda cmd: _P())
    with pytest.raises(GU.GooseUpdateError):
        GU.start(s, version="1.62.0", by="admin", launch=lambda cmd: _P())


def test_updates_start_routes_to_the_right_product(env, monkeypatch, tmp_path):
    s, db, pr, c = env
    called = {}
    monkeypatch.setattr(SU, "start", lambda settings, **kw: called.setdefault("web", kw) or {"tag": "v9", "to": "9"})
    monkeypatch.setattr(GU, "start", lambda settings, **kw: called.setdefault("goose", kw) or {"to": "9"})
    UP.start(s, product="web", by="a", force=True, tag="v9.0.0", commit="b" * 40)
    assert called["web"]["force"] is True and called["web"]["tag"] == "v9.0.0"
    UP.start(s, product="goose", by="a", force=False, version="1.62.0")
    assert called["goose"]["version"] == "1.62.0" and called["goose"]["force"] is False
    with pytest.raises(UP.UpdatesError):
        UP.start(s, product="everything", by="a")


def test_updates_start_never_lets_a_request_choose_the_commit(env, monkeypatch):
    """The version comes from the product's own check; a request can only name which product, never where code
    comes from."""
    s, db, pr, c = env
    got = {}
    monkeypatch.setattr(SU, "start", lambda settings, **kw: got.update(kw) or {"tag": "v9"})
    UP.start(s, product="web", by="a", tag="v9.0.0", commit="c" * 40, href="https://evil.example/x")
    assert "href" not in got


# ----------------------------------------------------------------------------- finish/audit
def test_finish_marks_done_and_audits_once(env, monkeypatch, tmp_path):
    s, db, pr, c = env
    log = tmp_path / "g.log"
    log.write_text("[1] installing\ngoose 1.62.0 FINISHED\n", encoding="utf-8")
    st = {"startedAt": 1.0, "by": "admin", "from": "1.61.1", "to": "1.62.0", "log": str(log), "reported": False}
    GU._write_state(s, st)
    monkeypatch.setattr(GU, "_binary_version", lambda b: "1.62.0")
    out = GU.report_outcome(s, db)
    assert out and out["ok"] is True
    assert db.one("SELECT * FROM audit WHERE action='update.goose.done'") is not None
    assert GU.report_outcome(s, db) is None          # once
