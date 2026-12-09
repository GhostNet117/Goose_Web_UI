"""Spec 044: update Goose Web from the browser - finding the newest release of the configured repository (a local bare
repository stands in for GitHub, so no network is used), the refusals, the exact command line that is started, the
progress shown afterwards, and the admin API with re-authentication."""
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from goose_web import selfupdate as su
from goose_web.__main__ import main as cli

import test_team_profiles as _tp
from test_team_profiles import PW, client_for, sign_in, user

env = _tp.env   # Goose Web is Windows-only (spec 016), like its CI


def git(cwd, *args):
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True,
                       env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
                            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"})
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


@pytest.fixture
def clone(tmp_path, monkeypatch):
    """origin = <tmp>/GhostNet117/Goose_Web_UI.git (its owner/name is the configured repository) with the release tags
    v0.0.1 (lightweight), v9.9.9 (annotated), v10.0.0-rc1 and nightly (not releases); the install = a clone of it."""
    bare = tmp_path / "GhostNet117" / "Goose_Web_UI.git"
    bare.parent.mkdir(parents=True)
    subprocess.run(["git", "init", "--bare", "-q", str(bare)], check=True)
    work = tmp_path / "work"
    work.mkdir()
    git(work, "init", "-q")
    (work / "scripts").mkdir()
    (work / "scripts" / "upgrade.ps1").write_text("# stand-in\n", encoding="utf-8")
    git(work, "add", "-A")
    git(work, "commit", "-q", "-m", "one")
    git(work, "tag", "v0.0.1")
    (work / "README.md").write_text("two\n", encoding="utf-8")
    git(work, "add", "-A")
    git(work, "commit", "-q", "-m", "two")
    git(work, "tag", "-a", "v9.9.9", "-m", "release 9.9.9")
    git(work, "tag", "v10.0.0-rc1")
    git(work, "tag", "nightly")
    git(work, "remote", "add", "origin", str(bare))
    git(work, "push", "-q", "origin", "HEAD:refs/heads/main", "--tags")
    inst = tmp_path / "install"
    subprocess.run(["git", "clone", "-q", "-b", "main", str(bare), str(inst)], check=True)
    assert (inst / "scripts" / "upgrade.ps1").is_file()
    monkeypatch.setattr(su, "install_dir", lambda: inst)
    monkeypatch.setattr(su, "elevated", lambda: False)
    su._last_check.clear()
    su._failed.clear()
    return SimpleNamespace(inst=inst, bare=bare, commit=git(work, "rev-parse", "v9.9.9^{commit}"),
                           tagobj=git(work, "rev-parse", "v9.9.9"))


# ------------------------------------------------------------------ pure helpers
def test_repo_slug_and_versions():
    for url in ("https://github.com/GhostNet117/Goose_Web_UI.git", "https://github.com/GhostNet117/Goose_Web_UI/",
                "git@github-goose-web:GhostNet117/Goose_Web_UI.git", "ssh://git@github.com/GhostNet117/Goose_Web_UI",
                "GhostNet117/Goose_Web_UI", r"C:\tmp/GhostNet117/Goose_Web_UI.git"):
        assert su.repo_slug(url) == "ghostnet117/goose_web_ui", url
    assert su.repo_slug("nothing") == "" and su.repo_slug("") == ""
    assert su.redact_url("https://user:tok@github.com/a/b.git") == "https://***@github.com/a/b.git"
    assert su.parse_version("v1.29.0") == (1, 29, 0) and su.parse_version("1.29.0") == (1, 29, 0)
    assert su.parse_version("v1.2") is None and su.parse_version("v10.0.0-rc1") == (10, 0, 0)


def test_ls_remote_parsing_prefers_the_peeled_commit_and_ignores_other_tags():
    a, b, c = "a" * 40, "b" * 40, "c" * 40
    text = (f"{a}\trefs/tags/v1.0.0\n{b}\trefs/tags/v2.0.0\n{c}\trefs/tags/v2.0.0^{{}}\n"
            f"{a}\trefs/tags/nightly\n{a}\trefs/tags/v3.0.0-rc1\n{a}\trefs/heads/main\nnot a line\n")
    tags = su.parse_ls_remote(text)
    assert tags == {"v1.0.0": a, "v2.0.0": c}
    assert su.newest(tags) == ("v2.0.0", c) and su.newest({}) is None


def test_command_line_is_the_installed_upgrade_script_with_the_commit(env, tmp_path, monkeypatch):
    s, db, pr, c = env
    monkeypatch.setattr(su, "install_dir", lambda: tmp_path)
    cmd = su.command_line(s, commit="d" * 40, log_path=tmp_path / "u.log")
    assert Path(cmd[0]).name.lower() == "powershell.exe" and Path(cmd[0]).is_absolute()
    assert cmd[cmd.index("-File") + 1] == str(tmp_path / "scripts" / "upgrade.ps1")
    assert cmd[cmd.index("-Ref") + 1] == "d" * 40 and "-Detached" in cmd and cmd[cmd.index("-WaitHours") + 1] == "12"
    assert "-Force" not in cmd                                       # never interrupts running chats


# ------------------------------------------------------------------ describe / check
def test_describe_refuses_what_it_cannot_update(env, clone, tmp_path, monkeypatch):
    s, db, pr, c = env
    assert su.describe(s)["supported"] is True
    s.data["update"]["repository"] = "someone/else"
    d = su.describe(s)
    assert d["supported"] is False and "not the configured repository" in d["reason"]
    s.data["update"]["repository"] = "GhostNet117/Goose_Web_UI"
    s.data["update"]["enabled"] = False
    assert "switched off" in su.describe(s)["reason"]
    s.data["update"]["enabled"] = True
    monkeypatch.setattr(su, "install_dir", lambda: tmp_path / "plain")
    (tmp_path / "plain").mkdir()
    assert "not a git clone" in su.describe(s)["reason"]
    monkeypatch.setattr(su, "install_dir", lambda: clone.inst)
    monkeypatch.setattr(su, "elevated", lambda: True)
    assert "elevated" in su.describe(s)["reason"]


def test_check_finds_the_newest_release_and_whether_it_is_newer(env, clone, monkeypatch):
    s, db, pr, c = env
    res = su.check(s, force=True)
    assert res["checked"] and res["available"] and res["error"] == ""
    assert res["latest"]["tag"] == "v9.9.9" and res["latest"]["version"] == "9.9.9"
    assert res["latest"]["commit"] == clone.commit != clone.tagobj      # the commit, not the tag object
    assert su.last_check() is res
    monkeypatch.setattr(su, "__version__", "9.9.9")
    assert su.check(s, force=True)["available"] is False              # same version: nothing to do


def test_check_reports_an_unreachable_repository(env, clone):
    s, db, pr, c = env
    # the same owner/name, but nothing answers there (a repository that is gone or a network that is down)
    git(clone.inst, "remote", "set-url", "origin", str(clone.bare.parent.parent / "gone" / "GhostNet117" /
                                                       "Goose_Web_UI.git"))
    res = su.check(s, force=True)
    assert res["supported"] and not res["checked"] and "could not be asked" in res["error"] and not res["available"]


# ------------------------------------------------------------------ start
def test_start_runs_the_checked_commit_and_records_it(env, clone):
    s, db, pr, c = env
    calls = []
    st = su.start(s, tag="v9.9.9", commit=clone.commit, by="root",
                  launch=lambda cmd: calls.append(cmd) or SimpleNamespace(returncode=0, stdout="Detached", stderr=""))
    assert len(calls) == 1 and calls[0][calls[0].index("-Ref") + 1] == clone.commit
    assert st["to"] == "9.9.9" and st["by"] == "root" and Path(st["log"]).parent == Path(s.system_dir) / "logs"
    assert su.read_state(s)["commit"] == clone.commit and su.status(s)["state"] == "starting"
    with pytest.raises(su.UpdateError, match="already running"):
        su.start(s, tag="v9.9.9", commit=clone.commit, by="root", launch=lambda cmd: SimpleNamespace(returncode=0))


@pytest.mark.parametrize("tag,commit,match", [
    ("v9.9.9", "e" * 40, "not the one this page showed"),
    ("v0.0.1", "e" * 40, "not the one this page showed"),
    ("9.9.9", None, "Choose a release"),
    ("v9.9.9", "nothex", "Choose a release"),
])
def test_start_refuses_anything_but_the_newest_checked_release(env, clone, tag, commit, match):
    s, db, pr, c = env
    with pytest.raises(su.UpdateError, match=match):
        su.start(s, tag=tag, commit=commit if commit is not None else clone.commit, by="root",
                 launch=lambda cmd: pytest.fail("must not launch"))


def test_start_refuses_without_a_newer_release_and_reports_a_failed_launch(env, clone, monkeypatch):
    s, db, pr, c = env
    monkeypatch.setattr(su, "__version__", "99.0.0")
    with pytest.raises(su.UpdateError, match="No release newer"):
        su.start(s, tag="v9.9.9", commit=clone.commit, by="root", launch=lambda cmd: pytest.fail("must not launch"))
    monkeypatch.setattr(su, "__version__", "1.0.0")
    with pytest.raises(su.UpdateError, match="could not be started"):
        su.start(s, tag="v9.9.9", commit=clone.commit, by="root",
                 launch=lambda cmd: SimpleNamespace(returncode=1, stdout="", stderr="Access denied"))
    assert su.status(s)["state"] != "starting"                      # a failed launch is not "running"


def test_signed_tags_only_when_asked(env, clone):
    s, db, pr, c = env
    s.data["update"]["require_signed_tags"] = True
    with pytest.raises(su.UpdateError, match="no valid signature"):
        su.start(s, tag="v9.9.9", commit=clone.commit, by="root", launch=lambda cmd: pytest.fail("must not launch"))


# ------------------------------------------------------------------ status and the outcome audit
def test_status_reads_the_upgrade_log_and_the_outcome_is_audited_once(env, tmp_path):
    s, db, pr, c = env
    log = tmp_path / "u.log"
    log.write_text("[10:00:00] goose-web upgrade in C:\\x (log u.log)\n    noise from git\n"
                   "[10:05:00] Upgraded 1.28.2 -> 1.29.0; healthz OK; backup C:\\b\n", encoding="utf-8")
    su._write_state(s, {"startedAt": 1e10, "by": "root", "from": "1.28.2", "to": "1.29.0", "tag": "v1.29.0",
                        "commit": "a" * 40, "log": str(log), "waitHours": 12})
    st = su.status(s)
    assert st["state"] == "done" and st["result"].startswith("Upgraded 1.28.2 -> 1.29.0")
    assert st["lines"] == ["[10:00:00] goose-web upgrade in C:\\x (log u.log)",
                           "[10:05:00] Upgraded 1.28.2 -> 1.29.0; healthz OK; backup C:\\b"]
    assert su.report_outcome(s, db)["state"] == "done" and su.report_outcome(s, db) is None
    rows = db.query("SELECT action, ok, detail FROM audit WHERE action LIKE 'update.%'")
    assert [(r["action"], r["ok"]) for r in rows] == [("update.done", 1)] and rows[0]["detail"]["to"] == "1.29.0"
    log.write_text("[10:00:00] goose-web upgrade\n[10:01:00] FAILED: goose-web check failed\n", encoding="utf-8")
    su._write_state(s, {**su.read_state(s), "reported": False})
    assert su.status(s)["state"] == "failed" and su.report_outcome(s, db)["state"] == "failed"


# ------------------------------------------------------------------ API and CLI
def test_api_requires_an_administrator_and_the_password(env, monkeypatch):
    s, db, pr, c = env
    su._failed.clear()
    admin = user(db, "root", role="admin")
    started = []
    monkeypatch.setattr(su, "start", lambda settings, **kw: started.append(kw) or
                        {"tag": kw["tag"], "commit": kw["commit"], "from": "1.29.0", "to": "9.9.9"})
    body = {"tag": "v9.9.9", "commit": "a" * 40}
    with client_for(c) as tc:
        h = sign_in(tc, c, admin)
        v = tc.get("/api/admin/update", headers=h).json()
        assert "describe" in v and v["status"]["state"] in ("idle", "starting", "running", "done", "failed", "unknown")
        r = tc.post("/api/admin/update/start", json={**body, "password": "wrong"}, headers=h)
        assert r.status_code == 400 and started == []
        r = tc.post("/api/admin/update/start", json={**body, "password": PW}, headers=h)
        assert r.status_code == 200 and started == [{"tag": "v9.9.9", "commit": "a" * 40, "by": "root"}]
        for _ in range(su.MAX_FAILED_REAUTH):
            tc.post("/api/admin/update/start", json={**body, "password": "wrong"}, headers=h)
        r = tc.post("/api/admin/update/start", json={**body, "password": PW}, headers=h)
        assert r.status_code == 429 and len(started) == 1           # even the right one, for a while
    acts = [(r["action"], r["ok"]) for r in db.query("SELECT action, ok FROM audit WHERE action='update.start'")]
    assert ("update.start", 1) in acts and acts.count(("update.start", 0)) >= su.MAX_FAILED_REAUTH
    m = user(db, "bob")
    with client_for(c) as tc:
        h = sign_in(tc, c, m)
        assert tc.get("/api/admin/update", headers=h).status_code == 403
        assert tc.post("/api/admin/update/start", json={**body, "password": PW}, headers=h).status_code == 403


def test_api_refusal_is_a_conflict_with_the_reason(env, monkeypatch):
    s, db, pr, c = env
    su._failed.clear()
    admin = user(db, "root", role="admin")

    def refuse(settings, **kw):
        raise su.UpdateError("No release newer than 1.29.0 is available.")
    monkeypatch.setattr(su, "start", refuse)
    with client_for(c) as tc:
        h = sign_in(tc, c, admin)
        r = tc.post("/api/admin/update/start", json={"tag": "v9.9.9", "commit": "a" * 40, "password": PW}, headers=h)
        assert r.status_code == 409 and "No release newer" in r.json()["message"]


def test_cli_update_check_and_status(env, clone, capsys):
    s, db, pr, c = env
    cfg = Path(os.environ["GOOSE_WEB_CONFIG"])
    assert cli(["--config", str(cfg), "update", "check"]) == 1      # a newer release exists
    out = capsys.readouterr().out
    assert "newest release: 9.9.9" in out and "is available" in out
    assert cli(["--config", str(cfg), "update", "status"]) == 0
    assert "last update from the browser: idle" in capsys.readouterr().out
