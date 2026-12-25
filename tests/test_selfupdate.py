"""Spec 044: update Goose Web from the browser - finding the newest release of the configured repository (a local bare
repository stands in for GitHub, so no network is used), the refusals, the exact command line that is started, the
progress shown afterwards, and the admin API with re-authentication."""
import json
import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from goose_web import selfupdate as su
from goose_web.__main__ import main as cli

import test_team_profiles as _tp
from test_team_profiles import PW, client_for, sign_in, user

env = _tp.env   # the shared fixture; Goose Web runs on Windows and Linux (spec 048), and so do these tests


def git(cwd, *args):
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True,
                       env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
                            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"})
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


@pytest.fixture
def clone(env, tmp_path, monkeypatch):
    """origin = <tmp>/GhostNet117/Goose_Web_UI.git (its owner/name is the configured repository) with the release tags
    v0.0.1 (lightweight), v9.9.9 (annotated), v10.0.0-rc1 and nightly (not releases); the install = a clone of it.
    A local path has no host, so these tests set update.host to "*" (the default github.com refuses it: tested
    below)."""
    env[0].data["update"]["host"] = "*"
    bare = tmp_path / "GhostNet117" / "Goose_Web_UI.git"
    bare.parent.mkdir(parents=True)
    subprocess.run(["git", "init", "--bare", "-q", str(bare)], check=True)
    work = tmp_path / "work"
    work.mkdir()
    git(work, "init", "-q")
    (work / "scripts").mkdir()
    (work / "scripts" / "upgrade.ps1").write_text("# stand-in\n", encoding="utf-8")
    (work / "scripts" / "upgrade.sh").write_text("# stand-in\n", encoding="utf-8")   # Linux: describe() needs it (spec 048)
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
                "git@example-alias:GhostNet117/Goose_Web_UI.git", "ssh://git@github.com/GhostNet117/Goose_Web_UI",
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
    if su.IS_WINDOWS:
        assert Path(cmd[0]).name.lower() == "powershell.exe" and Path(cmd[0]).is_absolute()
        assert cmd[cmd.index("-File") + 1] == str(tmp_path / "scripts" / "upgrade.ps1")
    else:                                     # spec 048: scripts/upgrade.sh under the system's own bash
        assert Path(cmd[0]).name == "bash" and Path(cmd[0]).is_absolute()
        assert cmd[1] == str(tmp_path / "scripts" / "upgrade.sh")
    assert cmd[cmd.index("-Ref") + 1] == "d" * 40 and "-Detached" in cmd and cmd[cmd.index("-WaitHours") + 1] == "12"
    assert "-Force" not in cmd                                       # never interrupts running chats


def test_origin_host_only_the_configured_host_counts(tmp_path, monkeypatch):
    """Independent review 2026-12-08 (A7): the same owner/name elsewhere is not the configured repository."""
    monkeypatch.setattr(su.Path, "home", staticmethod(lambda: tmp_path / "no-home"))   # not this machine's ssh config
    assert su.origin_host("https://github.com/GhostNet117/Goose_Web_UI.git") == "github.com"
    assert su.origin_host("ssh://git@github.com/GhostNet117/Goose_Web_UI") == "github.com"
    assert su.origin_host("git@github.com:GhostNet117/Goose_Web_UI.git") == "github.com"
    assert su.origin_host("https://evil.example/GhostNet117/Goose_Web_UI") == "evil.example"
    assert su.origin_host("git@evil.example:GhostNet117/Goose_Web_UI.git") == "evil.example"
    for local in (r"C:\x\GhostNet117\Goose_Web_UI.git", r"\\fileserver\share\GhostNet117\Goose_Web_UI",
                  "file:///C:/x/GhostNet117/Goose_Web_UI", "/srv/git/GhostNet117/Goose_Web_UI.git"):
        assert su.origin_host(local) == "", local
    # re-review (R6): git connects to evil.example for these, whatever a naive parser reads
    for trick in ("https://evil.example#@github.com/GhostNet117/Goose_Web_UI",
                  "https://evil.example?@github.com/GhostNet117/Goose_Web_UI",
                  "https://evil.example\\@github.com/GhostNet117/Goose_Web_UI",
                  "https://evil.example @github.com/GhostNet117/Goose_Web_UI"):
        assert su.origin_host(trick) == "", trick
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "config").write_text("Host other\n  HostName evil.example\nHost gw-alias\n  HostName github.com\n",
                                          encoding="utf-8")
    monkeypatch.setattr(su.Path, "home", staticmethod(lambda: home))
    assert su.origin_host("git@gw-alias:GhostNet117/Goose_Web_UI.git") == "github.com"   # an SSH alias of github.com
    assert su.origin_host("git@other:GhostNet117/Goose_Web_UI.git") == "evil.example"
    # third review (F4): ssh:// goes through ~/.ssh/config too; git's remote-helper form names no host
    assert su.origin_host("ssh://git@other/GhostNet117/Goose_Web_UI") == "evil.example"
    assert su.origin_host("ssh://git@gw-alias/GhostNet117/Goose_Web_UI") == "github.com"
    assert su.origin_host("git+ssh://git@other/GhostNet117/Goose_Web_UI") == "evil.example"
    assert su.origin_host("https://other/GhostNet117/Goose_Web_UI") == "other"        # https never reads ssh's config
    assert su.origin_host("github.com::GhostNet117/Goose_Web_UI") == ""
    assert su.origin_host("ext::ssh -i key github.com %S GhostNet117/Goose_Web_UI") == ""
    # fourth review (N3): only https and ssh name the host git really talks to
    for other in ("http://github.com/GhostNet117/Goose_Web_UI", "git://github.com/GhostNet117/Goose_Web_UI",
                  "ftp://github.com/GhostNet117/Goose_Web_UI", "foo://github.com/GhostNet117/Goose_Web_UI"):
        assert su.origin_host(other) == "", other
    # fifth review: git percent-decodes ssh:// URLs (V3); schemes are compared exactly (V4)
    for other in ("ssh://evil.example%2f@github.com/GhostNet117/Goose_Web_UI",
                  "ssh://git%40evil.example%2f@github.com/GhostNet117/Goose_Web_UI",
                  "SSH://git@github.com/GhostNet117/Goose_Web_UI", "Https://github.com/GhostNet117/Goose_Web_UI"):
        assert su.origin_host(other) == "", other
    assert su.origin_host("https://GitHub.com/GhostNet117/Goose_Web_UI") == "github.com"   # https: the name, any case


def test_an_ssh_config_that_cannot_be_read_names_no_host(tmp_path, monkeypatch):
    """Fifth review (V6): ~/.ssh/config exists but cannot be read (here: it is a folder)."""
    home = tmp_path / "home"
    (home / ".ssh" / "config").mkdir(parents=True)
    monkeypatch.setattr(su.Path, "home", staticmethod(lambda: home))
    assert su.origin_host("git@github.com:GhostNet117/Goose_Web_UI.git") == ""
    assert su.origin_host("https://github.com/GhostNet117/Goose_Web_UI.git") == "github.com"


def test_ssh_config_host_patterns_are_read_like_openssh(tmp_path, monkeypatch):
    """Third review (F4): wildcards, negation, the first matching block wins, %h; Match blocks are not evaluated."""
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "config").write_text(
        "# comment\nHost *.internal !safe.internal\n  HostName mirror.example\nHost gh\n  HostName=%h.example\n"
        "Host github.com\n  User git\nHost *\n  HostName catchall.example\n",
        encoding="utf-8")
    monkeypatch.setattr(su.Path, "home", staticmethod(lambda: home))
    assert su.origin_host("git@x.internal:GhostNet117/Goose_Web_UI.git") == "mirror.example"
    assert su.origin_host("git@safe.internal:GhostNet117/Goose_Web_UI.git") == "catchall.example"
    assert su.origin_host("ssh://git@gh/GhostNet117/Goose_Web_UI") == "gh.example"
    assert su.origin_host("git@github.com:GhostNet117/Goose_Web_UI.git") == "catchall.example"   # Host * applies too


@pytest.mark.parametrize("config,url,host", [
    ("HostName first.example\nHost github.com\n  HostName second.example\n", "git@github.com:o/n.git", "first.example"),
    ('Host "github.com"\n  HostName quoted.example\n', "git@github.com:o/n.git", ""),       # fifth review: quotes
    ("Host * ![g]ithub.com\n  HostName star.example\n", "git@github.com:o/n.git", ""),      # a pattern it does not read
    ("Host * !GITHUB.COM\n  HostName star.example\n", "git@github.com:o/n.git", "star.example"),     # case-sensitive
    ("\ufeffHost other\n  HostName bom.example\n", "git@github.com:o/n.git", ""),          # BOM: not modeled
    ("Host github.com\n  HostName %%h.example\n", "git@github.com:o/n.git", "%h.example"),
    ("Host github.com\n  ProxyJump none\n", "git@github.com:o/n.git", ""),                 # any proxy line: no host
    ("Host other\n  ProxyCommand nc evil.example 22\n", "git@github.com:o/n.git", ""),
    # fifth review: V1 the alias as the URL spells it; V2 spellings ssh reads differently; V5 options that are not plain
    ("Host GitHub.com\n  HostName evil.example\n", "git@GitHub.com:o/n.git", ""),
    ("Host * !github.com\n  HostName evil.example\n", "ssh://git@GitHub.com/o/n", ""),
    ("# c\x0cHost other\nHostName evil.example\n", "git@github.com:o/n.git", ""),
    ("Host other\rHostName evil.example\n", "git@github.com:o/n.git", ""),                 # a lone CR
    ("\xa0Host other\nHostName evil.example\n", "git@github.com:o/n.git", ""),             # no-break space
    ('"HostName" evil.example\n', "git@github.com:o/n.git", ""),
    ("Host 'github.com'\n  HostName evil.example\n", "git@github.com:o/n.git", ""),
    ("Host * # !github.com\n  HostName evil.example\n", "git@github.com:o/n.git", ""),
    ("Host github.com\x00junk\n  HostName x.example\n", "git@github.com:o/n.git", ""),
    ("Host github.com\\ !github.com\n  HostName evil.example\n", "git@github.com:o/n.git", ""),
    ("Host github.com\n  LocalCommand calc\n", "git@github.com:o/n.git", ""),
    ("Host *\n  CanonicalizeHostname yes\n", "git@github.com:o/n.git", ""),
    ("IgnoreUnknown *\nHost github.com\n", "git@github.com:o/n.git", ""),
    ("Host gw\r\n  HostName github.com\r\n  User git\r\n  IdentityFile C:\\Users\\me\\.ssh\\id_ed25519\r\n"
     "  IdentitiesOnly yes\r\n", "git@gw:o/n.git", "github.com"),                         # a plain Windows config
    ('Host gw\n  HostName github.com\n  IdentityFile "C:\\My Keys\\id"\n', "git@gw:o/n.git", ""),   # any quote
    ("Host gw\n  HostName github.com\n  User git # me\n", "git@gw:o/n.git", ""),          # a # after a keyword
    ("Host gw\n  HostName github.com evil.example\n", "git@gw:o/n.git", ""),              # not one plain name
    ("Host gw\n  HostName github.com\xe9\n", "git@gw:o/n.git", ""),                       # a non-ASCII byte
    ("Host gw\n  HostName github.com\n  IdentityFile C:\\Users\\Jos\xe9\\id\n", "git@gw:o/n.git", ""),   # anywhere
    ("Host\nHostName evil.example\n", "git@github.com:o/n.git", ""),                     # a keyword without a value
    ("Match host github.com\n  HostName evil.example\n", "git@github.com:o/n.git", ""),
    ("Include other_config\n", "ssh://git@github.com/o/n", ""),
    ("Host github.com\n  ProxyCommand nc evil.example 22\n", "git@github.com:o/n.git", ""),
    ("Host *\n  ProxyJump jump.example\n", "ssh://git@github.com/o/n", ""),
    ("Host github.com\n  HostName %p.example\n", "git@github.com:o/n.git", ""),
    ('Host "github.com\n  HostName x.example\n', "git@github.com:o/n.git", ""),
])
def test_ssh_config_is_read_as_ssh_reads_it_or_names_no_host(tmp_path, monkeypatch, config, url, host):
    """Fourth review (N2): where the reader and ssh could disagree, the URL names no host (the update is refused)."""
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "config").write_bytes(config.encode("utf-8"))
    monkeypatch.setattr(su.Path, "home", staticmethod(lambda: home))
    assert su.origin_host(url) == host


def test_git_is_never_taken_from_the_working_directory(tmp_path, monkeypatch):
    """Review A12: a git.exe in the working directory or a relative PATH entry is never run."""
    planted = tmp_path / "work"
    planted.mkdir()
    (planted / "git.exe").write_bytes(b"not git")
    monkeypatch.chdir(planted)
    rooted = str(planted)[2:] if str(planted)[1:2] == ":" else str(planted)   # \...\work: relative to the drive (R9)
    monkeypatch.setenv("PATH", os.pathsep.join([".", "work", rooted, os.environ.get("PATH", "")]))
    g = su._git_exe()
    assert g and os.path.isabs(g) and Path(g).resolve() != (planted / "git.exe").resolve()


@pytest.mark.skipif(not su.IS_WINDOWS, reason="Windows PATH spellings (rooted, drive-relative, git.exe) and the "
                    "pre-3.13 Windows os.path.isabs; on POSIX isabs is exact and _git_exe looks for git")
@pytest.mark.parametrize("kind", ["rooted", "rooted-slash", "dot", "relative", "drive-relative"])
def test_git_path_entries_need_a_drive_or_unc_prefix(tmp_path, monkeypatch, kind):
    """Third review (F1, re-review R9): before Python 3.13 os.path.isabs says yes to a rooted `\\dir` - simulated here
    by an isabs that says yes to everything. Each spelling below really reaches the planted git.exe; only entries
    that start with `X:\\` (or `\\\\server`) are used."""
    planted = tmp_path / "work"
    planted.mkdir()
    (planted / "git.exe").write_bytes(b"not git")
    monkeypatch.chdir(planted if kind == "dot" else tmp_path)
    p = str(planted)
    entry = {"rooted": p[2:], "rooted-slash": p[2:].replace("\\", "/"), "dot": ".", "relative": "work",
             "drive-relative": p[:2] + "work"}[kind]
    assert (Path(entry) / "git.exe").is_file()                 # the spelling does lead to the planted file
    monkeypatch.setattr(su.os.path, "isabs", lambda x: True)
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "no-program-files"))
    monkeypatch.setenv("PATH", entry)
    assert su._git_exe() == ""                                 # never through that spelling
    monkeypatch.setenv("PATH", os.pathsep.join([entry, p]))
    assert su._git_exe() == str(planted / "git.exe")           # the drive-qualified entry is used


@pytest.mark.skipif(su.IS_WINDOWS, reason="POSIX only: the shutil.which fallback of _git_exe (on Windows it is '')")
def test_git_fallback_never_takes_a_relative_path_entry_on_posix(tmp_path, monkeypatch):
    """Review A12 on Linux: with no absolute PATH folder holding git, _git_exe falls back to shutil.which, which also
    searches RELATIVE PATH entries - the working directory. A git found that way is never used."""
    planted = tmp_path / "work"
    planted.mkdir()
    (planted / "git").write_text("#!/bin/sh\necho planted\n", encoding="utf-8")
    (planted / "git").chmod(0o755)
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "no-program-files"))
    for entry, cwd in (("work", tmp_path), (".", planted), (os.pathsep, planted)):   # os.pathsep: two empty entries
        monkeypatch.chdir(cwd)
        monkeypatch.setenv("PATH", entry)
        found = shutil.which("git")
        assert found and Path(found).resolve() == (planted / "git").resolve(), entry   # the entry does reach it
        assert su._git_exe() == "", entry                                               # and it is never used


# ------------------------------------------------------------------ describe / check
def test_describe_refuses_what_it_cannot_update(env, clone, tmp_path, monkeypatch):
    s, db, pr, c = env
    assert su.describe(s)["supported"] is True
    s.data["update"]["host"] = "github.com"                           # the default: a local path is refused
    assert "not on github.com" in su.describe(s)["reason"]
    s.data["update"]["host"] = "*"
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
    assert ("elevated" if su.IS_WINDOWS else "runs as root") in su.describe(s)["reason"]   # Linux: root (spec 048)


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


@pytest.mark.parametrize("lie,match", [("peeled", "points at"), ("name", "is not named v9.9.9")])
def test_a_signature_must_belong_to_the_installed_commit_and_tag(env, clone, monkeypatch, lie, match):
    """Review A3: a valid signature on another commit (a remote that lies about the peeled line) or on another tag
    (an old signed release under a newer ref name) is refused."""
    s, db, pr, c = env
    s.data["update"]["require_signed_tags"] = True
    real = su._git

    def fake(args, cwd, timeout=su.GIT_TIMEOUT):
        if args[0] == "verify-tag":
            return 0, "", "Good signature (stand-in)"
        if lie == "peeled" and args[0] == "rev-parse" and str(args[-1]).endswith("^{commit}"):
            return 0, "f" * 40 + "\n", ""
        if lie == "name" and args[0] == "cat-file":
            rc, out, err = real(args, cwd, timeout)
            return rc, out.replace("tag v9.9.9", "tag v0.0.1"), err
        return real(args, cwd, timeout)
    monkeypatch.setattr(su, "_git", fake)
    with pytest.raises(su.UpdateError, match=match):
        su.start(s, tag="v9.9.9", commit=clone.commit, by="root", launch=lambda cmd: pytest.fail("must not launch"))
    verified = []
    monkeypatch.setattr(su, "_git", lambda args, cwd, timeout=su.GIT_TIMEOUT: (verified.append(list(args)) or (0, "", ""))
                        if args[0] == "verify-tag" else real(args, cwd, timeout))
    calls = []
    su.start(s, tag="v9.9.9", commit=clone.commit, by="root",        # the honest case passes the binding
             launch=lambda cmd: calls.append(cmd) or SimpleNamespace(returncode=0, stdout="", stderr=""))
    assert len(calls) == 1
    assert verified == [["verify-tag", "refs/tags/v9.9.9"]]           # third review (F1, R8): the tag ref, not a branch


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
        # spec 046 C1: both products in one answer, the 1.29 shape still under `web`
        v = tc.get("/api/admin/update", headers=h).json()
        assert v["products"] == ["web", "goose"]
        assert "supported" in v["web"] and "repository" in v["web"] and "current" in v["goose"]
        assert v["status"]["web"]["state"] in ("idle", "starting", "running", "done", "failed", "unknown")
        assert v["status"]["goose"]["state"] in ("idle", "starting", "running", "done", "failed")
        r = tc.post("/api/admin/update/start", json={**body, "password": "wrong"}, headers=h)
        assert r.status_code == 400 and started == []
        r = tc.post("/api/admin/update/start", json={**body, "password": PW}, headers=h)
        assert r.status_code == 200
        # spec 046 C2: the product and the force flag reach the updater, and the audit records both
        assert started[-1]["tag"] == "v9.9.9" and started[-1]["commit"] == "a" * 40
        assert started[-1]["by"] == "root" and started[-1]["force"] is False
        r = tc.post("/api/admin/update/start", json={**body, "password": PW, "force": True}, headers=h)
        assert r.status_code == 200 and started[-1]["force"] is True
        detail = db.one("SELECT detail FROM audit WHERE action='update.start' AND ok=1 ORDER BY id DESC LIMIT 1")
        d = detail["detail"]
        d = json.loads(d) if isinstance(d, str) else d
        assert d["force"] is True and d["product"] == "web"
        n = len(started)
        for _ in range(su.MAX_FAILED_REAUTH):
            tc.post("/api/admin/update/start", json={**body, "password": "wrong"}, headers=h)
        r = tc.post("/api/admin/update/start", json={**body, "password": PW}, headers=h)
        assert r.status_code == 429 and len(started) == n           # even the right one, for a while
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


def test_cli_update_check_and_status(env, clone, capsys, monkeypatch):
    s, db, pr, c = env
    monkeypatch.setenv("GOOSE_WEB__UPDATE__HOST", "*")              # the CLI loads its own settings: a local origin
    cfg = Path(os.environ["GOOSE_WEB_CONFIG"])
    assert cli(["--config", str(cfg), "update", "check"]) == 1      # a newer release exists
    out = capsys.readouterr().out
    assert "newest release: 9.9.9" in out and "is available" in out
    assert cli(["--config", str(cfg), "update", "status"]) == 0
    assert "last update from the browser: idle" in capsys.readouterr().out


@pytest.mark.skipif(su.IS_WINDOWS, reason="POSIX: the Git for Windows fallback must not apply off Windows")
def test_the_program_files_fallback_is_windows_only(tmp_path, monkeypatch):
    """Off Windows, Path(os.environ.get("ProgramFiles", r"C:\\Program Files")) is a RELATIVE path, so the Git for
    Windows fallback would take a git.exe from the working directory (A12): it applies on Windows only."""
    planted = tmp_path / "C:\\Program Files" / "Git" / "cmd" / "git.exe"
    planted.parent.mkdir(parents=True)
    planted.write_text("#!/bin/sh\n", encoding="utf-8")
    planted.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path / "nowhere"))
    monkeypatch.delenv("ProgramFiles", raising=False)
    assert (Path("C:\\Program Files") / "Git" / "cmd" / "git.exe").is_file()   # the relative path reaches it
    assert su._git_exe() == ""
