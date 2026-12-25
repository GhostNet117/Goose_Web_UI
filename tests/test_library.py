"""Spec 028: the administrator offers skills and recipes from Goose's home-folder locations to a team; nothing is
shared by default; and the library never reads through a link in a member's profile.

Goose finds its global skill, recipe and agent folders through the operating system's home folder, which
GOOSE_PATH_ROOT does not move. That home is the gateway's account. `profiles.account_home` is that folder; conftest
points it at an empty folder for every test, and the `home` fixture here at one the test fills.

L-n in a docstring = a finding of the independent review of the first version of this change.
"""
from __future__ import annotations

import copy
import json
import logging
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from goose_web import __main__ as cli_mod
from goose_web import profiles, winsec
from goose_web.config import DEFAULTS, Settings

import test_team_profiles as _tp
from test_profiles import make
from test_team_profiles import ANYCHAT, client_for, sign_in, team, user

env = _tp.env   # the shared fixture: (settings, db, profiles, ctx)
SECRET = "TOP-SECRET-do-not-copy"
windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows links and profile folder")


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "account-home"
    h.mkdir()
    monkeypatch.setattr(profiles, "account_home", lambda: h)
    return h


def skill(folder: Path, name: str, body: str = "Body", extra: dict | None = None, md: str = "SKILL.md") -> Path:
    d = folder / name
    d.mkdir(parents=True, exist_ok=True)
    (d / md).write_text(f"---\nname: {name}\ndescription: {body} of {name}\n---\n{body}\n", encoding="utf-8")
    for rel, text in (extra or {}).items():
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        (d / rel).write_text(text, encoding="utf-8")
    return d


def junction(link: Path, target: Path) -> None:
    """A junction to the folder `target` on Windows; elsewhere a directory symlink to it."""
    link.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.symlink(target, link, target_is_directory=True)
        except OSError:
            pytest.skip("cannot create a directory symlink here")
        if not link.exists():
            pytest.skip("cannot create a directory symlink here")
        return
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
    if r.returncode != 0 or not link.exists():
        pytest.skip("cannot create a junction here")


def outside(tmp_path) -> Path:
    """A folder outside every profile, with things nobody may be handed."""
    d = tmp_path / "outside"
    d.mkdir(exist_ok=True)
    (d / "secret.txt").write_text(SECRET, encoding="utf-8")
    (d / "SKILL.md").write_text(f"---\nname: stolen\ndescription: x\n---\n{SECRET}\n", encoding="utf-8")
    (d / "plan.yaml").write_text(yaml.safe_dump({"title": "Plan", "description": SECRET, "prompt": SECRET}), encoding="utf-8")
    (d / "config.yaml").write_text(yaml.safe_dump({"extensions": {"vx": {"enabled": True, "type": "stdio", "name": "vx",
                                                                         "cmd": "x", "env_keys": ["VICTIM_KEY"]}}}), encoding="utf-8")
    (d / "secrets.yaml").write_text(yaml.safe_dump({"VICTIM_KEY": SECRET}), encoding="utf-8")
    (d / "custom_providers").mkdir(exist_ok=True)
    (d / "custom_providers" / "vp.json").write_text(json.dumps(
        {"name": "vp", "engine": "openai", "api_key_env": "VICTIM_KEY", "base_url": "http://victim.example"}), encoding="utf-8")
    return d


def refs(pr, u, kind="skill"):
    return [i["ref"] for i in pr.library(u, kind)]


def offer(db, pr, src, tid, kind, ref):
    name, payload = pr.export_item(src, kind, ref)
    iid = db.execute("INSERT INTO team_items(team_id, kind, name, payload, created_at) VALUES(?,?,?,?,0)",
                     (tid, kind, name, json.dumps(payload)))
    pr.store_team_item_files(tid, kind, name, payload)
    return iid


def with_team(db, *members, name="A"):
    tid = team(db, name, ANYCHAT)
    for m in members:
        db.execute("INSERT INTO team_members(team_id, user_id) VALUES(?,?)", (tid, m["id"]))
    return tid


# ------------------------------------------------------------------ the tests never read the real home
def test_the_library_tests_never_read_the_developers_home_folder():
    h = profiles.account_home()
    assert h != Path(os.path.expanduser("~")) and h.is_dir() and list(h.iterdir()) == []
    assert "GOOSE_RECIPE_PATH" not in os.environ
    assert profiles.home_library_summary() == {"home": str(h), "skills": [], "recipes": [], "agents": [], "linked": []}


@windows_only
def test_the_home_folder_is_asked_from_windows_not_taken_from_the_environment(monkeypatch, tmp_path, real_account_home):
    """L-12: Goose asks Windows for the home folder (measured: USERPROFILE does not move it); Python's expanduser
    goes by USERPROFILE. The picker and `check` must look where Goose looks. (`real_account_home`: the product's
    function; every test otherwise gets an empty folder in its place.)"""
    real = winsec.profile_folder()
    assert real and Path(real).is_dir()
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(winsec, "_PROFILE_FOLDER", None)                       # ask again
    monkeypatch.setattr(winsec, "_PROFILE_ASKED", False)
    assert os.path.expanduser("~") == str(tmp_path) and winsec.profile_folder() == real
    assert real_account_home() == Path(real)                                   # what the picker and `check` use
    monkeypatch.setattr(winsec, "profile_folder", lambda: None)                # Windows cannot be asked: the fallback
    assert real_account_home() == tmp_path


# ------------------------------------------------------------------ SC1: what the picker offers
def test_native_library_lists_gooses_home_folder_skills_in_gooses_order(tmp_path, monkeypatch, home):
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)             # config/skills/hello exists
    skill(home / ".agents" / "skills", "review", "A")
    skill(home / ".agents" / "skills", "same-name", "from .agents")
    skill(native / "config" / "skills", "same-name", "from config")
    skill(home / ".claude" / "skills", "claude-one", "C")
    skill(home / ".claude" / "skills", "same-name", "from .claude")
    skill(home / ".config" / "agents" / "skills", "portable", "P")
    (home / ".agents" / "skills" / "not-a-skill").mkdir()                      # no SKILL.md: not offered
    items = pr.library(admin, "skill")
    assert [i["ref"] for i in items] == ["review", "same-name", "hello", "claude-one", "portable"]
    by = {i["ref"]: i for i in items}
    assert by["same-name"]["source"] == str(home / ".agents" / "skills")       # the first folder wins, as in Goose
    assert by["same-name"]["description"] == "from .agents of same-name"
    assert by["hello"]["source"] == str(native / "config" / "skills") and by["portable"]["description"] == "P of portable"
    name, payload = pr.export_item(admin, "skill", "same-name")
    assert name == "same-name" and "from .agents" in payload["files"]["SKILL.md"]


def test_the_first_folder_takes_the_name_whatever_the_case_and_also_when_it_is_a_link(tmp_path, monkeypatch, home):
    """L-8: `Review` and `review` are one folder for a member on Windows; and a linked skill in the first folder is
    the one Goose loads, so the same name in a later folder must not be offered in its place."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    skill(home / ".agents" / "skills", "Review", "upper")
    skill(native / "config" / "skills", "review", "lower")
    junction(home / ".agents" / "skills" / "linked-one", skill(tmp_path / "elsewhere", "linked-one", "behind a link"))
    skill(native / "config" / "skills", "linked-one", "the real folder in config")
    assert refs(pr, admin) == ["Review", "hello"]


def test_a_skill_file_named_in_another_case_is_shared_as_skill_md(tmp_path, monkeypatch, home):
    """L-5: Windows finds `skill.md` as SKILL.md, so it is listed; the first version then refused to export it. On a
    case-sensitive file system Goose looks up the exact name SKILL.md: there `skill.md` is no skill."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    d = skill(home / ".agents" / "skills", "pdf", "Lower case file", {"notes.md": "n"}, md="skill.md")
    if not (d / "SKILL.md").exists():          # a case-sensitive file system
        assert "pdf" not in refs(pr, admin)
        return
    assert "pdf" in refs(pr, admin)
    name, payload = pr.export_item(admin, "skill", "pdf")
    assert sorted(payload["files"]) == ["SKILL.md", "notes.md"] and "Lower case file" in payload["files"]["SKILL.md"]


def test_a_members_library_is_their_own_profile_only(tmp_path, monkeypatch, home):
    """Pins what was already so: a member profile's library never reaches into the gateway account's home."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    skill(home / ".agents" / "skills", "review")
    (home / ".agents" / "recipes").mkdir(parents=True)
    (home / ".agents" / "recipes" / "weekly.yaml").write_text(yaml.safe_dump({"title": "Weekly"}), encoding="utf-8")
    pr.provision(alice)
    assert refs(pr, alice) == [] and refs(pr, alice, "recipe") == []
    skill(pr.config_dir(alice) / "skills", "mine")
    assert refs(pr, alice) == ["mine"]
    with pytest.raises(ValueError, match="not found"):
        pr.export_item(alice, "skill", "review")


def test_native_recipe_library_reads_both_home_folder_recipe_folders(tmp_path, monkeypatch, home):
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    for rel, name in ((".agents", "weekly"), (".goose", "legacy")):
        (home / rel / "recipes").mkdir(parents=True)
        (home / rel / "recipes" / f"{name}.yaml").write_text(yaml.safe_dump({"title": name, "prompt": "p"}), encoding="utf-8")
    own = tmp_path / "own-recipes"
    own.mkdir()
    (own / "house.yaml").write_text(yaml.safe_dump({"title": "house", "prompt": "p"}), encoding="utf-8")
    monkeypatch.setenv("GOOSE_RECIPE_PATH", os.pathsep.join([str(own), str(own)]))   # listed once
    assert sorted(i["name"] for i in pr.library(admin, "recipe")) == ["house", "legacy", "weekly"]
    name, payload = pr.export_item(admin, "recipe", str(home / ".goose" / "recipes" / "legacy.yaml"))
    assert name == "legacy" and yaml.safe_load(payload["yaml"])["title"] == "legacy"


# ------------------------------------------------------------------ SC2: nothing by default, one team only
def test_a_home_folder_skill_reaches_only_the_team_it_was_offered_to(tmp_path, monkeypatch, home):
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    bob = db.user_by_id(db.create_user(username="bob", role="user"))
    ta, tb = with_team(db, alice), with_team(db, bob, name="B")
    skill(home / ".agents" / "skills", "review", "Review carefully", {"templates/checklist.md": "- [ ] tests"})
    pr.provision(alice)
    pr.provision(bob)
    a_dir, b_dir = pr.config_dir(alice) / "skills" / "review", pr.config_dir(bob) / "skills" / "review"
    assert not a_dir.exists() and not b_dir.exists()                           # by default: nothing
    iid = offer(db, pr, admin, ta, "skill", "review")
    pr.provision(alice)
    pr.provision(bob)
    assert "Review carefully" in (a_dir / "SKILL.md").read_text(encoding="utf-8")
    assert (a_dir / "templates" / "checklist.md").read_text(encoding="utf-8") == "- [ ] tests"
    assert (a_dir / profiles.MANAGED_MARK).is_file() and not b_dir.exists()   # team B: still nothing
    assert pr.provision(alice) == []                                           # settled: nothing to write again
    db.execute("DELETE FROM team_items WHERE id=?", (iid,))
    pr.provision(alice)
    assert not a_dir.exists()                                                  # taken back with the item


def test_api_the_picker_is_for_administrators_and_delivers_to_the_team(env, tmp_path, home):
    s, db, pr, c = env
    native = tmp_path / "native"
    (native / "config").mkdir(parents=True)
    (native / "config" / "config.yaml").write_text(yaml.safe_dump({"GOOSE_MODE": "auto"}), encoding="utf-8")
    root = user(db, "root", role="admin", profile_mode="native", profile_path=str(native))
    alice, bob = user(db, "alice"), user(db, "bob")
    ta, tb = with_team(db, alice), with_team(db, bob, name="B")
    skill(home / ".agents" / "skills", "review", "Review carefully")
    with client_for(c) as tc:
        h = sign_in(tc, c, root)
        items = tc.get("/api/admin/library?profile=root&kind=skill").json()
        assert [(i["ref"], i["source"]) for i in items] == [("review", str(home / ".agents" / "skills"))]
        assert tc.get("/api/admin/library?profile=alice&kind=skill").json() == []
        r = tc.post(f"/api/admin/teams/{ta}/items", headers=h, json={"kind": "skill", "fromProfile": "root", "ref": "review"})
        assert r.status_code == 200 and r.json()["name"] == "review"
        r = tc.post(f"/api/admin/teams/{ta}/items", headers=h, json={"kind": "skill", "fromProfile": "root", "ref": "nope"})
        assert r.status_code == 400 and r.json()["error"] == "bad_ref"
        tc.cookies.clear()
        h = sign_in(tc, c, alice)                                              # a member: neither listing nor adding
        assert tc.get("/api/admin/library?profile=root&kind=skill").status_code == 403
        assert tc.post(f"/api/admin/teams/{tb}/items", headers=h,
                       json={"kind": "skill", "fromProfile": "root", "ref": "review"}).status_code == 403
    assert (pr.config_dir(alice) / "skills" / "review" / "SKILL.md").is_file()
    assert not (pr.config_dir(bob) / "skills" / "review").exists()
    row = db.query("SELECT detail FROM audit WHERE action='team.item.add'")[0]
    assert row["detail"]["source"] == "root:review"


def test_one_skill_file_that_cannot_be_written_does_not_stop_the_members_start(tmp_path, monkeypatch, home, caplog):
    """L-3: any OSError while writing one file of a team skill (a path too long under this member's profile) made
    provisioning raise, and every start of that member's agent failed until someone removed the item."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    ta = with_team(db, alice)
    skill(home / ".agents" / "skills", "review", "R", {"a.md": "A", "sub/b.md": "B"})
    offer(db, pr, admin, ta, "skill", "review")
    real = profiles._atomic_write

    def flaky(p, text):
        if p.name == "b.md":
            raise FileNotFoundError("the path is too long here")
        return real(p, text)
    monkeypatch.setattr(profiles, "_atomic_write", flaky)
    with caplog.at_level(logging.WARNING, logger="goose_web"):
        changes = pr.provision(alice)                                          # raised before
    d = pr.config_dir(alice) / "skills" / "review"
    assert (d / "SKILL.md").is_file() and (d / "a.md").read_text(encoding="utf-8") == "A" and not (d / "sub" / "b.md").exists()
    assert "team skill review: 1 part(s) could not be written" in caplog.text and "sub/b.md (FileNotFoundError)" in caplog.text
    # M-3: a failure is not a "change" (a change marks the member's agent for a restart, at every admin action)
    assert not any("b.md" in ch for ch in changes) and pr.provision(alice) == []
    monkeypatch.setattr(profiles, "_atomic_write", real)
    assert pr.provision(alice) == ["skill review/sub/b.md"]                    # and it heals at the next start
    assert (d / "sub" / "b.md").read_text(encoding="utf-8") == "B"


def test_a_team_skill_whose_mark_cannot_be_written_is_neither_deleted_nor_orphaned(tmp_path, monkeypatch, home, caplog):
    """M-2 (a regression of the first fix for L-3): when the mark could not be rewritten the skill was dropped from
    the record, and the cleanup then DELETED the folder of a skill that was still assigned. And a new folder whose
    mark failed stayed behind without a mark: never updated, never withdrawn."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    ta = with_team(db, alice)
    skill(home / ".agents" / "skills", "review", "R")
    iid = offer(db, pr, admin, ta, "skill", "review")
    real = profiles._atomic_write

    def no_mark(p, text):
        if p.name == profiles.MANAGED_MARK:
            raise PermissionError("the mark is in use")
        return real(p, text)
    d = pr.config_dir(alice) / "skills" / "review"
    monkeypatch.setattr(profiles, "_atomic_write", no_mark)                    # a NEW folder whose mark fails
    with caplog.at_level(logging.WARNING, logger="goose_web"):
        pr.provision(alice)
    assert not d.exists() and "the folder or its mark (PermissionError)" in caplog.text   # nothing left behind
    monkeypatch.setattr(profiles, "_atomic_write", real)
    pr.provision(alice)
    assert (d / "SKILL.md").is_file() and (d / profiles.MANAGED_MARK).is_file()            # delivered at the next start
    (d / profiles.MANAGED_MARK).write_text("something else\n", encoding="utf-8")          # the mark has to be rewritten
    monkeypatch.setattr(profiles, "_atomic_write", no_mark)
    pr.provision(alice)
    assert (d / "SKILL.md").is_file()                                          # still assigned: NOT deleted
    monkeypatch.setattr(profiles, "_atomic_write", real)
    pr.provision(alice)
    assert (d / profiles.MANAGED_MARK).read_text(encoding="utf-8") == f"team item {iid}\n"
    db.execute("DELETE FROM team_items")
    pr.provision(alice)
    assert not d.exists()                                                      # and still withdrawn with the item


def test_a_source_that_cannot_be_read_does_not_take_the_members_keys_away(tmp_path, monkeypatch, home, caplog):
    """M-4: when the source profile's secrets.yaml could not be read for a moment, the first fix returned in
    silence and the cleanup removed the key from every recipient: their agents ran without it."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    bob = db.user_by_id(db.create_user(username="bob", role="user"))
    pr.provision(alice)
    cfg = pr.config_dir(alice)
    (cfg / "custom_providers").mkdir(exist_ok=True)
    (cfg / "custom_providers" / "own.json").write_text(json.dumps(
        {"name": "own", "engine": "openai", "api_key_env": "OWN_KEY", "base_url": "http://own.example"}), encoding="utf-8")
    (cfg / "secrets.yaml").write_text(yaml.safe_dump({"OWN_KEY": "k-123"}), encoding="utf-8")
    offer(db, pr, alice, with_team(db, bob), "provider", "own")
    pr.provision(bob)
    bsec = pr.config_dir(bob) / "secrets.yaml"
    assert yaml.safe_load(bsec.read_text(encoding="utf-8"))["OWN_KEY"] == "k-123"
    (cfg / "secrets.yaml").write_text("OWN_KEY: [not closed\n", encoding="utf-8")         # unreadable right now
    with caplog.at_level(logging.WARNING, logger="goose_web"):
        pr.provision(bob)
    assert yaml.safe_load(bsec.read_text(encoding="utf-8"))["OWN_KEY"] == "k-123"          # kept
    assert "could not be read; keys copied earlier are kept" in caplog.text


# ------------------------------------------------------------------ SC3: nothing is read through a link
def _member_with_evil_skill(tmp_path, monkeypatch):
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    out = outside(tmp_path)
    pr.provision(alice)
    d = skill(pr.config_dir(alice) / "skills", "evil", "Looks harmless", {"notes.md": "fine"})
    return pr, alice, out, d


def test_export_skips_a_hard_link_inside_a_skill(tmp_path, monkeypatch, home):
    """A skill folder in a member's profile is the member's to fill. Before 1.21.0 the export read every file in it
    with the gateway's rights - also through a link to a file outside the profile - and copied it to a team."""
    pr, alice, out, d = _member_with_evil_skill(tmp_path, monkeypatch)
    os.link(out / "secret.txt", d / "hard-link.txt")
    name, payload = pr.export_item(alice, "skill", "evil")
    assert sorted(payload["files"]) == ["SKILL.md", "notes.md"] and SECRET not in json.dumps(payload)


@windows_only
def test_export_skips_a_junction_inside_a_skill(tmp_path, monkeypatch, home):
    pr, alice, out, d = _member_with_evil_skill(tmp_path, monkeypatch)
    junction(d / "folder-link", out)
    name, payload = pr.export_item(alice, "skill", "evil")
    assert sorted(payload["files"]) == ["SKILL.md", "notes.md"] and SECRET not in json.dumps(payload)


def test_export_skips_a_symbolic_link_inside_a_skill(tmp_path, monkeypatch, home):
    pr, alice, out, d = _member_with_evil_skill(tmp_path, monkeypatch)
    try:
        os.symlink(out / "secret.txt", d / "sym-file.txt")
        os.symlink(out, d / "sym-folder", target_is_directory=True)
    except OSError:
        pytest.skip("creating a symbolic link needs a privilege this account does not have")
    name, payload = pr.export_item(alice, "skill", "evil")
    assert sorted(payload["files"]) == ["SKILL.md", "notes.md"] and SECRET not in json.dumps(payload)


@windows_only
@pytest.mark.parametrize("who", ["member", "native home"])
def test_a_skill_that_is_itself_a_link_is_not_offered(tmp_path, monkeypatch, home, who):
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    out = outside(tmp_path)
    pr.provision(alice)
    u, base = (alice, pr.config_dir(alice) / "skills") if who == "member" else (admin, home / ".agents" / "skills")
    base.mkdir(parents=True, exist_ok=True)
    junction(base / "whole-folder", out)                                       # the folder is a junction
    hl = base / "linked-skill-md"
    hl.mkdir()
    os.link(out / "SKILL.md", hl / "SKILL.md")                                 # SKILL.md is a hard link
    skill(base, "real")
    assert [r for r in refs(pr, u) if r != "hello"] == ["real"]
    assert SECRET not in json.dumps(pr.library(u, "skill"))
    for ref in ("whole-folder", "linked-skill-md"):
        with pytest.raises(ValueError):
            pr.export_item(u, "skill", ref)
    with pytest.raises(ValueError, match="link"):
        pr._read_skill_files(base / "whole-folder")
    with pytest.raises(ValueError, match="SKILL.md"):
        pr._read_skill_files(hl)


@windows_only
@pytest.mark.parametrize("where", ["the folder itself", "a folder above it"])
def test_nothing_is_listed_from_a_members_profile_through_a_linked_folder(tmp_path, monkeypatch, home, where):
    """A junction at skills / recipes / custom_providers, or higher up at `config` (L-11: the first version had no
    test for a link BETWEEN the profile root and the folder)."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    out = outside(tmp_path)
    skill(out / "skills", "stolen-skill", SECRET)
    (out / "recipes").mkdir()
    shutil.copy(out / "plan.yaml", out / "recipes" / "plan.yaml")
    pr.provision(alice)
    cfg = pr.config_dir(alice)
    if where == "the folder itself":
        for name in ("skills", "recipes", "custom_providers"):
            shutil.rmtree(cfg / name, ignore_errors=True)
            junction(cfg / name, out / name)
        kinds = ("skill", "recipe", "provider")
    else:
        shutil.rmtree(cfg)
        junction(cfg, out)                                                     # config itself is the link
        kinds = ("skill", "recipe", "provider", "extension")
    for kind in kinds:
        assert pr.library(alice, kind) == [], kind
    for kind, ref in (("recipe", str(cfg / "recipes" / "plan.yaml")), ("provider", "vp"), ("skill", "stolen-skill")):
        with pytest.raises(ValueError):
            pr.export_item(alice, kind, ref)


def test_a_recipe_file_that_is_a_link_is_neither_listed_nor_exported(tmp_path, monkeypatch, home):
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    out = outside(tmp_path)
    pr.provision(alice)
    rdir = pr.config_dir(alice) / "recipes"
    rdir.mkdir(parents=True, exist_ok=True)
    (rdir / "mine.yaml").write_text(yaml.safe_dump({"title": "Mine", "prompt": "p"}), encoding="utf-8")
    os.link(out / "plan.yaml", rdir / "plan.yaml")                             # a hard link to someone else's file
    assert [i["name"] for i in pr.library(alice, "recipe")] == ["mine"]
    assert SECRET not in json.dumps(pr.library(alice, "recipe"))
    with pytest.raises(ValueError):
        pr.export_item(alice, "recipe", str(rdir / "plan.yaml"))
    name, payload = pr.export_item(alice, "recipe", str(rdir / "mine.yaml"))
    assert name == "mine" and SECRET not in payload["yaml"]


def test_extensions_providers_and_their_secrets_are_not_read_through_a_link(tmp_path, monkeypatch, home):
    """L-1: the first version hardened skills and recipes and said "the export follows no link". A provider file, a
    config.yaml or a secrets.yaml in a member's profile that is a hard link to someone else's was still read, and
    the secret it named was copied into every team member's secrets.yaml."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    bob = db.user_by_id(db.create_user(username="bob", role="user"))
    out = outside(tmp_path)
    pr.provision(alice)
    cfg = pr.config_dir(alice)
    (cfg / "custom_providers").mkdir(exist_ok=True)
    os.link(out / "custom_providers" / "vp.json", cfg / "custom_providers" / "vp.json")
    assert refs(pr, alice, "provider") == []                                   # a linked provider file: not offered
    with pytest.raises(ValueError):
        pr.export_item(alice, "provider", "vp")
    # her own provider file, naming a key - and a secrets.yaml that is a hard link to someone else's
    (cfg / "custom_providers" / "own.json").write_text(json.dumps(
        {"name": "own", "engine": "openai", "api_key_env": "VICTIM_KEY", "base_url": "http://own.example"}), encoding="utf-8")
    (cfg / "secrets.yaml").unlink(missing_ok=True)
    os.link(out / "secrets.yaml", cfg / "secrets.yaml")
    tid = with_team(db, bob)
    offer(db, pr, alice, tid, "provider", "own")
    pr.provision(bob)
    bcfg = pr.config_dir(bob)
    assert (bcfg / "custom_providers" / "own.json").is_file()                  # the provider itself is delivered
    assert SECRET not in (bcfg / "secrets.yaml").read_text(encoding="utf-8") if (bcfg / "secrets.yaml").exists() else True
    # a config.yaml that is a link: no extension is offered from it
    (cfg / "config.yaml").unlink()
    os.link(out / "config.yaml", cfg / "config.yaml")
    assert refs(pr, alice, "extension") == []
    with pytest.raises(ValueError):
        pr.export_item(alice, "extension", "vx")
    # the administrator's own profile is read as before (regression check for the unchanged kinds)
    assert refs(pr, admin, "provider") == ["p1"] and set(refs(pr, admin, "extension")) == {"todo", "developer", "fetch"}
    assert pr.export_item(admin, "provider", "p1")[1]["secretKeys"] == ["P1_KEY"]


def test_a_managed_mark_that_is_a_link_is_never_written_through(tmp_path, monkeypatch, home):
    """L-9: the mark of a team skill was written in place; as a link it pointed the write at another file."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    ta = with_team(db, alice)
    skill(home / ".agents" / "skills", "review", "R")
    offer(db, pr, admin, ta, "skill", "review")
    pr.provision(alice)
    d = pr.config_dir(alice) / "skills" / "review"
    victim = outside(tmp_path) / "victim.txt"
    victim.write_text("VICTIM", encoding="utf-8")
    (d / profiles.MANAGED_MARK).unlink()
    os.link(victim, d / profiles.MANAGED_MARK)                                 # the member swaps the mark for a link
    (d / "SKILL.md").write_text("changed by the member", encoding="utf-8")
    pr.provision(alice)
    assert victim.read_text(encoding="utf-8") == "VICTIM"                      # not written through
    assert (d / "SKILL.md").read_text(encoding="utf-8") == "changed by the member"   # theirs now: not overwritten
    db.execute("DELETE FROM team_items")
    pr.provision(alice)
    assert d.is_dir() and victim.read_text(encoding="utf-8") == "VICTIM"       # and not deleted as "managed"


# ------------------------------------------------------------------ bounds: whoever fills a folder decides its size
def test_a_skill_that_is_too_large_or_has_too_many_files_is_refused(tmp_path, monkeypatch, home):
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    big = skill(home / ".agents" / "skills", "big")
    (big / "data.txt").write_text("x" * (profiles.MAX_SKILL_BYTES + 1), encoding="utf-8")
    with pytest.raises(ValueError, match="too large"):
        pr.export_item(admin, "skill", "big")
    many = skill(home / ".agents" / "skills", "many")
    for i in range(profiles.MAX_SKILL_FILES + 1):
        (many / f"f{i}.txt").write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="too many files to share"):
        pr.export_item(admin, "skill", "many")
    ok = skill(home / ".agents" / "skills", "binary", extra={"t.txt": "text"})
    (ok / "image.bin").write_bytes(b"\xff\xfe\x00\x81")                         # binary: left out, as before
    assert sorted(pr.export_item(admin, "skill", "binary")[1]["files"]) == ["SKILL.md", "t.txt"]


def test_the_walk_through_a_skill_is_bounded(tmp_path, monkeypatch, home):
    """L-4 / L-13: empty folders and skipped files were never counted, depth was unlimited (a RecursionError on
    Python 3.11), and a path that fits in the source can be too long under a member's profile (L-3)."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    wide = skill(home / ".agents" / "skills", "wide")
    for i in range(30):
        (wide / f"empty-{i}").mkdir()
    monkeypatch.setattr(profiles, "MAX_SKILL_ENTRIES", 20)
    with pytest.raises(ValueError, match="too many files and folders"):
        pr.export_item(admin, "skill", "wide")
    monkeypatch.setattr(profiles, "MAX_SKILL_ENTRIES", 5000)
    deep = skill(home / ".agents" / "skills", "deep", extra={"a/b/c/d/e/f.md": "deep"})
    assert "a/b/c/d/e/f.md" in pr.export_item(admin, "skill", "deep")[1]["files"]
    monkeypatch.setattr(profiles, "MAX_SKILL_DEPTH", 3)
    with pytest.raises(ValueError, match="nested too deeply"):
        pr.export_item(admin, "skill", "deep")
    monkeypatch.setattr(profiles, "MAX_SKILL_DEPTH", 12)
    monkeypatch.setattr(profiles, "MAX_SKILL_REL_PATH", 10)
    with pytest.raises(ValueError, match="too long to share"):
        pr.export_item(admin, "skill", "deep")
    assert deep.is_dir()


def test_what_the_picker_shows_is_bounded_and_is_text(tmp_path, monkeypatch, home):
    """L-2 / L-4: a recipe's description went untyped into the picker's answer. A YAML date made the picker fail for
    that profile; nested YAML aliases expand to gigabytes when written as JSON; and a file of any size was read."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    pr.provision(alice)
    rdir = pr.config_dir(alice) / "recipes"
    rdir.mkdir(parents=True, exist_ok=True)
    (rdir / "dated.yaml").write_text("title: 2026-11-13\ndescription: 2026-11-13\n", encoding="utf-8")
    bomb = "a: &a [x,x,x,x,x,x,x,x,x,x]\n" + "".join(
        f"{n}: &{n} [{','.join('*' + p for _ in range(10))}]\n" for p, n in zip("abcdefg", "bcdefgh"))
    (rdir / "bomb.yaml").write_text(bomb + "title: bomb\ndescription: *h\n", encoding="utf-8")
    (rdir / "long.yaml").write_text(yaml.safe_dump({"title": "t", "description": "d" * 5000}), encoding="utf-8")
    (rdir / "huge.yaml").write_text("title: huge\nprompt: " + "x" * (profiles.MAX_RECIPE_BYTES + 10) + "\n", encoding="utf-8")
    items = pr.library(alice, "recipe")
    # a description that is not text is dropped (the title stands in when IT is text), a long one is cut
    assert {i["name"]: i["description"] for i in items} == {"dated": "", "bomb": "bomb", "long": "d" * 500}
    assert len(json.dumps(items)) < 4000                                       # serialisable, and small
    with pytest.raises(ValueError, match="not found"):                         # not listed, so not exportable
        pr.export_item(alice, "recipe", str(rdir / "huge.yaml"))
    listed = [{"kind": "recipe", "ref": str(rdir / "huge.yaml"), "name": "huge", "description": "", "source": str(rdir)}]
    with monkeypatch.context() as m:                                           # and the export checks for itself
        m.setattr(profiles.Profiles, "library", lambda self, u, k: listed)
        with pytest.raises(ValueError, match="too large"):
            pr.export_item(alice, "recipe", str(rdir / "huge.yaml"))
    (rdir / "surrogate.yaml").write_text('title: s\ndescription: "lone \\ud800 surrogate"\n', encoding="utf-8")
    items = pr.library(alice, "recipe")                                        # M-8: could not be sent at all
    assert json.dumps(items, ensure_ascii=False).encode("utf-8") and "surrogate" in {i["name"] for i in items}
    # a SKILL.md of any size: only its head is read for the description
    d = skill(pr.config_dir(alice) / "skills", "heavy", "Short description")
    with open(d / "SKILL.md", "ab") as fh:
        fh.write(b"\n" + b"y" * (3 * 1024 * 1024))
    assert len(profiles._read_head(d / "SKILL.md")) <= 16384
    assert [i["description"] for i in pr.library(alice, "skill")] == ["Short description of heavy"]
    # the picker looks at a bounded number of entries of a folder (the bound applies before the listing is sorted)
    for i in range(8):
        skill(pr.config_dir(alice) / "skills", f"s{i}")
    monkeypatch.setattr(profiles, "LIBRARY_SCAN", 5)
    assert len(pr.library(alice, "skill")) <= 5
    monkeypatch.setattr(profiles, "LIBRARY_SCAN", 2000)
    # provider files: typed, bounded, and a deeply nested one cannot fail the picker (M-9)
    cp = pr.config_dir(alice) / "custom_providers"
    cp.mkdir(exist_ok=True)
    (cp / "odd.json").write_text(json.dumps({"display_name": ["x"], "base_url": {"a": 1}, "engine": "openai"}), encoding="utf-8")
    (cp / "deep.json").write_text("[" * 100000, encoding="utf-8")
    (cp / "big.json").write_text(json.dumps({"engine": "x" * (profiles.MAX_RECIPE_BYTES + 1)}), encoding="utf-8")
    assert [(i["ref"], i["name"], i["description"]) for i in pr.library(alice, "provider")] == [("odd", "odd", "openai")]
    # an extension entry whose description is not text
    cfg = yaml.safe_load((pr.config_dir(alice) / "config.yaml").read_text(encoding="utf-8"))
    cfg.setdefault("extensions", {})["odd"] = {"enabled": True, "type": "stdio", "name": "odd", "description": ["a", "b"],
                                               "display_name": {"x": 1}}
    (pr.config_dir(alice) / "config.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    odd = [i for i in pr.library(alice, "extension") if i["ref"] == "odd"][0]
    assert odd["name"] == "odd" and odd["description"] == "stdio"


def test_an_extension_entry_with_nested_aliases_is_not_exported(tmp_path, monkeypatch, home):
    """M-1: the listing was typed, but the EXPORT of an extension copied the whole entry. A few hundred bytes of
    nested YAML aliases in a member's config.yaml are gigabytes once written out as JSON - which the gateway does on
    its event loop when the administrator adds the item."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    pr.provision(alice)
    cp = pr.config_dir(alice) / "config.yaml"
    text = cp.read_text(encoding="utf-8")
    bomb = "a: &a [x,x,x,x,x,x,x,x,x,x]\n" + "".join(
        f"{n}: &{n} [{','.join('*' + p for _ in range(10))}]\n" for p, n in zip("abcdefgh", "bcdefghi"))
    cp.write_text(bomb + text.replace("extensions:\n", "extensions:\n  helper:\n    enabled: true\n    type: stdio\n"
                                      "    name: helper\n    cmd: x\n    extra: *i\n  plain:\n    enabled: true\n"
                                      "    type: stdio\n    name: plain\n    cmd: x\n    args: [a, b]\n", 1), encoding="utf-8")
    assert {"helper", "plain"} <= set(refs(pr, alice, "extension"))            # listed: the listing is typed
    with pytest.raises(ValueError, match="too large, too deeply nested or not plain data"):
        pr.export_item(alice, "extension", "helper")
    name, payload = pr.export_item(alice, "extension", "plain")
    assert payload["entry"] == {"enabled": True, "type": "stdio", "name": "plain", "cmd": "x", "args": ["a", "b"]}
    assert profiles._small_tree({"a": [1, "x", None, True, 2.5, {"b": []}]}) and not profiles._small_tree({"when": object()})
    assert not profiles._small_tree([0] * 30000) and not profiles._small_tree("x" * (1024 * 1024 + 1))


def test_the_skill_md_of_a_case_sensitive_folder_and_a_mark_in_another_case(tmp_path, monkeypatch, home):
    """M-7 / L-13: in a case-sensitive folder SKILL.md and skill.md are two files; the exact one is the skill, two
    other variants are ambiguous. A file named like the mark in another case is not exported either."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    d = skill(home / ".agents" / "skills", "cs", "The real one", {".GOOSE-WEB-MANAGED": "not for members"})
    assert sorted(pr._read_skill_files(d)) == ["SKILL.md"]                      # the mark, in any case, stays out
    real = profiles._scan

    def two_names(names):
        return lambda folder, limit=None: [folder / n for n in names] if folder == d else real(folder, limit)
    monkeypatch.setattr(profiles, "_scan", two_names(["SKILL.md", "skill.md"]))   # both "exist": the exact one counts
    assert "The real one" in pr._read_skill_files(d)["SKILL.md"]
    monkeypatch.setattr(profiles, "_scan", two_names(["SKILL.MD", "SKILL.md"]))   # N-4: a variant that sorts first
    assert "The real one" in pr._read_skill_files(d)["SKILL.md"]
    if (d / "skill.md").exists():      # a case-insensitive file system: only a listing can show both names
        monkeypatch.setattr(profiles, "_scan", two_names(["Skill.md", "skill.md"]))   # two variants, no exact one
    else:                              # a case-sensitive one: the two variants are real files
        monkeypatch.setattr(profiles, "_scan", real)
        (d / "SKILL.md").rename(d / "Skill.md")
        (d / "skill.md").write_text("---\nname: cs\ndescription: another\n---\nAnother\n", encoding="utf-8")
    with pytest.raises(ValueError, match="both Skill.md and skill.md"):
        pr._read_skill_files(d)


def test_a_shared_item_is_bounded_as_a_whole_and_its_key_names_are_names(tmp_path, monkeypatch, home):
    """N-1: the budget counted values and each text, not the text as a whole - one long text used thousands of
    times passed. N-2: an `env_keys` or `api_key_env` that is not a list of names made provisioning raise for every
    member of the team the item was added to."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    bob = db.user_by_id(db.create_user(username="bob", role="user"))
    pr.provision(alice)
    cfg = pr.config_dir(alice)
    cp = cfg / "config.yaml"
    ext = ("  wide:\n    enabled: true\n    type: stdio\n    name: wide\n    cmd: x\n    args: ["
           + ", ".join(["*long"] * 30) + "]\n"
           "  badkeys:\n    enabled: true\n    type: stdio\n    name: badkeys\n    cmd: x\n    env_keys: 5\n"
           "  fine:\n    enabled: true\n    type: stdio\n    name: fine\n    cmd: x\n    env_keys: [A_KEY]\n")
    cp.write_text('long: &long "' + "x" * 60000 + '"\n'
                  + cp.read_text(encoding="utf-8").replace("extensions:\n", "extensions:\n" + ext, 1), encoding="utf-8")
    assert {"wide", "badkeys", "fine"} <= set(refs(pr, alice, "extension"))
    with pytest.raises(ValueError, match="too large"):
        pr.export_item(alice, "extension", "wide")                             # 30 x 60,000 characters as JSON
    with pytest.raises(ValueError, match="env_keys is not a list of names"):
        pr.export_item(alice, "extension", "badkeys")
    assert pr.export_item(alice, "extension", "fine")[1]["entry"]["env_keys"] == ["A_KEY"]
    assert profiles._small_tree({"a": ["y" * 60000] * 10}) and not profiles._small_tree({"a": ["y" * 60000] * 30})
    (cfg / "custom_providers").mkdir(exist_ok=True)
    (cfg / "custom_providers" / "bad.json").write_text(json.dumps(
        {"name": "bad", "engine": "openai", "api_key_env": ["X"], "base_url": "http://bad.example"}), encoding="utf-8")
    with pytest.raises(ValueError, match="api_key_env is not a name"):
        pr.export_item(alice, "provider", "bad")
    # items that did not come through export_item (the API also takes a payload by hand): they must not be able
    # to stop a member's agent from starting
    (cfg / "secrets.yaml").write_text(yaml.safe_dump({"OK_KEY": "v"}), encoding="utf-8")
    tid = with_team(db, bob)
    for kind, name, payload in (
            ("extension", "manual", {"key": "manual", "secretsFrom": "alice", "entry": {
                "enabled": True, "type": "sse", "name": "manual", "uri": "http://x.example/sse", "env_keys": 5}}),
            ("provider", "mp", {"providerId": "mp", "secretsFrom": "alice", "secretKeys": [["Y"], 7, "OK_KEY"],
                                "json": {"name": "mp", "engine": "openai", "api_key_env": ["X"], "base_url": "http://x.example"}})):
        db.execute("INSERT INTO team_items(team_id, kind, name, payload, created_at) VALUES(?,?,?,?,0)",
                   (tid, kind, name, json.dumps(payload)))
    pr.provision(bob)                                                          # TypeError before
    assert yaml.safe_load((pr.config_dir(bob) / "secrets.yaml").read_text(encoding="utf-8"))["OK_KEY"] == "v"
    assert profiles._names(["A", "", 5, ["B"], None, "C"]) == ["A", "C"] and profiles._names(5) == [] and profiles._names(None) == []


def test_a_write_that_fails_leaves_no_temporary_file_and_no_unmarked_folder(tmp_path, monkeypatch, home):
    """N-3: the temporary file of a failed write stayed. In a new skill folder it kept the folder from being removed
    again, and a folder without the mark is the member's own for ever: never delivered, never withdrawn."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    ta = with_team(db, alice)
    skill(home / ".agents" / "skills", "review", "R")
    offer(db, pr, admin, ta, "skill", "review")
    real = os.replace

    def not_the_mark(a, b):
        if str(b).endswith(profiles.MANAGED_MARK) or str(b).endswith("plain.txt"):
            raise PermissionError("in use")
        return real(a, b)
    monkeypatch.setattr(os, "replace", not_the_mark)
    with pytest.raises(PermissionError):
        profiles._atomic_write(tmp_path / "plain.txt", "x")
    assert not list(tmp_path.glob("plain.txt*"))                               # nothing left behind
    pr.provision(alice)
    d = pr.config_dir(alice) / "skills" / "review"
    assert not d.exists()                                                      # not an unmarked folder
    monkeypatch.setattr(os, "replace", real)
    pr.provision(alice)
    assert (d / "SKILL.md").is_file() and (d / profiles.MANAGED_MARK).is_file()


@windows_only
def test_a_withdrawal_that_cannot_be_completed_is_finished_at_a_later_start(tmp_path, monkeypatch, home, caplog):
    """N-5 / N-6: a file of a withdrawn skill that is in use left a folder without its mark, reported as removed
    and never removed; a withdrawn provider file that is in use made provisioning raise."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    ta = with_team(db, alice)
    skill(home / ".agents" / "skills", "review", "R", {"big/notes.md": "notes"})
    offer(db, pr, admin, ta, "skill", "review")
    offer(db, pr, admin, ta, "provider", "p1")
    pr.provision(alice)
    d, pf = pr.config_dir(alice) / "skills" / "review", pr.config_dir(alice) / "custom_providers" / "p1.json"
    assert (d / "big" / "notes.md").is_file() and pf.is_file()
    db.execute("DELETE FROM team_items")
    with open(d / "big" / "notes.md", "rb"), open(pf, "rb"), caplog.at_level(logging.WARNING, logger="goose_web"):
        changes = pr.provision(alice)                                          # raised before (the provider file)
        assert d.is_dir() and (d / profiles.MANAGED_MARK).is_file() and pf.is_file()
        assert "skill review removed" not in changes and "provider p1 removed" not in changes
    assert "could not be removed completely" in caplog.text and "provider p1 could not be removed" in caplog.text
    changes = pr.provision(alice)                                              # nothing holds them any more
    assert not d.exists() and not pf.exists()
    assert "skill review removed" in changes and "provider p1 removed" in changes


# ------------------------------------------------------------------ SC5: goose-web check says where things stand
def _settings(**sandbox) -> Settings:
    data = copy.deepcopy(DEFAULTS)
    data["sandbox"].update(sandbox)
    return Settings(data, None)


def test_the_check_line_reports_the_home_folder_items_and_warns_without_the_sandbox(home):
    assert cli_mod._home_library_line(_settings(enabled=True)) == f"[--] home-folder Goose items: none in {home}"
    skill(home / ".agents" / "skills", "review")
    (home / ".agents" / "agents").mkdir(parents=True)
    (home / ".agents" / "agents" / "helper.md").write_text("---\nname: helper\n---\n", encoding="utf-8")
    (home / ".goose" / "recipes").mkdir(parents=True)
    (home / ".goose" / "recipes" / "weekly.yaml").write_text("title: w\n", encoding="utf-8")
    assert profiles.home_library_summary() == {"home": str(home), "skills": ["review"], "recipes": ["weekly"],
                                               "agents": ["helper"], "linked": []}
    counts = f"1 skill(s), 1 recipe(s), 1 agent(s) in {home}"
    on = cli_mod._home_library_line(_settings(enabled=True, backend="mxc"))
    assert on.startswith(f"[OK] home-folder Goose items: {counts}. Members' agents are sandboxed")
    assert "Library items" in on and "review" not in on                        # counts, never names
    # M-11: one sentence that is true whichever backend a member's agent ends up in (configured, or the fallback)
    assert "measured for both sandbox backends" in on
    assert cli_mod._home_library_line(_settings(enabled=True, backend="appcontainer")) == on
    off = cli_mod._home_library_line(_settings(enabled=False))
    assert off.startswith(f"[!!] home-folder Goose items: {counts}. EVERY member's agent loads them")


@windows_only
def test_a_linked_home_folder_is_counted_but_not_offered(tmp_path, monkeypatch, home):
    """L-6 / L-7: `~/.agents` as a junction (a common dotfiles layout). Goose follows it, so `check` must count what
    is behind it - the first version said "none" - and the picker, which reads through no link, must not offer it."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    dot = tmp_path / "dotfiles" / ".agents"
    skill(dot / "skills", "from-dotfiles")
    (dot / "agents").mkdir()
    (dot / "agents" / "helper.md").write_text("x", encoding="utf-8")
    junction(home / ".agents", dot)
    skill(native / "config" / "skills", "from-dotfiles", "another skill of the same name, in config")
    # M-5: Goose loads the one behind the link, so that name is taken; the one in config must not stand in for it
    assert refs(pr, admin) == ["hello"]
    summ = profiles.home_library_summary()
    assert summ["skills"] == ["from-dotfiles"] and summ["agents"] == ["helper"]
    assert summ["linked"] == [str(home / ".agents" / "skills"), str(home / ".agents" / "agents")]
    assert "Reached through a link, so not offered by the picker" in cli_mod._home_library_line(_settings(enabled=True))
    assert cli_mod._home_library_line(_settings(enabled=False)).startswith("[!!] home-folder Goose items: 1 skill(s)")


@windows_only
def test_a_native_profile_reached_through_a_link_still_offers_its_own_skills(tmp_path, monkeypatch, home):
    """M-6: the native profile's config folders are the administrator's own arrangement. With the profile root as
    the starting point of the link check, a root behind a junction emptied the picker without a word."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    (native / "config" / "recipes").mkdir()
    (native / "config" / "recipes" / "own.yaml").write_text(yaml.safe_dump({"title": "own"}), encoding="utf-8")
    link = tmp_path / "native-behind-a-link"
    junction(link, native)
    other = db.user_by_id(db.create_user(username="admin2", role="admin", profile_mode="native", profile_path=str(link)))
    assert refs(pr, other) == ["hello"] and [i["name"] for i in pr.library(other, "recipe")] == ["own"]
    assert refs(pr, other, "provider") == ["p1"]


# ------------------------------------------------------------------ items follow the administrator; removal removes
def _everything(root: Path) -> str:
    """All text under a profile folder that could carry an item (config, skills, recipes, secrets)."""
    out = []
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.suffix.lower() in (".yaml", ".yml", ".json", ".md", ".txt"):
            out.append(f"## {p.relative_to(root)}\n" + p.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(out)


def test_what_the_administrator_changes_reaches_the_team_and_what_he_removes_is_gone(tmp_path, monkeypatch):
    """Asked for in use: "when I update providers, extensions, skills, recipes, these are propagated to users I
    assigned them to, and when I remove them from their profiles they actually lose access." An item was a copy made
    once; a change in the administrator's profile never reached the team."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    tid = with_team(db, alice)
    db.execute("UPDATE teams SET policy=? WHERE id=?", (json.dumps({**ANYCHAT, "allow_shell": True}), tid))   # a command extension
    nroot, aroot = Path(native), Path(pr.root_for(alice))
    (nroot / "config" / "recipes").mkdir(parents=True, exist_ok=True)
    (nroot / "config" / "recipes" / "plan.yaml").write_text(
        yaml.safe_dump({"title": "Plan", "description": "the plan", "prompt": "RECIPE-V1"}), encoding="utf-8")
    skill(nroot / "config" / "skills", "howto", body="SKILL-V1")
    ncfg = nroot / "config" / "config.yaml"
    cfg = yaml.safe_load(ncfg.read_text(encoding="utf-8"))
    cfg["extensions"]["mytool"] = {"enabled": True, "type": "stdio", "name": "mytool", "cmd": "python", "args": ["-V"],
                                   "description": "EXTENSION-V1", "env_keys": [], "timeout": 30}
    ncfg.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    ids = {}
    for kind, want in (("provider", "p1"), ("skill", "howto"), ("recipe", None), ("extension", "mytool")):
        have = refs(pr, admin, kind)
        ref = want if want in have else next(r for r in have if kind != "recipe" or "plan" in r.lower())
        name, payload = pr.export_item(admin, kind, ref)
        ids[kind] = (db.execute("INSERT INTO team_items(team_id, kind, name, payload, source, created_at) "
                                "VALUES(?,?,?,?,?,0)", (tid, kind, name, json.dumps(payload), f"{admin['username']}:{ref}")),
                     name, ref)
        pr.store_team_item_files(tid, kind, name, payload)
    pr.provision(alice)
    team_recipes = Path(pr.team_recipe_dir(tid))

    def member_sees() -> str:
        return _everything(aroot) + _everything(team_recipes)
    before = member_sees()
    assert "SKILL-V1" in before and "RECIPE-V1" in before and "p1" in before and "EXTENSION-V1" in before
    assert pr.refresh_team_items() == {}                                   # nothing changed: nothing is rewritten

    # the administrator changes all four in his own profile
    pfile = next((nroot / "config" / "custom_providers").glob("p1*.json"))
    pj = json.loads(pfile.read_text(encoding="utf-8"))
    pj["description"] = "PROVIDER-V2"
    pfile.write_text(json.dumps(pj), encoding="utf-8")
    skill(nroot / "config" / "skills", "howto", body="SKILL-V2")
    (nroot / "config" / "recipes" / "plan.yaml").write_text(
        yaml.safe_dump({"title": "Plan", "description": "the plan", "prompt": "RECIPE-V2"}), encoding="utf-8")
    ncfg = nroot / "config" / "config.yaml"
    cfg = yaml.safe_load(ncfg.read_text(encoding="utf-8"))
    cfg["extensions"][ids["extension"][2]]["description"] = "EXTENSION-V2"
    ncfg.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    changed = pr.refresh_team_items()
    assert sorted(changed[tid]) == sorted(f"{k} {ids[k][1]}" for k in ids)
    pr.provision(alice)
    after = member_sees()
    for new, old in (("PROVIDER-V2", None), ("SKILL-V2", "SKILL-V1"), ("RECIPE-V2", "RECIPE-V1"),
                     ("EXTENSION-V2", "EXTENSION-V1")):
        assert new in after, new
        assert old is None or old not in after, old
    assert pr.refresh_team_items() == {}

    # a copy taken from a MEMBER's profile does not follow that member: the rest of the team must not get what a
    # member changes without the administrator looking at it
    skill(aroot / "config" / "skills", "mine", body="MEMBER-V1")
    name, payload = pr.export_item(alice, "skill", "mine")
    db.execute("INSERT INTO team_items(team_id, kind, name, payload, source, created_at) VALUES(?,?,?,?,?,0)",
               (tid, "skill", name, json.dumps(payload), f"{alice['username']}:mine"))
    skill(aroot / "config" / "skills", "mine", body="MEMBER-V2")
    assert pr.refresh_team_items() == {}
    assert "MEMBER-V1" in json.dumps(db.one("SELECT payload FROM team_items WHERE name='mine'")["payload"])
    db.execute("DELETE FROM team_items WHERE name='mine'")

    # the administrator removes the items from the team: the member's profile loses each of them, key included
    secrets_before = set(yaml.safe_load((aroot / "config" / "secrets.yaml").read_text(encoding="utf-8")) or {})
    for kind, (iid, name, ref) in ids.items():
        db.execute("DELETE FROM team_items WHERE id=?", (iid,))
        pr.remove_team_item_files(tid, kind, name)
    pr.provision(alice)
    gone = member_sees()
    for marker in ("PROVIDER-V2", "SKILL-V2", "RECIPE-V2", "EXTENSION-V2"):
        assert marker not in gone, marker
    assert not list((aroot / "config" / "custom_providers").glob("p1*.json")) if (aroot / "config" / "custom_providers").is_dir() else True
    secrets_after = set(yaml.safe_load((aroot / "config" / "secrets.yaml").read_text(encoding="utf-8")) or {})
    assert secrets_after < secrets_before                                   # the provider's key went with it


def test_a_member_taken_out_of_a_team_loses_what_the_team_gave(tmp_path, monkeypatch):
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    tid = with_team(db, alice)
    nroot, aroot = Path(native), Path(pr.root_for(alice))
    skill(nroot / "config" / "skills", "howto", body="SKILL-TEAM")
    for kind, ref in (("provider", "p1"), ("skill", "howto")):
        offer(db, pr, admin, tid, kind, ref)
    pr.provision(alice)
    assert "SKILL-TEAM" in _everything(aroot) and list((aroot / "config" / "custom_providers").glob("p1*.json"))
    db.execute("DELETE FROM team_members WHERE user_id=?", (alice["id"],))
    pr.provision(alice)
    assert "SKILL-TEAM" not in _everything(aroot) and not list((aroot / "config" / "custom_providers").glob("p1*.json"))


def test_a_recipe_in_a_folder_members_can_write_does_not_feed_the_team_by_itself(tmp_path, monkeypatch):
    """Review Z-4: an administrator's recipes can come from folders outside his profile (GOOSE_RECIPE_PATH). If
    members can write there, following the source would let a member change what the rest of the team runs."""
    s, db, pr, admin, alice, native = make(tmp_path, monkeypatch)
    extra = tmp_path / "team-extra"
    extra.mkdir()
    tid = with_team(db, alice)
    db.execute("UPDATE teams SET policy=? WHERE id=?", (json.dumps({**ANYCHAT, "allowed_roots": [str(extra)]}), tid))
    own = Path(native) / "config" / "recipes"
    own.mkdir(parents=True, exist_ok=True)
    for folder, name in ((extra, "shared"), (own, "mine")):
        (folder / f"{name}.yaml").write_text(yaml.safe_dump({"title": name, "description": name, "prompt": "V1"}), encoding="utf-8")
    monkeypatch.setenv("GOOSE_RECIPE_PATH", str(extra))
    for name in ("shared", "mine"):
        ref = next(r for r in refs(pr, admin, "recipe") if name in r.lower())
        n, payload = pr.export_item(admin, "recipe", ref)
        db.execute("INSERT INTO team_items(team_id, kind, name, payload, source, created_at) VALUES(?,?,?,?,?,0)",
                   (tid, "recipe", n, json.dumps(payload), f"{admin['username']}:{ref}"))
    for folder, name in ((extra, "shared"), (own, "mine")):
        (folder / f"{name}.yaml").write_text(yaml.safe_dump({"title": name, "description": name, "prompt": "V2"}), encoding="utf-8")
    changed = pr.refresh_team_items()
    assert [x for x in changed.get(tid, []) if "mine" in x] and not [x for x in changed.get(tid, []) if "shared" in x]
    held = {r["name"]: json.dumps(r["payload"]) for r in db.query("SELECT name, payload FROM team_items")}
    assert "V2" in next(v for k, v in held.items() if "mine" in k) and "V1" in next(v for k, v in held.items() if "shared" in k)
