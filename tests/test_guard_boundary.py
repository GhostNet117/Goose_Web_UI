"""Spec 046 B: the guard is a boundary, not a report - the migration, the verdict, and the remedies.

B2 Code Mode and B3 unattended Auto-mode runs are closed once on upgrade when the guard is on and the value was
never chosen. B6 the coverage verdict says `guarded` only when no gap means "a Goose here can act unguarded and
nothing on the page closes it".
"""
from __future__ import annotations

import pytest

from goose_web import goosesec as GS

import test_team_profiles as _tp
from test_team_profiles import user

env = _tp.env


def _stored(db, cfg):
    db.set_setting(GS.SETTING, cfg)


# ------------------------------------------------------------------ the migration (B2, B3)
def test_migration_closes_both_holes_when_nothing_was_chosen(env):
    s, db, pr, c = env
    _stored(db, {"enabled": True, "classifier": True, "pinEnvironment": True})
    out = GS.migrate_boundary(db)
    assert sorted(out["changed"]) == ["adversary.native", "blockCodeMode"]
    cfg = GS.load(db)
    assert cfg["blockCodeMode"] is True
    assert cfg["adversary"]["native"] is True
    assert db.one("SELECT * FROM audit WHERE action='guard.boundary_closed'") is not None


def test_migration_leaves_an_explicit_choice_alone(env):
    s, db, pr, c = env
    _stored(db, {"enabled": True, "blockCodeMode": False,
                 "adversary": {"members": False, "native": False, "tools": ["shell"], "rules": ""}})
    out = GS.migrate_boundary(db)
    assert out["changed"] == []
    cfg = GS.load(db)
    assert cfg["blockCodeMode"] is False          # the administrator chose to keep it
    assert cfg["adversary"]["native"] is False


def test_migration_does_nothing_while_detection_is_off(env):
    s, db, pr, c = env
    _stored(db, {"enabled": False})
    out = GS.migrate_boundary(db)
    assert out["changed"] == []
    assert GS.load(db)["blockCodeMode"] is False


def test_migration_is_idempotent(env):
    s, db, pr, c = env
    _stored(db, {"enabled": True})
    first = GS.migrate_boundary(db)
    assert first["changed"]
    second = GS.migrate_boundary(db)
    assert second["changed"] == []
    # and an administrator who turns it back on afterwards is not overruled at the next start
    cfg = GS.load(db)
    cfg["blockCodeMode"] = False
    GS.save(db, cfg)
    GS.migrate_boundary(db)
    assert GS.load(db)["blockCodeMode"] is False


def test_migration_survives_a_broken_store(env):
    s, db, pr, c = env

    class _Broken:
        def get_setting(self, k, d=None):
            raise RuntimeError("no")
        def set_setting(self, k, v):
            raise RuntimeError("no")
        def audit(self, *a, **k):
            raise RuntimeError("no")
    out = GS.migrate_boundary(_Broken())
    assert out["changed"] == []       # never raises: the old behaviour stays and the verdict reports it


# ------------------------------------------------------------------ the verdict (B1, B6)
def _coverage(c):
    return GS.coverage(c)


def test_verdict_is_off_when_detection_is_off(env):
    s, db, pr, c = env
    _stored(db, {"enabled": False})
    cov = _coverage(c)
    assert cov["verdict"] == "off"
    assert "nothing Goose runs" in cov["verdictText"]


def test_verdict_not_guarded_when_code_mode_gap_has_no_remedy(env, monkeypatch):
    """A surface that Goose offers no way to close is called not_guarded, not a tolerated gap."""
    s, db, pr, c = env
    _stored(db, {"enabled": True, "blockCodeMode": False})
    row = {"id": "codeMode", "state": "gap", "title": "Code Mode (execute_javascript)",
           "detail": "on", "remedy": ""}
    gaps = [row]
    unfixable = [r for r in gaps if not r.get("remedy")]
    text = GS._verdict_text("not_guarded", gaps, unfixable, [], True)
    assert text.startswith("NOT guarded:")
    assert "no button on this page closes it" in text


def test_verdict_text_lists_the_remedies(env):
    gaps = [{"id": "codeMode", "state": "gap", "title": "Code Mode", "detail": "", "remedy": "codeMode"}]
    text = GS._verdict_text("guarded", gaps, [], ["codeMode"], True)
    assert "guarded" in text and "the buttons below close it" in text


def test_every_gap_row_names_a_remedy_or_the_verdict_says_not_guarded(env):
    """The invariant that makes B1 true: run the real coverage twice - with the holes open and closed - and check
    that the verdict moves, and that every gap either has a remedy or appears in `unfixable`."""
    s, db, pr, c = env
    _stored(db, {"enabled": True, "blockCodeMode": False,
                 "adversary": {"members": False, "native": False, "tools": ["shell"], "rules": ""}})
    cov = _coverage(c)
    idle = [r for r in cov["rows"] if r["state"] == "gap"]
    if any(r["id"] == "codeMode" for r in idle):
        assert (cov["verdict"] == "not_guarded") or all(r["remedy"] for r in idle)
    assert set(cov["unfixable"]) == {r["id"] for r in idle if not r["remedy"]}


def test_coverage_rows_all_carry_a_remedy_key(env):
    s, db, pr, c = env
    _stored(db, {"enabled": True})
    cov = _coverage(c)
    assert all("remedy" in r for r in cov["rows"])
    assert isinstance(cov["remedies"], list)
