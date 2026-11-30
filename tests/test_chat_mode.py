"""FIX chat-mode-removed-by-goose (1.28.1): Goose 1.60 removed the `chat` approval mode and Goose 1.61.1 silently
runs it as `approve` (measured, see .specify/bugs/chat-mode-removed-by-goose/assess.md). Goose Web must stop
offering, accepting, storing and reporting it, and must not label a chat with a mode Goose is not in.

Every test here fails on 1.28.0 and passes after the fix.
"""
import json
import re
import time
from pathlib import Path

import goose_web
from goose_web import policy as pol
from goose_web.db import Database

JS = Path(goose_web.__file__).parent / "static" / "js"


def _db(tmp_path) -> Database:
    return Database(tmp_path / "goose-web.db")


def _team(db: Database, policy: dict, name: str = "t") -> int:
    return db.execute("INSERT INTO teams(name, policy, created_at) VALUES(?,?,?)",
                      (name, json.dumps(policy), time.time()))


def _json_col(value):
    """A JSON column as a dict. sqlite3 stores text; the row converter may already have decoded it."""
    return json.loads(value) if isinstance(value, str) else value


# ---------------------------------------------------------------- the migration of a stored value
def test_stored_chat_mode_is_migrated_to_approve_once(tmp_path):
    db = _db(tmp_path)
    tid = _team(db, {"allowed_providers": ["*"], "allowed_models": ["*"], "allowed_modes": ["chat"]})
    uid = db.create_user(username="u1", role="user", password_hash="x", auth_source="local",
                         policy_overrides=json.dumps({"allowed_modes": ["chat", "approve"]}))
    lost = _team(db, {"allowed_modes": ["auto", "chat"]}, name="lost")

    assert pol.apply_removed_modes(db) == 3          # two teams + one user override

    assert _json_col(db.one("SELECT policy FROM teams WHERE id=?", (tid,))["policy"])["allowed_modes"] == ["approve"]
    # the other mode it had is kept, in its order
    assert _json_col(db.one("SELECT policy FROM teams WHERE id=?", (lost,))["policy"])["allowed_modes"] == \
        ["auto", "approve"]
    assert _json_col(db.one("SELECT policy_overrides FROM users WHERE id=?", (uid,))["policy_overrides"])[
        "allowed_modes"] == ["approve"]              # de-duplicated, chat gone
    # every change is audited, with the team or the person it belonged to
    rows = db.query("SELECT action, target, detail FROM audit WHERE action='team.mode_migrated' ORDER BY id")
    assert len(rows) == 3
    assert {r["target"] for r in rows} >= {"t", "u1"}
    assert all(_json_col(r["detail"])["from"] == "chat" for r in rows)

    # running it again changes nothing (the settings key stopped it)
    assert pol.apply_removed_modes(db) == 0
    assert db.get_setting("removed_modes_applied")


def test_migration_leaves_teams_without_chat_alone(tmp_path):
    db = _db(tmp_path)
    tid = _team(db, {"allowed_modes": ["auto", "approve", "smart_approve"]})
    before = db.one("SELECT policy FROM teams WHERE id=?", (tid,))["policy"]
    assert pol.apply_removed_modes(db) == 0
    assert db.one("SELECT policy FROM teams WHERE id=?", (tid,))["policy"] == before


def test_migration_is_a_no_op_on_an_empty_database(tmp_path):
    db = _db(tmp_path)
    assert pol.apply_removed_modes(db) == 0
    assert db.get_setting("removed_modes_applied")


# ---------------------------------------------------------------- the mode vocabulary
def test_chat_is_no_longer_a_guarded_mode():
    assert "chat" not in pol.GUARDED_MODES
    assert pol.GUARDED_MODES == ["approve"]
    # a guarded team that allows everything gets exactly the mode Goose still has and the guard can see
    assert pol.guarded_modes(["*"]) == ["approve"]
    assert pol.guarded_modes(["auto", "approve"]) == ["approve"]
    # a value Goose no longer has is never handed back, migrated or not
    assert pol.guarded_modes(["chat"]) == ["approve"]
    assert pol.guarded_modes(["auto", "chat"]) == ["approve"]


def test_set_mode_chat_is_refused_for_a_team_that_does_not_allow_it():
    """The firewall must not pass `chat` through to Goose on the strength of a stale stored list."""
    now = {"allowed_modes": ["approve"], "allowed_providers": ["*"], "allowed_models": ["*"]}
    try:
        pol.check("session/set_mode", {"sessionId": "s", "modeId": "chat"},
                  is_admin=False, policy=now, roots=[])
        raise AssertionError("a team that allows only approve accepted the mode 'chat'")
    except pol.Denied as e:
        assert "mode not allowed" in str(e)


def test_guarded_team_firewall_refuses_chat():
    on = pol.effective_policy({"role": "user"},
                              [{"id": 1, "name": "t", "policy": {"allowed_modes": ["*"],
                                                                 "guard": {"enabled": True}}}])
    assert on["allowed_modes"] == ["approve"]
    try:
        pol.check("session/set_mode", {"sessionId": "s", "modeId": "chat"}, is_admin=False, policy=on, roots=[])
        raise AssertionError("a guarded team accepted the mode 'chat'")
    except pol.Denied:
        pass


# ---------------------------------------------------------------- what the chat is recorded as
def test_set_mode_does_not_record_a_mode_goose_did_not_report():
    """hub._post_response used to copy the REQUESTED mode into the chat's load result, so a chat was labelled with a
    mode Goose had replaced. The recorded mode must come from Goose, or be marked unknown."""
    src = (Path(goose_web.__file__).parent / "hub.py").read_text(encoding="utf-8")
    assert 'currentModeId": params.get("modeId")' not in src
    assert '{**o, "currentValue": params.get("modeId")}' not in src
    assert "MODE_UNKNOWN" in src


# ---------------------------------------------------------------- what a profile is written
def test_a_profile_is_never_written_a_mode_goose_removed(tmp_path):
    """profiles.provision reset the mode with the first stored value, whatever it was; with a team that allowed only
    "chat" that wrote a value Goose 1.60+ silently runs as approve."""
    src = (Path(goose_web.__file__).parent / "profiles.py").read_text(encoding="utf-8")
    block = src[src.index('modes = pol.get("allowed_modes")'):]
    block = block[:block.index("changes.append")]
    assert 'REMOVED_MODES' in block, block          # the mapping is consulted
    assert "modes[0]" not in block, block           # the old "first stored value, whatever it is"


# ---------------------------------------------------------------- the front enddef test_picker_and_admin_offer_only_goose_modes():
    modes_src = (JS / "chatoptions.js").read_text(encoding="utf-8")
    head = modes_src.split("EFFORTS")[0]
    values = re.findall(r"value: '(\w+)'", head)
    assert values == ["auto", "approve", "smart_approve"], values
    assert "'chat'" not in head and '"chat"' not in head
    admin = (JS / "views" / "admin.js").read_text(encoding="utf-8")
    line = next(line for line in admin.splitlines() if "MODE_CHOICES" in line and "=" in line)
    assert "'chat'" not in line, line
    assert "Chat only" not in line, line
