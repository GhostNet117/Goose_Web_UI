"""Spec 042: a managed native .goosehints starts with the hints, not with a "managed by Goose Web" notice.

The native profile's .goosehints is the global hints file of the operating-system account, so the model reads it in
every session there (Goose Web, Goose Desktop, the goose CLI, scheduled runs). Since 1.28.2 it starts with the
precedence note. The header that 1.7.0 - 1.28.1 wrote is still recognised as Goose Web's own (adopt refusal, the
"replaced, not adopted" warning), and the gateway rewrites a file that still has it when it starts. The notice for
people lives in Settings > Goose hints and View effective hints."""
import logging
from pathlib import Path

from goose_web import app as gw_app
from goose_web.profiles import (HINTS_HEADER, LEGACY_NATIVE_HINTS_HEADER, NATIVE_HINTS_SETTING, NATIVE_HINTS_START,
                                PRECEDENCE_NOTE, written_by_goose_web)

from tests.test_team_profiles import client_for, env, sign_in, team, user  # noqa: F401  (env: fixture)

REPO = Path(__file__).resolve().parent.parent
FIRST_LINE = "# How to use these hints: they are listed from lowest to highest precedence. Team hints come\n"


def _managed_admin(db, tmp_path, file_text=None):
    """A native admin with managed native hints on and one team document; optionally an existing native file."""
    native = tmp_path / "appdata"
    (native / "config").mkdir(parents=True)
    hints = native / "config" / ".goosehints"
    if file_text is not None:
        hints.write_text(file_text, encoding="utf-8")
    admin = user(db, "root", role="admin", profile_mode="native", profile_path=str(native))
    tid = team(db, "Admins")
    db.set_user_team(admin["id"], tid)
    hid = db.execute("INSERT INTO hints_docs(name, content, updated_at) VALUES('Admin rules', '- rule A', 0)")
    db.execute("INSERT INTO team_hints(team_id, hints_id) VALUES(?,?)", (tid, hid))
    db.set_setting(NATIVE_HINTS_SETTING, admin["id"])
    return db.user_by_id(admin["id"]), hints


def _backups(s) -> list:
    d = s.system_dir / "backups" / "native-hints"
    return sorted(d.iterdir()) if d.exists() else []


# ------------------------------------------------------------------ US1: the model gets the hints
def test_native_hints_have_no_header(env, tmp_path):
    s, db, pr, c = env
    admin, _ = _managed_admin(db, tmp_path)
    text = pr.compose_hints(admin)
    assert text.startswith(FIRST_LINE)                     # the very first character: no blank line before it
    assert text.startswith(NATIVE_HINTS_START) and "Managed by Goose Web" not in text
    assert "# ==== Team: Admins (final" in text and "- rule A" in text
    # a member's isolated profile is unchanged: its own header, then the note
    assert pr.compose_hints(user(db, "ann")).startswith(HINTS_HEADER + PRECEDENCE_NOTE)


def test_the_ui_says_direct_edits_are_overwritten(env, tmp_path):
    s, db, pr, c = env
    admin, _ = _managed_admin(db, tmp_path)
    with client_for(c) as tc:
        sign_in(tc, c, admin)
        note = tc.get(f"/api/admin/users/{admin['id']}/hints").json()["note"]
    assert "changes made directly in that file are overwritten" in note and "native-hints" in note
    js = (REPO / "goose_web" / "static" / "js" / "views" / "settings.js").read_text(encoding="utf-8")
    assert "Changes made directly in that file are overwritten" in js


# ------------------------------------------------------------------ US3: Goose Web still knows its own file
def test_written_by_goose_web_knows_both_starts():
    tail = "\n# ---- boss goose hints (assigned to you) ----\n- a rule\n"
    assert written_by_goose_web(LEGACY_NATIVE_HINTS_HEADER + PRECEDENCE_NOTE + tail)    # 1.7.0 - 1.28.1
    assert written_by_goose_web(NATIVE_HINTS_START + tail)                              # 1.28.2 and later
    assert not written_by_goose_web("# my own hints\n- a rule\n")
    assert not written_by_goose_web("# How to use these hints\n- mine\n")   # a short common start is not enough
    assert not written_by_goose_web("")


def test_adopt_refuses_files_goose_web_wrote(tmp_path, capsys):
    """--adopt never turns Goose Web's own output into a hints document, whether an earlier version wrote it (the
    header) or this one (the precedence note), and replacing such a file prints no "replaced, not adopted" warning.
    A file somebody wrote is still warned about."""
    from goose_web.__main__ import main
    from goose_web.config import load_settings
    from goose_web.db import Database
    cfg = tmp_path / "config.yaml"
    cfg.write_text(f"paths:\n  profiles_root: \"{tmp_path.as_posix()}\"\n", encoding="utf-8")
    native = tmp_path / "Goose_appdata"
    (native / "config").mkdir(parents=True)
    hints = native / "config" / ".goosehints"
    assert main(["--config", str(cfg), "init", "--admin", "boss", "--password", "Long-enough-pw-1!",
                 "--native-root", str(native)]) == 0
    capsys.readouterr()
    tail = "\n# ---- boss goose hints (assigned to you) ----\n- an old rule\n"
    for text in (LEGACY_NATIVE_HINTS_HEADER + PRECEDENCE_NOTE + tail, NATIVE_HINTS_START + tail):
        hints.write_text(text, encoding="utf-8")
        assert main(["--config", str(cfg), "native-hints", "enable", "boss", "--adopt"]) == 0
        out = capsys.readouterr().out
        assert "Not adopted: the native .goosehints is already written by Goose Web." in out, out
        hints.write_text(text, encoding="utf-8")
        assert main(["--config", str(cfg), "native-hints", "enable", "boss"]) == 0
        out = capsys.readouterr().out
        assert "replaced, not adopted" not in out and "rewritten" in out, out
        assert hints.read_text(encoding="utf-8").startswith(FIRST_LINE)
    db = Database(load_settings(str(cfg)).system_dir / "goose-web.db")
    try:
        assert db.one("SELECT id FROM hints_docs WHERE name LIKE 'boss goose hints%'") is None
    finally:
        db.close()
    hints.write_text("# my own hints\n- keep me\n", encoding="utf-8")
    assert main(["--config", str(cfg), "native-hints", "enable", "boss"]) == 0
    assert "warning: the previous text was replaced, not adopted" in capsys.readouterr().out


# ------------------------------------------------------------------ US2: the upgrade applies itself at start-up
def test_start_up_rewrites_a_file_with_the_old_header(env, tmp_path):
    s, db, pr, c = env
    admin, hints = _managed_admin(db, tmp_path)
    new = pr.compose_hints(admin)
    old = LEGACY_NATIVE_HINTS_HEADER + "\n" + new        # what 1.28.1 composed: header, blank line, note, hints
    hints.write_text(old, encoding="utf-8")
    said = pr.refresh_native_hints()
    assert "rewritten for root" in said and "native-hints" in said, said
    assert hints.read_text(encoding="utf-8") == new
    backups = _backups(s)
    assert len(backups) == 1 and backups[0].read_text(encoding="utf-8") == old


def test_start_up_leaves_a_current_file_alone(env, tmp_path):
    s, db, pr, c = env
    admin, hints = _managed_admin(db, tmp_path)
    hints.write_text(pr.compose_hints(admin), encoding="utf-8")
    before = hints.stat().st_mtime_ns
    assert "is current for root: not rewritten" in pr.refresh_native_hints()
    assert hints.stat().st_mtime_ns == before and _backups(s) == []


def test_start_up_does_nothing_when_managed_hints_are_off(env, tmp_path):
    s, db, pr, c = env
    by_hand = LEGACY_NATIVE_HINTS_HEADER + "- written by hand after managed hints were turned off\n"
    admin, hints = _managed_admin(db, tmp_path, file_text=by_hand)
    db.execute("DELETE FROM settings WHERE key=?", (NATIVE_HINTS_SETTING,))
    assert pr.refresh_native_hints() == ""
    assert hints.read_text(encoding="utf-8") == by_hand and _backups(s) == []
    # a setting that names somebody who is not on the native profile writes nothing either
    db.set_setting(NATIVE_HINTS_SETTING, user(db, "ann")["id"])
    assert "not a native-profile user: nothing written" in pr.refresh_native_hints()
    assert hints.read_text(encoding="utf-8") == by_hand and _backups(s) == []


def test_start_up_refresh_never_raises(caplog):
    class Broken:
        def refresh_native_hints(self):
            raise PermissionError("Access is denied")

    class Current:
        def refresh_native_hints(self):
            return "the file is current for root: not rewritten"

    with caplog.at_level(logging.INFO, logger="goose_web"):
        gw_app._refresh_native_hints(Broken())
    assert any(r.levelno == logging.WARNING and "native hints: not refreshed at start-up (PermissionError" in r.getMessage()
               for r in caplog.records), caplog.text
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="goose_web"):
        gw_app._refresh_native_hints(Current())
    assert "native hints: the file is current for root: not rewritten" in caplog.text


def test_the_lifespan_refreshes_native_hints_before_workers_start():
    src = (REPO / "goose_web" / "app.py").read_text(encoding="utf-8")
    body = src[src.index("async def lifespan("):]
    at = body.index("_refresh_native_hints(profiles)")
    assert body.index("profiles = Profiles(settings, db)") < at < body.index("workers.start_monitor()")
    assert at < body.index("c.upstream_for(u)")
