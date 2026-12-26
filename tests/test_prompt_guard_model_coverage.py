"""FIX 2026-12-25 (prompt-guard-model-and-coverage): Prompt Guard 2 on Linux and the honesty of the coverage card.

1. The Linux installers install the Prompt Guard 2 model (as install.ps1 / upgrade.ps1 do); a failed download is a
   warning, never a stop.
2. The coverage card (Admin > Security, `goose-web security status`) asks the guard service whether the model can
   score: a missing model is a gap with its command, a model that cannot be used is a gap no button closes, and the
   detection row claims Prompt Guard 2 scoring only while it is true. Off Windows the pin row says what is pinned there
   (every Goose Web worker) as a note instead of a gap nothing closes; the Windows rule (A10) stays.
3. install.ps1 names Admin > Security. 4. The Prompt Guard card says what it scores: the chat's recent user messages.
"""
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from goose_web import goosesec as GS

import test_goosesec as T
from test_goosesec import native_admin
from test_goosesec_everywhere import FakeEnv, cov_ctx, rows

env = T.env
OVR = GS.OVERRIDE
REPO = Path(__file__).resolve().parents[1]


class FakeGuard:
    """GuardService.health() as the coverage card reads it."""

    def __init__(self, installed=True, state="idle", reason="", boom=False):
        self.installed, self.state, self.reason, self.boom = installed, state, reason, boom

    def health(self):
        if self.boom:
            raise RuntimeError("the guard service is broken")
        return {"installed": self.installed, "state": self.state, "reason": self.reason,
                "healthy": self.state in ("ok", "idle", "loading")}


@pytest.fixture
def quiet(monkeypatch):
    monkeypatch.setattr(GS, "machine_env", lambda prefix="SECURITY_": {})
    monkeypatch.delenv(OVR, raising=False)


def coverage_with(s, db, pr, guard, store=None, on_classify=False):
    fc = cov_ctx(s, db, pr, store=store)
    if on_classify:
        fc.classify.guard = guard
    else:
        fc.guard = guard
    return GS.coverage(fc)


# ------------------------------------------------------------------ 2a: the model, not only the port
async def test_a_missing_model_is_a_gap_with_its_command(env, quiet):
    s, db, pr, c = env
    cov = coverage_with(s, db, pr, FakeGuard(installed=False, state="not_installed",
                                             reason="The Prompt Guard model is not installed (goose-web guard install-model)."))
    r = rows(cov)
    assert r["classifier"]["state"] == "gap" and r["classifier"]["remedy"] == "goose-web guard install-model"
    assert "not installed" in r["classifier"]["detail"] and "patterns only" in r["classifier"]["detail"]
    assert "patterns only for now" in r["detection"]["detail"] and "Prompt Guard 2 scoring" not in r["detection"]["detail"]
    assert cov["verdict"] == "not_guarded" and "goose-web guard install-model" in cov["remedies"]
    assert "the buttons below close" not in cov["verdictText"] and "command" in cov["verdictText"]   # no button for it


async def test_a_model_that_cannot_be_used_is_a_gap_no_button_closes(env, quiet):
    s, db, pr, c = env
    cov = coverage_with(s, db, pr, FakeGuard(installed=True, state="error",
                                             reason="the guard runtime is not installed (onnxruntime)"))
    r = rows(cov)
    assert r["classifier"]["state"] == "gap" and not r["classifier"]["remedy"]
    assert "onnxruntime" in r["classifier"]["detail"] and "classifier" in cov["unfixable"]
    assert "Prompt Guard 2 scoring" not in r["detection"]["detail"]
    assert cov["verdict"] == "not_guarded" and "Prompt Guard 2 endpoint" in cov["verdictText"]


@pytest.mark.parametrize("state", ["idle", "loading", "ok"])
async def test_an_installed_model_lets_the_card_claim_the_scoring(env, quiet, state):
    s, db, pr, c = env
    r = rows(coverage_with(s, db, pr, FakeGuard(installed=True, state=state)))
    assert r["classifier"]["state"] == "ok"
    assert "Prompt Guard 2 scoring the chat's recent user messages" in r["detection"]["detail"]


async def test_a_health_that_cannot_be_read_fails_closed(env, quiet):
    s, db, pr, c = env
    r = rows(coverage_with(s, db, pr, FakeGuard(boom=True)))
    assert r["classifier"]["state"] == "gap" and "could not be read" in r["classifier"]["detail"]
    assert "Prompt Guard 2 scoring" not in r["detection"]["detail"]


async def test_the_classify_services_guard_is_asked_when_the_context_has_none(env, quiet):
    s, db, pr, c = env
    r = rows(coverage_with(s, db, pr, FakeGuard(installed=False, state="not_installed"), on_classify=True))
    assert r["classifier"]["state"] == "gap" and r["classifier"]["remedy"] == "goose-web guard install-model"


async def test_a_listening_endpoint_without_a_model_was_ok_before_the_fix(env, quiet):
    """The regression itself: listening + no model must never be `ok` (it was, through 1.32.0)."""
    s, db, pr, c = env
    fc = cov_ctx(s, db, pr, listening=True)
    fc.guard = FakeGuard(installed=False, state="not_installed")
    assert rows(GS.coverage(fc))["classifier"]["state"] != "ok"


# ------------------------------------------------------------------ 2b: the pin row off Windows
async def test_off_windows_the_pin_row_says_what_is_pinned_and_is_no_unfixable_gap(env, tmp_path, quiet, monkeypatch):
    s, db, pr, c = env
    monkeypatch.setattr(GS, "_is_windows", lambda: False)
    native_admin(db, tmp_path)
    cov = coverage_with(s, db, pr, FakeGuard(), store=None)
    r = rows(cov)
    assert r["pin"]["state"] == "info" and "Windows" not in r["pin"]["title"]
    assert f"{OVR}=true" in r["pin"]["detail"] and "re-checks" in r["pin"]["detail"]
    assert "by hand" in r["pin"]["detail"]          # what is NOT pinned there is said too
    assert "pin" not in cov["unfixable"]


async def test_off_windows_an_unmanaged_native_profile_is_still_a_gap(env, tmp_path, quiet, monkeypatch):
    s, db, pr, c = env
    monkeypatch.setattr(GS, "_is_windows", lambda: False)
    native_admin(db, tmp_path)
    fc = cov_ctx(s, db, pr, store=None)
    fc.guard = FakeGuard()
    s.data["guard"]["native_profile"] = False
    r = rows(GS.coverage(fc))
    assert r["pin"]["state"] == "gap" and "Windows" not in r["pin"]["detail"]
    assert "guard.native_profile is false" in r["pin"]["detail"]


async def test_off_windows_a_store_given_keeps_the_store_rules(env, tmp_path, quiet, monkeypatch):
    """A user-environment store (the tests' fake one) keeps the pinned / not-pinned-yet rules on every system."""
    s, db, pr, c = env
    monkeypatch.setattr(GS, "_is_windows", lambda: False)
    native_admin(db, tmp_path)
    store = FakeEnv()
    assert rows(coverage_with(s, db, pr, FakeGuard(), store=store))["pin"]["state"] == "gap"     # not pinned yet
    store.values[OVR] = "true"
    assert rows(coverage_with(s, db, pr, FakeGuard(), store=store))["pin"]["state"] == "ok"


async def test_on_windows_an_unpinned_administrator_stays_a_gap(env, tmp_path, quiet, monkeypatch):
    """Independent review 2026-12-08 (A10), unchanged: native_env false on Windows is a gap, not a note."""
    s, db, pr, c = env
    monkeypatch.setattr(GS, "_is_windows", lambda: True)
    native_admin(db, tmp_path)
    s.data["guard"]["native_env"] = False
    r = rows(coverage_with(s, db, pr, FakeGuard(), store=None))
    assert r["pin"]["state"] == "gap" and "Windows user environment" in r["pin"]["detail"]
    assert r["pin"]["title"] == "Locked in the Windows environment"


# ------------------------------------------------------------------ 1: the Linux installers
def _block(text: str, start: str, end: str) -> str:
    i = text.index(start)
    return text[i:text.index(end, i)]


def test_install_sh_installs_the_model_as_the_service_user_and_only_warns():
    sh = (REPO / "scripts" / "install.sh").read_text(encoding="utf-8")
    line = 'run_as_user "$PY" -m goose_web --config "$CFG" guard install-model --if-missing || rc=$?'
    assert sh.count(line) == 1
    # after the configuration and the optional init, before the AppArmor profile and the service start
    assert sh.index("--admin init") < sh.index(line) < sh.index("# ---------------------------------------------------------------------------------------------------- AppArmor")
    assert sh.index(line) < sh.index("systemctl enable --now goose-web.service")
    block = _block(sh, "Prompt Guard model", "AppArmor")
    assert "warn " in block and "die " not in block                    # a failed download never stops the install
    nxt = sh[sh.index("Next steps:"):]
    assert "guard install-model --if-missing" in nxt


def test_upgrade_sh_installs_the_model_before_the_check_and_the_restart():
    sh = (REPO / "scripts" / "upgrade.sh").read_text(encoding="utf-8")
    line = 'capture "$PY" -m goose_web --config "$CONFIG" guard install-model --if-missing || rc=$?'
    assert sh.count(line) == 1
    assert sh.index('say "dependencies installed"') < sh.index(line) < sh.index("sandbox install-mxc --if-missing || rc=$?")
    assert sh.index(line) < sh.index('systemctl restart "$SERVICE_NAME"')
    block = _block(sh, "5b. prompt guard model", "6. mxc")
    assert "WARNING" in block and "fail " not in block
    assert "5b. guard install-model --if-missing" in sh[:3000]           # the step list in the header


def _working_bash() -> str | None:
    """A bash that runs. On Windows the `bash` on PATH is often System32's WSL launcher, which exits 1 without a Linux
    distribution ("... no installed distributions") - GitHub's windows-latest has it, and the 1.32.1 tag's CI failed on
    it (2026-12-26). Git for Windows' own bash is used then: <Git>\\bin\\bash.exe next to <Git>\\cmd\\git.exe."""
    cands = []
    found = shutil.which("bash")
    if found:
        cands.append(found)
    if os.name == "nt":
        git = shutil.which("git")
        if git:
            root = Path(git).resolve().parent.parent
            cands += [str(root / "bin" / "bash.exe"), str(root / "usr" / "bin" / "bash.exe")]
    for cand in cands:
        try:
            if Path(cand).is_file() and subprocess.run([cand, "-c", "exit 0"], capture_output=True,
                                                       timeout=30).returncode == 0:
                return cand
        except (OSError, subprocess.SubprocessError):
            continue
    return None


BASH = _working_bash()


@pytest.mark.skipif(BASH is None and not os.environ.get("GITHUB_ACTIONS"),
                    reason="no bash that runs here (on Windows: neither on PATH nor Git for Windows')")
@pytest.mark.parametrize("script", ["install.sh", "upgrade.sh"])
def test_the_linux_scripts_still_parse(script):
    # On GitHub's runners this must run: a skip there would leave the Linux scripts unchecked by CI and still read green
    # (the job logs need a login, so a green run is the only public proof that they were parsed).
    assert BASH, "no bash that runs on this CI runner: the Linux scripts would go unchecked"
    r = subprocess.run([BASH, "-n", (REPO / "scripts" / script).as_posix()], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr


# ------------------------------------------------------------------ 3, 4: the words
def test_install_ps1_names_admin_security():
    ps = (REPO / "scripts" / "install.ps1").read_text(encoding="utf-8")
    assert "Admin > Prompt guard" not in ps and ps.count("Admin > Security") >= 3


def test_the_prompt_guard_card_says_it_scores_the_users_messages():
    js = (REPO / "goose_web" / "static" / "js" / "views" / "admin.js").read_text(encoding="utf-8")
    facts = js[js.index("const PG_FACTS"):js.index("const ADV_FACTS")]
    assert "recent user messages" in facts and "not in what tools return" in facts
    assert "in what the chat reads" not in facts
    doc = (REPO / "docs" / "ADMINISTRATION.md").read_text(encoding="utf-8")
    table = doc[doc.index("**What each one catches**"):]
    table = table[:table.index("\n\n", table.index("| Looks at"))]
    assert "recent user messages" in table and "in what the chat reads" not in table
    sw = (REPO / "goose_web" / "static" / "sw.js").read_text(encoding="utf-8")
    assert int(re.search(r"const VERSION = 'gw-shell-v(\d+)';", sw).group(1)) >= 47   # the cache name moved with admin.js


# ------------------------------------------------------------------ the command line
def test_cli_security_status_says_whether_the_model_can_score(env, capsys, monkeypatch):
    """`goose-web security status` printed only the switch ("classifier (Prompt Guard 2): on") - also with no model."""
    s, db, pr, c = env
    monkeypatch.setenv("GOOSE_WEB__GUARD__NATIVE_PROFILE", "true")
    s.system_dir.mkdir(parents=True, exist_ok=True)
    from goose_web.db import Database
    Database(s.system_dir / "goose-web.db").close()
    assert T.cli(["security", "status"]) == 0
    out = capsys.readouterr().out
    assert "Prompt Guard 2 model: NOT usable" in out and "goose-web guard install-model" in out
    from goose_web import guardmodel
    monkeypatch.setattr(guardmodel, "verify_dir", lambda d, deep=False: "")
    assert T.cli(["security", "status"]) == 0
    assert "Prompt Guard 2 model: installed" in capsys.readouterr().out


def test_cli_security_status_off_windows_says_what_is_pinned(env, capsys, monkeypatch):
    """Off Windows the pin line read "(user environment SECURITY_PROMPT_ENABLED_OVERRIDE: not set)", always - as if
    the pin were missing, where there is no user environment at all. It says what is pinned there, as the card does."""
    s, db, pr, c = env
    monkeypatch.setenv("GOOSE_WEB__GUARD__NATIVE_PROFILE", "true")
    s.system_dir.mkdir(parents=True, exist_ok=True)
    from goose_web.db import Database
    Database(s.system_dir / "goose-web.db").close()

    def pin_line() -> str:
        assert T.cli(["security", "status"]) == 0
        return next(x for x in capsys.readouterr().out.splitlines() if "pinned in the environment" in x)

    monkeypatch.setattr(GS, "_is_windows", lambda: False)
    line = pin_line()
    assert "not set" not in line and "no user environment on this system" in line
    assert f"every Goose Web worker gets {GS.OVERRIDE}=true at its start" in line
    monkeypatch.setenv("GOOSE_WEB__GUARD__NATIVE_PROFILE", "false")   # the administrator's own workers get no pin then
    line = pin_line()
    assert "members' agents get" in line and "not managed" in line and "every Goose Web worker" not in line
    monkeypatch.setenv("GOOSE_WEB__GUARD__NATIVE_PROFILE", "true")
    assert T.cli(["security", "off"]) == 0   # detection off: nothing is pinned, and the line does not say it is
    capsys.readouterr()
    line = pin_line()
    assert "no user environment on this system" in line and "every Goose Web worker" not in line

    class _UserEnv:   # the Windows user environment, read only here
        def get(self, name):
            return None

    monkeypatch.setattr(GS, "_is_windows", lambda: True)
    monkeypatch.setattr(GS, "UserEnv", _UserEnv)
    assert f"(user environment {GS.OVERRIDE}: not set)" in pin_line()   # Windows: unchanged


# ------------------------------------------------------------------ found by the documentation check (2026-12-25)
async def test_a_runtime_that_cannot_load_is_an_error_not_a_missing_model(env, quiet):
    """"the guard runtime is not installed (onnxruntime ...)" contains "not installed": the guard service recorded it as
    not_installed, which health() read as "idle" while the model's files were there - and the card claimed the scoring."""
    s, db, pr, c = env
    from goose_web import guard as G
    g = G.GuardService(s, db)
    try:
        g.classifier.installed = lambda: True                    # the model's files are there
        g._unavailable("the guard runtime is not installed (onnxruntime); reinstall the dependencies from "
                       "requirements.lock", "test")
        h = g.health()
        assert h["state"] == "error" and not h["healthy"] and "onnxruntime" in h["reason"]
        r = rows(coverage_with(s, db, pr, g))
        assert r["classifier"]["state"] == "gap" and not r["classifier"]["remedy"]
        assert "onnxruntime" in r["classifier"]["detail"] and "Prompt Guard 2 scoring" not in r["detection"]["detail"]
        g.classifier.installed = lambda: False                   # the model itself missing: "not installed", as before
        g._unavailable("The Prompt Guard model is not installed (goose-web guard install-model).", "test")
        assert g.health()["state"] == "not_installed"
    finally:
        g.shutdown()


async def test_a_load_that_fails_at_start_is_recorded_not_left_loading(env, quiet):
    """warm_up loads the model at the gateway's start; a failure went to the log only and left the state at "loading",
    which the card counts as usable, until the first classification."""
    s, db, pr, c = env
    from goose_web import guard as G
    g = G.GuardService(s, db)
    try:
        g.in_use = lambda: True
        g.classifier.installed = lambda: True

        def broken():
            raise G.ClassifierUnavailable("the guard runtime is not installed (onnxruntime); reinstall the "
                                          "dependencies from requirements.lock")
        g.classifier.load = broken
        await g.warm_up()
        h = g.health()
        assert h["state"] == "error" and "onnxruntime" in h["reason"]
        r = rows(coverage_with(s, db, pr, g))
        assert r["classifier"]["state"] == "gap" and "Prompt Guard 2 scoring" not in r["detection"]["detail"]
    finally:
        g.shutdown()


async def test_no_scoring_is_claimed_while_the_endpoint_does_not_listen(env, quiet):
    """With the model usable but the endpoint not listening the profiles get no classifier (profile_plan needs the
    endpoint), and the detection row still claimed the scoring (documentation check, 2026-12-25)."""
    s, db, pr, c = env
    fc = cov_ctx(s, db, pr, listening=False)
    fc.guard = FakeGuard(installed=True, state="ok")
    r = rows(GS.coverage(fc))
    assert r["classifier"]["state"] == "gap"
    assert "Prompt Guard 2 scoring" not in r["detection"]["detail"] and "patterns only for now" in r["detection"]["detail"]


def test_the_verdict_calls_a_command_a_command():
    """The model's remedy is the first that is a command: the verdict said "the buttons below close it", and the page
    draws no button for it."""
    cmd = {"id": "classifier", "state": "gap", "title": "Prompt Guard 2 endpoint", "remedy": "goose-web guard install-model"}
    btn = {"id": "codeMode", "state": "gap", "title": "Code Mode", "remedy": "codeMode"}
    assert GS._fix_hint([cmd], [cmd["remedy"]]).endswith("the command shown with it closes it.")
    assert GS._fix_hint([btn], ["codeMode"]).endswith("the buttons below close it.")          # unchanged
    both = GS._fix_hint([cmd, btn], sorted({"codeMode", cmd["remedy"]}))
    assert "the buttons and commands shown below close 2 of them." in both and "the buttons below" not in both
