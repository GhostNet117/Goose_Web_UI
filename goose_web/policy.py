"""Effective policy (the user's one team + user overrides) and the ACP method firewall.

Least privilege (spec 009): a missing or false switch is off, an empty allowed_modes / allowed_providers /
allowed_models list allows NOTHING, and the explicit value "*" (ANY) allows everything. A user without a team
can sign in but cannot chat. Admins are unrestricted. For everyone else, every ACP method a browser sends goes
through `check()`. Unknown methods are denied by default, so a new Goose release cannot open a hole by itself.
"""
from __future__ import annotations

import logging
import os
import sys
from typing import Any

from .security import is_unc_path

log = logging.getLogger("goose_web.policy")

BOOL_KEYS = ["recipes_edit", "skills_edit", "extensions_edit", "providers_edit", "schedules", "apps",
             "prompts_edit", "hints_edit", "tools_permissions", "config_edit", "allow_shell", "notify_webhook",
             # spec 041: the Files page and its API (browse, download, preview, SHA-256; upload and new folder where
             # the person may write), and rename / move / delete (with the recycle folder) on top of it
             "files", "files_manage"]
LIST_KEYS = ["allowed_modes", "allowed_providers", "allowed_models", "allowed_roots", "read_roots", "deny_roots"]
# Lists that gate chatting. "*" = any value; empty = none. allowed_roots has no "*" (folders are explicit).
# allowed_roots: extra folders the members may read AND write. read_roots (spec 031): extra folders they may only
# read - list, open, download, chat there, let the agent read; nothing is created or changed there by a member,
# the member's agent (held by the sandbox) or an upload. deny_roots (spec 048): folders - usually a sub-folder of a
# granted one - the members may not reach at all: DENY WINS over any grant (read or write), in the file API, the chat
# folder firewall and the MXC sandbox (deniedPaths on Windows and Linux: the denied child overrides the parent's
# read/write grant).
CHAT_LISTS = ["allowed_modes", "allowed_providers", "allowed_models"]
ANY = "*"
# Extra keys a team policy may carry besides BOOL_KEYS / LIST_KEYS / max_concurrent_runs.
# guard: the team's prompt guard (spec 018, guard.clean_team_guard); missing = off.
# provider_groups: provider aliases for the chat pickers (spec 033; a display rule, api._clean_provider_groups).
# network (spec 048): per-team MXC network mode ("none" | "internet" | "internet+lan"); empty/missing = the
# gateway's sandbox.network. Validated by api._clean_policy_fields.
TEAM_EXTRA_KEYS = ["default_provider", "default_model", "share_folder", "guard", "require_totp", "provider_groups",
                   "network"]
# Approval modes in which Goose does not ask before every tool call: Auto never asks, Smart approve skips tools
# annotated (or judged) read-only. A guarded team cannot use them (spec 018): the guard sees tool calls only through
# Goose's permission requests.
UNGUARDED_MODES = ("auto", "smart_approve")
# FIX chat-mode-removed-by-goose (1.28.1): Goose removed its `chat` ("Chat only") mode in 1.60.0, and 1.61.1 does
# not refuse the value - it silently runs it as `approve` (measured against 1.61.1; SECURITY-ASSESSMENT 25). So
# Goose Web no longer offers, accepts or stores it: `approve` is the only guarded mode Goose still has.
GUARDED_MODES = ["approve"]
# Values Goose Web used to write that no longer mean what they said: old -> the mode Goose actually runs today.
REMOVED_MODES = {"chat": "approve"}
REMOVED_MODES_SETTING = "removed_modes_applied"   # the migration below ran (once)

# The base every team starts from (spec 009): everything off, nothing allowed.
DEFAULT_POLICY: dict[str, Any] = {**{k: False for k in BOOL_KEYS}, **{k: [] for k in LIST_KEYS},
                                  "max_concurrent_runs": 3}
# What a team CREATED from now on stores on top of that base (Admin > Teams > New team, `init`'s Everyone, native-hints
# --team): its members may write personal hints - added before the team's hints, which stay last and final. Stored in
# the new team's policy, so teams that exist keep what they have, and a person without a team keeps DEFAULT_POLICY.
NEW_TEAM_POLICY: dict[str, Any] = {"hints_edit": True, "files": True, "files_manage": True}
# Spec 041: the two Files switches are on for the teams that existed before them too - set once at start-up
# (apply_files_switches); the settings key records that it ran, so a switch an administrator turns off stays off.
FILES_KEYS = ("files", "files_manage")
FILES_SWITCHES_SETTING = "files_switches_applied"


def files_allowed(user: dict, policy: dict | None) -> bool:
    """Spec 041: the Files page and its API - administrators always, everyone else when the policy says so."""
    return user.get("role") == "admin" or bool((policy or {}).get("files"))


def files_manage_allowed(user: dict, policy: dict | None) -> bool:
    """Spec 041: rename, move and delete (on top of `files`) - administrators always."""
    return user.get("role") == "admin" or bool((policy or {}).get("files")) and bool((policy or {}).get("files_manage"))


def apply_files_switches(db, now: float | None = None) -> int:
    """Spec 041, once (the settings key FILES_SWITCHES_SETTING): `files` and `files_manage` are switched on in every
    team that exists, each change audited as team.update by the system. A key a team already has is left as it is.
    Returns the number of teams changed."""
    import json
    import time
    if db.get_setting(FILES_SWITCHES_SETTING):
        return 0
    n = 0
    for t in db.query("SELECT id, name, policy FROM teams ORDER BY id"):
        stored = t.get("policy")
        add = {k: True for k in FILES_KEYS if k not in stored} if isinstance(stored, dict) else {}
        if not add:
            continue
        db.execute("UPDATE teams SET policy=? WHERE id=?", (json.dumps({**stored, **add}), t["id"]))
        db.audit("team.update", target=str(t["name"]), detail={"fields": ["policy"], "policy": add,
                                                                "reason": "Files switches on for existing teams "
                                                                          "(spec 041, once)"})
        n += 1
    db.set_setting(FILES_SWITCHES_SETTING, time.time() if now is None else float(now))
    return n


def apply_removed_modes(db, now: float | None = None) -> int:
    """FIX chat-mode-removed-by-goose, once (the settings key REMOVED_MODES_SETTING): replace a stored approval mode
    Goose no longer has by the mode Goose actually runs it as today (`REMOVED_MODES`: `chat` -> `approve`).

    Why a migration and not a refusal: on Goose 1.60 and later a stored `chat` already behaves as `approve`, so this
    changes no behaviour - it makes the stored policy say what happens, which is what an administrator reads. Only
    that one value is rewritten: no mode is removed, no other mode is added, and a list is otherwise kept as it is
    (order and duplicates preserved). Each change is audited (`team.mode_migrated`) with the team or the person it
    belonged to. Returns the number of policies changed."""
    import json
    import time
    if db.get_setting(REMOVED_MODES_SETTING):
        return 0
    n = 0

    def stored_dict(v: Any) -> dict | None:
        """A JSON column as a dict: sqlite3 stores text, and the row converter may already have decoded it."""
        if isinstance(v, dict):
            return v
        if isinstance(v, str) and v.strip():
            try:
                d = json.loads(v)
            except ValueError:
                return None
            return d if isinstance(d, dict) else None
        return None

    def fixed(modes: Any) -> list[str] | None:
        if not isinstance(modes, list):
            return None
        out, seen = [], set()
        for m in modes:
            v = REMOVED_MODES.get(str(m), str(m))
            if v in seen:
                continue
            seen.add(v)
            out.append(v)
        return out if out != [str(m) for m in modes] else None

    for t in db.query("SELECT id, name, policy FROM teams ORDER BY id"):
        stored = stored_dict(t.get("policy"))
        if stored is None:
            continue
        new = fixed(stored.get("allowed_modes"))
        if new is None:
            continue
        db.execute("UPDATE teams SET policy=? WHERE id=?", (json.dumps({**stored, "allowed_modes": new}), t["id"]))
        db.audit("team.mode_migrated", target=str(t.get("name") or ""),
                 detail={"field": "allowed_modes", "from": "chat", "to": REMOVED_MODES["chat"],
                         "before": stored.get("allowed_modes"), "after": new,
                         "reason": "Goose removed the 'chat' approval mode (1.60): it runs as approve"})
        n += 1
    for u in db.query("SELECT id, username, policy_overrides FROM users ORDER BY id"):
        stored = stored_dict(u.get("policy_overrides"))
        if stored is None:
            continue
        new = fixed(stored.get("allowed_modes"))
        if new is None:
            continue
        db.execute("UPDATE users SET policy_overrides=? WHERE id=?",
                   (json.dumps({**stored, "allowed_modes": new}), u["id"]))
        db.audit("team.mode_migrated", target=str(u.get("username") or ""),
                 detail={"field": "policy_overrides.allowed_modes", "from": "chat", "to": REMOVED_MODES["chat"],
                         "before": stored.get("allowed_modes"), "after": new,
                         "reason": "Goose removed the 'chat' approval mode (1.60): it runs as approve"})
        n += 1
    db.set_setting(REMOVED_MODES_SETTING, time.time() if now is None else float(now))
    return n

# The defaults of Goose Web 1.4 and earlier (empty list = unrestricted). Used only to migrate old teams.
LEGACY_DEFAULT_POLICY: dict[str, Any] = {
    "recipes_edit": True, "skills_edit": True, "extensions_edit": False, "providers_edit": False,
    "schedules": True, "apps": True, "prompts_edit": False, "hints_edit": True, "tools_permissions": True,
    "config_edit": False, "allow_shell": False, "notify_webhook": False,
    "allowed_modes": [], "allowed_providers": [], "allowed_models": [], "allowed_roots": [], "read_roots": [],
    "max_concurrent_runs": 3,
}

ADMIN_POLICY: dict[str, Any] = {**{k: True for k in BOOL_KEYS}, **{k: [ANY] for k in CHAT_LISTS},
                                "allowed_roots": [], "read_roots": [], "deny_roots": [], "max_concurrent_runs": 0,
                                "chat_blocked": "", "code_mode": True}

NO_TEAM_REASON = "You are not in a team yet, so you cannot chat. Ask your administrator to add you to a team."
# Spec 048: the network modes an MXC member's egress proxy enforces (egress.NETWORKS); a team's policy may set its
# own mode ("network"), otherwise the gateway's sandbox.network applies.
NETWORK_MODES = ("none", "internet", "internet+lan")
_LIST_LABELS = {"allowed_providers": "providers", "allowed_models": "models", "allowed_modes": "approval modes"}
_PERMISSION_LABELS = {"allow_shell": "the Shell permission", "extensions_edit": "the permission to edit extensions",
                      "schedules": "the Schedules permission"}

# Extensions that give the model a shell or arbitrary code execution, or that start other extensions / run recipes
# (a recipe's extensions and retry checks are commands). Measured on Goose 1.57 (security assessment 2026-11-09):
# summon's `delegate` runs any recipe it can find (a planted <cwd>/.goose/recipes/x.yaml with a stdio extension ran
# its command), and `scheduler` creates scheduled recipe runs. Goose ENABLES bundled platform extensions that are
# missing from config.yaml (developer, scheduler, ...), so profiles pin these as `enabled: false` (profiles.py).
SHELL_EXTENSIONS = {"developer", "computercontroller", "code_execution", "orchestrator", "summon", "scheduler"}
CODE_MODE = "code_execution"   # Goose's Code Mode (tool execute_javascript), spec 043
# extensionmanager turns any configured or bundled extension on from a tool call (developer included -> shell).
EXTENSION_MANAGER = "extensionmanager"
GUARDED_EXTENSIONS = SHELL_EXTENSIONS | {EXTENSION_MANAGER}
# Extension types whose config is a command line or code (recipes, ACP extension configs, session exports).
COMMAND_EXTENSION_TYPES = {"stdio", "inline_python"}
# Keys a non-admin may send in session/new `_meta` (static/js/views/home.js); everything else is dropped.
MEMBER_NEW_META_KEYS = {"recipeId", "recipeDeeplink", "enabledExtensions"}


def ext_key(name: Any) -> str:
    """Normalised extension name: 'Extension Manager', 'extension_manager' and 'extensionmanager' are the same."""
    return "".join(ch for ch in str(name or "").lower() if ch.isalnum())


_GUARDED_KEYS = {ext_key(n): n for n in GUARDED_EXTENSIONS}


SCHEDULER = "scheduler"


def extension_needs(name: Any) -> list[str]:
    """The permissions a non-admin needs to turn the named extension on (beyond extensions_edit for adding it).
    1.26.0 (FIX scheduler-needs-schedules): Goose's `scheduler` creates scheduled recipe runs, so it needs the team's
    Schedules permission as well as Shell - "Schedules off" left it on for every team with Shell (seen 2026-11-20)."""
    k = ext_key(name)
    if k == ext_key(EXTENSION_MANAGER):
        return ["extensions_edit", "allow_shell"]
    if k == ext_key(SCHEDULER):
        return ["allow_shell", "schedules"]
    if k in _GUARDED_KEYS:
        return ["allow_shell"]
    return []


def extension_requires(name: Any) -> list[str]:
    """What a member's policy must grant to turn the named extension on: the team permissions (extension_needs) and,
    for Goose's Code Mode, `code_mode` (1.29.0, spec 043), which every member has unless an administrator switched
    Code Mode off for every profile in Admin > Prompt guard (its inner tool calls are seen by none of Goose's
    inspectors). The Extension Manager needs it too: it switches a disabled extension - Code Mode included - on for
    a running session without touching config.yaml (independent review 2026-12-08, A1). Used wherever a decision is
    made; extension_needs stays the list of team permissions."""
    need = extension_needs(name)
    return need + ["code_mode"] if ext_key(name) in (ext_key(CODE_MODE), ext_key(EXTENSION_MANAGER)) else need


# Spec 043: permissions a policy has unless it says otherwise (a policy built before 1.29 has no such key).
GRANTED_UNLESS_SET = {"code_mode"}
CODE_MODE_OFF_REASON = ("Code Mode is switched off for every profile by an administrator (Admin > Security), and "
                        "this is Code Mode or the Extension Manager, which could switch it on again: the tool calls "
                        "Code Mode makes are not checked by Goose's prompt-injection detection")


def missing(policy: dict, perms: list[str]) -> list[str]:
    return [p for p in perms if not policy.get(p, p in GRANTED_UNLESS_SET)]


def lack_reason(lack: list[str]) -> str:
    """The end of a refusal for missing permissions, after the thing refused: " needs the X permission", or ": " and
    why Code Mode is off."""
    if "code_mode" in lack:
        return ": " + CODE_MODE_OFF_REASON
    return f" needs the {' and '.join(lack)} permission"


def is_command_extension(ext: Any) -> bool:
    """True for an extension config that is a command line or code (stdio, inline_python, MCP server command)."""
    if not isinstance(ext, dict):
        return False
    t = str(ext.get("type") or "").lower()
    if t in COMMAND_EXTENSION_TYPES:
        return True
    server = ext.get("server") if isinstance(ext.get("server"), dict) else {}
    return bool(ext.get("cmd") or ext.get("command") or ext.get("code") or server.get("command"))

P = "_goose/unstable/"

ALWAYS = {
    "session/new", "session/load", "session/prompt", "session/cancel", "session/list", "session/fork",
    "session/close", "session/delete", "session/resume", "session/set_mode", "session/set_config_option",
    P + "session/info", P + "session/rename", P + "session/archive", P + "session/unarchive",
    P + "session/export", P + "session/import", P + "session/conversation/truncate", P + "session/project/update",
    P + "session/working-dir/update", P + "session/steer", P + "session/extensions/list", P + "tools/list",
    P + "resources/read", P + "apps/list", P + "apps/export", P + "recipes/list", P + "recipes/encode",
    P + "recipes/decode", P + "recipes/scan", P + "recipes/parse", P + "recipes/to-yaml", P + "schedules/list",
    P + "schedules/sessions/list", P + "schedules/running-job/inspect", P + "sources/list", P + "sources/export",
    P + "agent-mentions/list", P + "slash-commands/list", P + "config/extensions/list", P + "providers/list",
    P + "providers/supported-models/list", P + "providers/config/status", P + "providers/readiness/check",
    P + "providers/canonical-model-info", P + "defaults/read", P + "preferences/read", P + "preferences/save",
    P + "config/prompts/list", P + "config/prompts/get", P + "dictation/config", P + "dictation/transcribe",
    P + "dictation/models/list", P + "dictation/models/download/progress", P + "local-inference/models/list",
    P + "local-inference/models/download/progress", P + "diagnostics/get", P + "session/live-voice/availability",
    P + "session/live-voice/start", P + "session/live-voice/stop",
}

BY_PERMISSION = {
    "recipes_edit": {P + "recipes/save", P + "recipes/delete", P + "recipes/slash-command"},
    "schedules": {P + "schedules/create", P + "schedules/delete", P + "schedules/pause", P + "schedules/unpause",
                  P + "schedules/update", P + "schedules/run-now", P + "schedules/running-job/kill",
                  P + "recipes/schedule"},
    "extensions_edit": {P + "session/extensions/add", P + "session/extensions/remove", P + "config/extensions/add",
                        P + "config/extensions/remove", P + "config/extensions/set-enabled"},
    "providers_edit": {P + "providers/custom/create", P + "providers/custom/read", P + "providers/custom/update",
                       P + "providers/custom/delete", P + "providers/inventory/refresh", P + "providers/config/read",
                       P + "providers/config/save", P + "providers/config/delete",
                       P + "providers/config/authenticate", P + "providers/secrets/list",
                       P + "providers/secrets/delete", P + "providers/catalog/list",
                       P + "providers/setup/catalog/list", P + "providers/catalog/template", P + "defaults/save",
                       P + "defaults/clear", P + "onboarding/import/scan", P + "onboarding/import/apply",
                       P + "dictation/models/download", P + "dictation/models/cancel", P + "dictation/models/delete",
                       P + "local-inference/models/download", P + "local-inference/models/download/cancel",
                       P + "local-inference/models/delete", P + "local-inference/models/evict",
                       P + "local-inference/models/settings/read", P + "local-inference/models/settings/update",
                       P + "local-inference/huggingface/search", P + "local-inference/huggingface/repo/variants",
                       P + "local-inference/chat-templates/builtin/list"},
    "apps": {P + "apps/import", P + "apps/delete", P + "tools/call"},
    "prompts_edit": {P + "config/prompts/save", P + "config/prompts/reset", P + "session/system-prompt/set"},
    "tools_permissions": {P + "tools/permissions/set"},
    "config_edit": {P + "config/read", P + "config/upsert", P + "config/remove", P + "config/read-all"},
}
SOURCE_METHODS = {P + "sources/create", P + "sources/update", P + "sources/delete", P + "sources/import"}
SOURCE_PERMISSION = {"skill": "skills_edit", "builtinSkill": "skills_edit", "agent": "skills_edit",
                     "project": "skills_edit", "recipe": "recipes_edit", "subrecipe": "recipes_edit"}
# config keys a non-config_edit user may read
READABLE_CONFIG_KEYS = {"GOOSE_PROVIDER", "GOOSE_MODEL", "GOOSE_MODE", "GOOSE_THINKING_EFFORT", "GOOSE_MAX_TURNS"}
# config keys Goose Web sets itself (spec 009: the hints file name); never writable by a non-admin
MANAGED_CONFIG_KEYS = {"CONTEXT_FILE_NAMES"}
# spec 026: Goose's own security settings (prompt injection detection: SECURITY_PROMPT_*, the undocumented
# SECURITY_COMMAND_CLASSIFIER_* and the *_OVERRIDE switches) are set by Goose Web for every profile; a member
# cannot change or remove them through Goose's configuration API
MANAGED_CONFIG_PREFIXES = ("SECURITY_",)
# config/upsert values checked against the team's lists
CONFIG_LIST_KEYS = {"GOOSE_PROVIDER": "allowed_providers", "GOOSE_MODEL": "allowed_models",
                    "GOOSE_MODE": "allowed_modes"}


class Denied(Exception):
    pass


def allows(policy: dict, key: str, value: Any) -> bool:
    """True if the list `key` contains "*" (any) or `value`. Empty or missing = nothing allowed."""
    lst = policy.get(key) or []
    return ANY in lst or value in lst


def model_allowed(policy: dict, model: Any, provider: Any = None) -> bool:
    """May this model be used - with `provider`, when the caller knows it? The team's allowed_models (any provider,
    as always), or a model given to this person with that provider (spec 038, `granted_models`). Without a provider
    (a check that cannot know it) a given model counts for the providers it was given with; the prompt check, which
    knows both, holds the pair (check_session_choice)."""
    if allows(policy, "allowed_models", model):
        return True
    granted = policy.get("granted_models")
    if not model or not isinstance(granted, dict) or not isinstance(model, str) or \
            (provider is not None and not isinstance(provider, str)):
        return False
    lists = [granted.get(provider)] if provider is not None else list(granted.values())
    return any(isinstance(lst, list) and (ANY in lst or model in lst) for lst in lists)


def add_user_grants(pol: dict, grants: dict | None) -> None:
    """Spec 038: providers an administrator gave this one person (useritems), each with the models allowed with it.
    They ADD to the person's lists - after the team and the person's overrides, never replacing either: the provider
    joins allowed_providers (a "*" stays "*"); the models are kept per provider in `granted_models`, so a model given
    with one provider is not allowed with every other one (the team's allowed_models stays provider-agnostic)."""
    if not grants:
        return
    clean = {str(p): [str(m) for m in (ms or []) if isinstance(m, str) and m]
             for p, ms in grants.items() if p and isinstance(ms, list)}
    if not clean:
        return
    provs = pol.get("allowed_providers")
    if isinstance(provs, list) and ANY not in provs:
        pol["allowed_providers"] = provs + [p for p in clean if p not in provs]
    pol["granted_models"] = clean


def chat_block(policy: dict) -> str:
    """Why this (non-admin) policy cannot chat, or "" if it can."""
    if policy.get("no_team"):
        return NO_TEAM_REASON
    for k in ("allowed_providers", "allowed_models", "allowed_modes"):
        if not policy.get(k):
            if k == "allowed_models" and any((policy.get("granted_models") or {}).values()):
                continue    # spec 038: models given to this person with a provider
            return f"Your team allows no {_LIST_LABELS[k]}, so you cannot chat. Ask your administrator."
    return ""


def effective_policy(user: dict, teams: list[dict], grants: dict | None = None, code_mode: bool = True) -> dict:
    """The policy of a user. Admins: ADMIN_POLICY. Everyone else: their ONE team over the least-privilege base
    (spec 009; a second team, which the database no longer allows, is ignored), then the user's overrides, then what
    an administrator gave this person alone (`grants`, spec 038: {provider id: [models]}, see add_user_grants).
    `code_mode` (spec 043): False while an administrator has switched Goose's Code Mode off for every profile; no
    team setting or override can turn it back on."""
    if user.get("role") == "admin":
        # re-review (R2): an administrator with an ISOLATED profile is provisioned from this policy too, so the Code
        # Mode switch reaches that profile as well (the native profile is switched through Goose's API instead)
        return {**ADMIN_POLICY, "code_mode": bool(code_mode)}
    pol: dict[str, Any] = {k: (list(v) if isinstance(v, list) else v) for k, v in DEFAULT_POLICY.items()}
    team = teams[0] if teams else None
    if team is None:
        pol["no_team"] = True
        pol["team"] = None
    else:
        tp = team.get("policy") or {}
        for k in BOOL_KEYS:
            if k in tp:
                pol[k] = bool(tp[k])
        for k in LIST_KEYS:
            if isinstance(tp.get(k), list):
                pol[k] = [str(x) for x in tp[k] if str(x).strip()]
        if tp.get("max_concurrent_runs") is not None:
            pol["max_concurrent_runs"] = int(tp.get("max_concurrent_runs") or 0)
        for k in ("default_provider", "default_model"):
            if tp.get(k):
                pol[k] = str(tp[k])
        pol["team"] = {"id": team.get("id"), "name": team.get("name")}
        from .guard import clean_team_guard
        pol["guard"] = clean_team_guard(tp.get("guard"))
        if isinstance(tp.get("provider_groups"), dict):     # spec 033: the member's pickers show the team's aliases
            pol["provider_groups"] = tp["provider_groups"]
        if str(tp.get("network") or "").strip().lower() in NETWORK_MODES:   # spec 048: this team's MXC network
            pol["network"] = str(tp["network"]).strip().lower()
        if isinstance(tp.get("root_labels"), dict):      # spec 051: the names members see for the team's locations
            pol["root_labels"] = clean_root_labels(tp["root_labels"])
    ov_labels = (user.get("policy_overrides") or {}).get("root_labels")
    if isinstance(ov_labels, dict):
        merged = dict(pol.get("root_labels") or {})
        for k, v in clean_root_labels(ov_labels).items():   # hardening: the person's name for a folder replaces the
            pk = _plain_path(k)                              # team's, also when written another way
            for old in [x for x in merged if _plain_path(x) == pk]:
                del merged[old]
            merged[k] = v
        pol["root_labels"] = merged
    for k, v in (user.get("policy_overrides") or {}).items():
        if k in DEFAULT_POLICY:
            # a switch is on only for a real true (an override stored as "false" or "off" is off; F-6 2026-11-25)
            pol[k] = v is True if k in BOOL_KEYS else v
    add_user_grants(pol, grants)
    if (pol.get("guard") or {}).get("enabled"):
        pol["allowed_modes"] = guarded_modes(pol.get("allowed_modes") or [])
    pol["code_mode"] = bool(code_mode)
    pol["chat_blocked"] = chat_block(pol)
    return pol


def guarded_modes(modes: list[str]) -> list[str]:
    """allowed_modes of a guarded team (spec 018): without Auto and Smart approve. "*" becomes APPROVE, the one
    approval mode Goose still has that asks before every tool call (FIX chat-mode-removed-by-goose: "Chat only" is
    gone from Goose, so it can no longer be a guarded mode); a list that only had tool-running modes the guard cannot
    see gets Approve instead. A value Goose no longer has (`allowed_modes` written before 1.28.1) is never handed
    back - the start-up migration rewrites it, and this keeps it out of a computed policy in the meantime."""
    if ANY in modes:
        return list(GUARDED_MODES)
    out = [REMOVED_MODES.get(str(m), str(m)) for m in modes if m not in UNGUARDED_MODES]
    out = [m for i, m in enumerate(out) if m not in out[:i]]
    if len([m for m in modes if m not in UNGUARDED_MODES]) < len(modes) and "approve" not in out:
        out.insert(0, "approve")
    return out


def guard_on(policy: dict) -> bool:
    return bool((policy.get("guard") or {}).get("enabled"))


def check_session_choice(policy: dict, load_result: dict | None) -> None:
    """Refuse a prompt when the chat's CURRENT provider, model or mode is not allowed (for example an old chat
    after the team narrowed its lists). Values come from session/new, session/load and set_config_option."""
    if not isinstance(load_result, dict):
        return
    names = {"allowed_providers": "provider", "allowed_models": "model", "allowed_modes": "approval mode"}
    opts = [o for o in load_result.get("configOptions") or [] if isinstance(o, dict)]
    provider = next((o.get("currentValue") for o in opts if o.get("id") == "provider"), None)
    for o in opts:
        cur = o.get("currentValue")
        key = {"provider": "allowed_providers", "model": "allowed_models", "mode": "allowed_modes"}.get(o.get("id"))
        if key == "allowed_models" and cur and not model_allowed(policy, cur, provider):
            # spec 038: a model given to this person counts only with the provider it was given with
            raise Denied(f"this chat uses the model '{cur}'" + (f" with the provider '{provider}'" if provider else "")
                         + ", which your team does not allow. Pick an allowed model for this chat first.")
        if key and key != "allowed_models" and cur and not allows(policy, key, cur):
            raise Denied(f"this chat uses the {names[key]} '{cur}', which your team does not allow. "
                         f"Pick an allowed {names[key]} for this chat first.")
    modes = load_result.get("modes")
    if isinstance(modes, dict) and modes.get("currentModeId") and \
            not allows(policy, "allowed_modes", modes["currentModeId"]):
        raise Denied(f"this chat uses the approval mode '{modes['currentModeId']}', which your team does not "
                     "allow. Pick an allowed mode for this chat first.")


def team_warnings(policy: dict, *, hints: int, members: int, provider_items: set | None = None,
                  extension_items: set | None = None, command_items: set | None = None,
                  sandbox: bool | None = None, host_tool_items: dict | None = None,
                  host_tools_reach: bool | None = None, sandbox_backend: str | None = None,
                  protected: list[str] | None = None) -> list[dict]:
    """What the admin should know about a team's experience (Experience page). level: err | warn | info.
    `provider_items`: the ids of the providers this team has as library items (None = not looked at);
    `extension_items`: the names of its extension items; `command_items`: those of them that start a program
    (stdio, inline_python); `sandbox`: is the members' sandbox on (None = not looked at)."""
    p = {**DEFAULT_POLICY, **(policy or {})}
    out: list[dict] = []
    # An extension that starts a program on the server is parked while the team has no Shell permission
    # (profiles._apply_extension_permissions). Found 2026-11-19: the item sat in the team's list and nothing said
    # that the members never got it.
    if not p.get("allow_shell"):
        for name in sorted(command_items or ()):
            if ext_key(name) in _GUARDED_KEYS:
                continue        # said below, with the permissions it needs
            out.append({"level": "warn", "text": (
                f"Members do not get the extension '{name}' although it is a library item of this team: it starts "
                "a program on the server, which needs the Shell permission, and this team does not give it.")})
    # A shell-capable or extension-starting extension (Code Mode among them) is delivered only when the team gives
    # the permission it needs. Found in use, 2026-11-16: the item was accepted and silently never delivered.
    for name in sorted(extension_items or ()):
        lack = missing(p, extension_requires(name))
        if lack:
            out.append({"level": "warn", "text": (
                f"Members do not get the extension '{name}' although it is a library item of this team: it needs "
                f"{' and '.join(_PERMISSION_LABELS.get(x, x) for x in lack)}, which this team does not give.")})
    # Spec 035: a host tool reaches members only when it is defined and valid, and only in the MXC sandbox
    for name, problem in sorted((host_tool_items or {}).items()):
        if problem:
            out.append({"level": "warn", "text": f"Members do not get the host tool '{name}': {problem}."})
    if host_tool_items and host_tools_reach is False:
        out.append({"level": "warn", "text": "Members do not get this team's host tools: host tools reach members only "
                                             "in the MXC sandbox, and the sandbox is off or uses the AppContainer "
                                             "backend."})
    # Allowing a provider, or making it the team's default, does not put it into the members' profiles. A custom
    # provider is defined in ONE profile - its address, its models, its key. Found in use, 2026-11-13: a team with
    # a default provider whose members could not reach a model, and nothing said why.
    if provider_items is not None:
        default = p.get("default_provider")
        named = [x for x in (p.get("allowed_providers") or []) if x != ANY]
        for prov in dict.fromkeys(([default] if default else []) + named):
            if str(prov).startswith("custom_") and prov not in provider_items:
                out.append({"level": "err" if prov == default else "warn", "text": (
                    f"Members do not have the provider '{prov}'" + (" (the team's default)" if prov == default else "")
                    + ": it is defined in one profile only. Add it to this team under Library items (Provider) - "
                    "with the model gateway on, its models are then served to the members through the gateway (the "
                    "key stays in the source profile); with the gateway off the item copies the definition and the "
                    "key to every member. Until then members cannot reach a model with it.")})
    for k in ("allowed_providers", "allowed_models", "allowed_modes"):
        if not p.get(k):
            out.append({"level": "err", "text": f"No {_LIST_LABELS[k]} allowed: members can't chat."})
    dp, dm = p.get("default_provider"), p.get("default_model")
    if dp and p.get("allowed_providers") and not allows(p, "allowed_providers", dp):
        out.append({"level": "warn", "text": f"The default provider '{dp}' is not in the allowed providers."})
    if dm and p.get("allowed_models") and not allows(p, "allowed_models", dm):
        out.append({"level": "warn", "text": f"The default model '{dm}' is not in the allowed models."})
    if dp and not dm:
        # found in use, 2026-11-13: Goose answers a new chat with "Configuration value not found: GOOSE_MODEL"
        out.append({"level": "err", "text": "A default provider without a default model: a new member's profile has "
                                            "no model, and Goose cannot start a chat without one. Choose a default "
                                            "model."})
    if not dp and p.get("allowed_providers"):
        out.append({"level": "info", "text": "No default model: members keep their profile's model if it is "
                                             "allowed, otherwise the first allowed provider."})
    # Spec 047: a team folder or extra folder stored as a network (UNC) path before it was refused at save time.
    # It is left out of the members' folders (_split_roots) - it would be shown to them and unusable.
    # Spec 051: a network LOCATION is fine (network_location_problem ""); the team's main folder stays local.
    sf = p.get("share_folder")
    if isinstance(sf, str) and is_unc_path(sf):
        out.append({"level": "warn", "code": "network_folder", "text": (
            f"The team folder '{sf}' is a network (UNC) path: the team's own folder must be on a local drive, so it is "
            "left out of the members' folders. Use a local team folder and add the share as a team location.")})
    net = [str(r) for k in ("allowed_roots", "read_roots", "deny_roots") for r in (p.get(k) or [])
           if isinstance(r, str) and network_folder_reason(r)]
    for r in dict.fromkeys(net):
        out.append({"level": "warn", "code": "network_folder", "text": (
            f"The location '{r}' cannot be used: {network_location_problem(r)}. It is left out of the members' "
            "folders.")})
    shares = [str(r) for k in ("allowed_roots", "read_roots") for r in (p.get(k) or [])
              if isinstance(r, str) and is_unc_path(r) and not network_folder_reason(r)]
    # security round 2 (CWE-41): another share of a server that holds a protected folder may name that same folder -
    # Goose Web cannot tell from here, so the administrator is told to check the share
    for r in shares:
        held = network_servers_holding_protected(r, protected or [])
        if held:
            out.append({"level": "warn", "code": "share_server_protected", "text": (
                f"The location '{r}' is on the server that also holds a folder no team may reach "
                f"({held[0]}{' and others' if len(held) > 1 else ''}: Goose Web's own data, a native Goose profile or "
                "the AppData of the account Goose Web runs as). Make sure this share does not lead to that folder - "
                "for example through another name for the same folder on that server.")})
    if shares and sandbox_backend == "appcontainer":
        out.append({"level": "warn", "code": "network_needs_mxc", "text": (
            "Network locations need the MXC sandbox backend, but sandbox.backend is 'appcontainer' (or the fallback "
            "is): the AppContainer backend cannot grant a share, so this team's agents cannot reach "
            + ", ".join(shares[:3]) + (" ..." if len(shares) > 3 else "") +
            ". The file browser still serves them.")})
    # Spec 048: denied folders (deny_roots) - a denied folder wins over every grant; one that lies inside no granted
    # folder does nothing, which is worth saying so the administrator knows it is not the restriction they think.
    denies = [r for r in (p.get("deny_roots") or []) if r and r != ANY and not network_folder_reason(r)]
    if denies:
        granted = [str(r) for r in [*(p.get("allowed_roots") or []), p.get("share_folder") or "",
                                    p.get("team_folder") or ""] if r and r != ANY]
        loose = [d for d in denies if not any(_same_or_inside(_plain_path(d), _plain_path(g)) for g in granted)]
        if loose:
            out.append({"level": "info", "text": (
                "Denied folders outside every folder this team is granted (their own workspace and the team folder "
                "are granted to every member): " + ", ".join(loose[:5]) + (" ..." if len(loose) > 5 else "") +
                " - these restrict nothing today (members could not open them anyway).")})
        if sandbox_backend == "appcontainer":
            out.append({"level": "warn", "code": "deny_needs_mxc", "text": (
                "Denied folders need the MXC sandbox backend, but sandbox.backend is 'appcontainer' (or the fallback "
                "is): the AppContainer backend cannot enforce a denied folder, so this team's members' agents do not "
                "start there (fail closed). Use 'mxc' or remove the denied folders.")})
    if str(p.get("network") or "") in NETWORK_MODES:
        out.append({"level": "info", "text": (
            f"This team's sandbox network is '{p['network']}' (its own setting, instead of sandbox.network): "
            "MXC members reach the internet" + (" and private (LAN) addresses" if p["network"] == "internet+lan"
                                                else "") + " through their egress proxy"
            + ("; with 'none' only the gateway's relayed services (allowed models, host tools) are reachable."
               if p["network"] == "none" else "."))})
    elif p.get("network"):
        out.append({"level": "warn", "text": (
            f"This team's network setting '{p['network']}' is not one of: " + ", ".join(NETWORK_MODES) +
            " - the gateway's sandbox.network is used instead.")})
    if [r for r in (p.get("read_roots") or []) if r and r != ANY] and sandbox is False:
        out.append({"level": "warn", "text": (
            "Read-only folders are set, but the sandbox is off: the members' agents then run as the gateway's own "
            "account, and nothing stops an agent writing where that account can. Only the file browser and uploads "
            "are held to read-only. Switch the sandbox on (sandbox.enabled).")})
    if p.get("allow_shell"):
        out.append({"level": "warn", "text": "Shell is on: members' agents can run commands as the gateway's "
                                             "account and read other profiles (known risk)."})
    # FIX scheduler-needs-schedules (1.26.0): what the Schedules switch means for the agents
    if p.get("schedules") and not p.get("allow_shell"):
        out.append({"level": "info", "text": "Schedules is on and Shell is off: members manage schedules on the "
                                             "Schedules page, but their agents have no scheduler tool (it needs "
                                             "both)."})
    elif p.get("allow_shell") and not p.get("schedules"):
        out.append({"level": "info", "text": "Schedules is off: members' agents have no scheduler, and no scheduled "
                                             "job in a member's profile runs."})
    if p.get("config_edit"):
        out.append({"level": "warn", "text": "Raw config editing is on: members can change their Goose settings."})
    if p.get("providers_edit"):
        out.append({"level": "warn", "text": "Members can add providers and API keys of their own."})
    if not hints:
        out.append({"level": "info", "text": "No team hints assigned: members get no team instructions."})
    if p.get("hints_edit"):
        out.append({"level": "info", "text": "Members may add personal hints (team hints take precedence)."})
    if p.get("require_totp"):
        out.append({"level": "info", "text": "Two-factor sign-in is required: a member who has not set it up can do "
                                             "nothing but set it up."})
    if not members:
        out.append({"level": "info", "text": "No members yet."})
    from .guard import clean_team_guard
    g = clean_team_guard(p.get("guard"))
    if g["enabled"]:
        modes = p.get("allowed_modes") or []
        if ANY in modes or any(m in modes for m in UNGUARDED_MODES):
            out.append({"level": "info", "text": "Goose Web guard on: Auto and Smart approve are not available to "
                                                 "members (the guard sees tool calls only when Goose asks first)"
                                                 + ("; guarded auto approves calls that pass." if g["auto_approve"]
                                                    else ".")})
        if g["threshold"] is not None:
            out.append({"level": "info", "text": f"Goose Web guard: this team's classifier threshold is {g['threshold']} "
                                                 "(instead of the global guard.threshold)."})
        if not g["rulesets"] and not g["check_input"]:
            out.append({"level": "warn", "text": "Goose Web guard on, but with no rule sets and no input check it only "
                                                 "classifies tool-call arguments."})
        if p.get("allow_shell"):
            out.append({"level": "warn", "text": "Goose Web guard with shell on: sub-agents and recipe checks started "
                                                 "through the shell extensions run tools the guard does not see."})
        if p.get("schedules"):
            out.append({"level": "warn", "text": "Goose Web guard: scheduled runs have nobody to ask, so their tool "
                                                 "calls are not guarded. Turn off schedules for this team if that "
                                                 "matters."})
    return out


def _norm(p: str) -> str:
    p = os.path.normpath(os.path.abspath(os.path.expanduser(p)))
    return p.lower() if sys.platform == "win32" else p


# Request paths are bounded before anything resolves them (1.28.0 reviews H-1, I-1, I-2): os.path.realpath walks a
# long path that does not exist part by part - a 32 KB `cwd` of session/new held the event loop for 24 s, 2,000 parts
# within 4,096 characters still 1.9 s. No real folder is that long or that deep.
MAX_PATH_CHARS = 4096
MAX_PATH_PARTS = 128
MAX_EXTRA_DIRS = 32       # additionalDirectories of one session/new, load, fork or resume


def path_too_long(path: Any) -> bool:
    s = str(path or "")
    return len(s) > MAX_PATH_CHARS or s.count("\\") + s.count("/") > MAX_PATH_PARTS


def _real(p: str) -> str | None:
    """The path with every symlink / junction that exists resolved (None if it cannot be resolved, or is too long
    to try: path_too_long). Spec 051: a network path is resolved only inside a known network location, bounded in
    time (_real_unc) - never an SMB connection to a server an administrator did not configure (A-12)."""
    if path_too_long(p):
        return None
    if is_unc_path(str(p or "")):
        return _real_unc(str(p))
    try:
        p = os.path.normpath(os.path.realpath(os.path.expanduser(p)))
    except (OSError, ValueError, RuntimeError):
        return None
    return p.lower() if sys.platform == "win32" else p


def _within(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("\\/") + os.sep)


# Goose (1.50-1.57: plugins/discovery.rs, acp/server.rs initial_session_extensions) treats every folder under
# <cwd>/.agents/plugins of a new chat as an enabled plugin and starts its MCP servers (.mcp.json or the plugin
# manifest: any command line) during session/new. No Goose setting turns this off (NEW-36).
AGENTS_DIR = ".agents"


def is_agents_name(name: Any) -> bool:
    """True for a path component Windows opens as the `.agents` folder: any case, trailing dots/spaces, or an NTFS
    stream suffix (creating `.agents::$INDEX_ALLOCATION` creates the folder `.agents`)."""
    return str(name or "").split(":", 1)[0].strip().rstrip(". ").lower() == AGENTS_DIR


def has_agents_component(path: str, names: tuple[str, ...] = (AGENTS_DIR,)) -> bool:
    """True if `path` has a `.agents` component (or one of `names`), as written or resolved (realpath expands 8.3
    short names such as AGENTS~1 and links of the parts that exist). Fails closed when the path cannot be
    resolved, or is too long to try (path_too_long)."""
    if path_too_long(path):
        return True
    cands = [str(path or "")]
    if is_unc_path(cands[0]):
        # security round 1 (A-12, CWE-400): a network path is resolved only inside a known location, bounded in
        # time and never on the event loop (_real -> _real_unc); not resolvable = refused (fail closed)
        r = _real(cands[0])
        if r is None:
            return True
        cands.append(r)
    else:
        try:
            cands.append(os.path.realpath(cands[0]))
        except (OSError, ValueError, RuntimeError):
            return True
    for c in cands:
        rest = os.path.splitdrive(c)[1]
        if any(str(part).split(":", 1)[0].strip().rstrip(". ").lower() in names
               for part in rest.replace("/", "\\").split("\\")):
            return True
    return False


# The project folders Goose reads from the folder a chat starts in (assessment 2026-11-25 F-4; Goose skills/mod.rs
# all_skill_dirs_with_config, summon's recipe lookup): .agents (plugins, skills, agents), .goose (skills, recipes,
# agents) and .claude (skills, agents). A member may not create, change, rename or move anything there.
AGENT_CONFIG_DIRS = (AGENTS_DIR, ".goose", ".claude")


def has_agent_config_component(path: str) -> bool:
    """True if `path` has a `.agents`, `.goose` or `.claude` component (as has_agents_component)."""
    return has_agents_component(path, AGENT_CONFIG_DIRS)


def project_plugins(cwd: Any) -> list[str]:
    """The plugin folders Goose would load from <cwd>/.agents/plugins at session/new (sub-folders, links followed;
    Goose ignores files there). A plugins folder that exists but cannot be listed counts as one (fail closed)."""
    if not isinstance(cwd, str) or not cwd or "\x00" in cwd:
        return []
    if path_too_long(cwd):
        return ["(path too long)"]      # not resolved (I-1); counts as one, like a plugins folder that cannot be read
    base = os.path.expanduser(cwd)
    cands = [base]
    try:   # SD-5: as written, as Win32 normalises it, and with links resolved - whichever Goose ends up opening
        cands += [os.path.abspath(base), os.path.realpath(base)]
    except (OSError, ValueError, RuntimeError):
        return ["(unreadable)"]
    out: set[str] = set()
    for c in dict.fromkeys(cands):
        d = os.path.join(c, AGENTS_DIR, "plugins")
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        if e.is_dir():
                            out.add(e.name)
                    except OSError:
                        out.add(e.name)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (OSError, ValueError):
            out.add("(unreadable)")
    return sorted(out)


def canonical_dir(p: Any) -> Any:
    """SD-5: an existing folder in the form Win32 opens it (GetFullPathName: `..`, `.`, separators, and the trailing
    dots/spaces Windows drops), so the gateway's checks and Goose see the same string. Links are NOT resolved here
    (a team folder may sit behind a junction); project_plugins also looks at the resolved path. Anything that is
    not an existing absolute folder is left unchanged (the path checks refuse what they must)."""
    if not isinstance(p, str) or not p or "\x00" in p or path_too_long(p):
        return p
    if os.name == "nt" and is_unc_path(p):
        # Security round 1 (A-12, CWE-400): a network path is canonicalized as written - never opened before the
        # checks: os.path.isdir of a path a member made up would connect to that server over SMB (and send the
        # gateway account's credentials there), on the event loop. The path checks compare this canonical form.
        return network_location(p) or p
    try:
        q = os.path.expanduser(p)
        if os.path.isabs(q) and os.path.isdir(q):
            return os.path.abspath(q)
    except (OSError, ValueError, RuntimeError):
        pass
    return p


def touches_network(params: Any) -> bool:
    """True when a folder of an ACP call (cwd, workingDir, additionalDirectories) is a network path as written - its
    checks may then wait on SMB, so the caller runs check() in a worker thread (security round 1, CWE-400)."""
    if not isinstance(params, dict):
        return False
    vals: list[Any] = [params.get("cwd"), params.get("workingDir")]
    extra = params.get("additionalDirectories")
    if isinstance(extra, list):
        vals += extra[:MAX_EXTRA_DIRS + 1]      # a longer list is refused by check() before anything is resolved
    return any(isinstance(v, str) and is_unc_path(v) for v in vals)


def canonical_dirs(params: dict) -> None:
    """Rewrite cwd and additionalDirectories of a session call to canonical folders in place."""
    if "cwd" in params:
        params["cwd"] = canonical_dir(params.get("cwd"))
    if isinstance(params.get("additionalDirectories"), list):
        params["additionalDirectories"] = [canonical_dir(d) for d in params["additionalDirectories"]]


class Roots(list):
    """A list of folders that also knows the folders DENIED inside them (policy deny_roots, spec 048). A denied
    folder - usually a sub-folder of a granted one - is refused everywhere a root is: the file API, the chat-folder
    firewall (path_allowed) and the MXC sandbox (deniedPaths). A plain list works the same as before (no denies)."""

    def __init__(self, items=(), deny=()):
        super().__init__(items)
        self.deny: list[str] = [str(d) for d in deny if d]

    def __getitem__(self, key):
        """A slice (roots[:1] in policy.check) keeps the deny list - a plain list would lose it."""
        out = super().__getitem__(key)
        return Roots(out, self.deny) if isinstance(key, slice) else out

    def __add__(self, other):
        return Roots([*self, *(other or [])], self.deny)

    def __radd__(self, other):
        return Roots([*(other or []), *self], self.deny)


def roots_of(roots: Any) -> Roots:
    """`roots` as a Roots with its deny list carried over. Every place that filters a member's roots before
    path_allowed MUST use this - a plain list comprehension returns a plain list and drops the denies."""
    deny = list(getattr(roots, "deny", None) or [])
    return Roots([r for r in (roots or []) if r and "\x00" not in r], deny)


_UNRESOLVED: Any = object()


def _hits_deny(path: str, deny: list[str], lexical_unc: bool = False, resolved: Any = _UNRESOLVED) -> bool:
    """True if `path` is, or lies inside, any denied folder (lexical form and with links resolved). `lexical_unc`
    (spec 051): a network path the caller listed from the share itself (its names are the server's long names) is
    compared as written - a listing of a share does not resolve every entry over SMB. `resolved`: the caller's own
    resolution of `path` (_real), so it is resolved once. Security round 1 (CWE-636): a path that cannot be resolved
    counts as denied while there is a deny list - it may be a denied folder under another name (an 8.3 alias)."""
    if not deny:
        return False
    np = _norm(path)
    if lexical_unc and is_unc_path(str(path or "")):
        rp = np
    else:
        rp = _real(path) if resolved is _UNRESOLVED else resolved
        if rp is None:
            return True
    # loop 2 round 6 (CWE-41): by server identity also when the path RESOLVES into a share (a local folder holding a
    # link into a network location), not only when the caller wrote a network path
    net = is_unc_path(str(path or "")) or (rp is not None and is_unc_path(str(rp)))
    for d in deny:
        dn = _norm(d)
        if _within(np, dn):
            return True
        dr = _real_root(d)
        if rp is not None and dr is not None and _within(rp, dr):
            return True
        # security round 5 (CWE-41): a share deny written with another name of the path's server (an address, a
        # short name) is the same folder - matched by server identity; an unknown address counts as the same server
        # (deny wins). Asked only after the share and the folders below it already match (unc_contains).
        if net and is_unc_path(str(d)) and ((is_unc_path(str(path)) and unc_contains(d, str(path))) or
                                            (rp is not None and is_unc_path(str(rp)) and unc_contains(d, rp))):
            return True
    return False


def listing_base(path: str) -> str | None:
    """Security round 2 (CWE-41): the folder a SHARE listing compares its entries under - the listed network folder
    resolved once (long names, canonical form; policy._real, so bounded and never on the event loop). The caller
    joins each listed name to it. None when it cannot be resolved (the caller then lists nothing) or for a local
    folder (its entries are resolved one by one, as before)."""
    if not is_unc_path(str(path or "")):
        return None
    return _real(str(path))


def deny_list(policy: dict) -> list[str]:
    """The policy's deny_roots: absolute local folders and (spec 051) folders inside network locations, no "*".
    Security round 2 (CWE-636): a network deny is kept in its lexical canonical form, whatever the cached "is this
    another computer" answer says at the moment - a deny only takes access away, and dropping it would hand back
    what the administrator denied."""
    out: list[str] = []
    for r in (policy or {}).get("deny_roots") or []:
        if not r or r == ANY or not isinstance(r, str) or "\x00" in r:
            continue
        if is_unc_path(r):
            canon = network_location(r)
            if canon:
                out.append(canon)
            continue
        if usable_root(r):
            out.append(r)
    return list(dict.fromkeys(out))


def holds_deny(path: str, deny: list[str]) -> bool:
    """True if `path` is, lies inside, or CONTAINS a denied folder (lexical form and with links resolved).
    Spec 048, review round 1 finding 2: the deny list names absolute paths, so renaming or moving an ANCESTOR
    of a denied folder would leave the deny pointing at a path that no longer exists and hand the member back
    the folder the administrator denied. The file browser refuses to rename, move or delete such a folder."""
    if not deny:
        return False
    np, rp = _norm(path), _real(path)
    if rp is None:
        return True        # security round 1 (CWE-636): unresolvable = it may be a denied folder by another name
    net = is_unc_path(str(path or "")) or is_unc_path(str(rp))      # loop 2 round 6: resolving into a share too
    for d in deny:
        dn = _norm(d)
        if _within(np, dn) or _within(dn, np):
            return True
        dr = _real_root(d)
        if rp is not None and dr is not None and (_within(rp, dr) or _within(dr, rp)):
            return True
        if net and is_unc_path(str(d)):      # security round 5 (CWE-41): by the share server's identity too
            forms = [f for f in dict.fromkeys([str(path), str(rp)]) if is_unc_path(f)]
            if any(unc_contains(d, f) or unc_contains(f, d) for f in forms):
                return True
    return False


def path_allowed(path: str, roots: list[str], protected: Any = None) -> bool:
    """True if `path` lies inside one of `roots` and inside none of their denied folders (spec 048: DENY WINS).

    Two checks must both pass (GW-19): the lexical one (normpath/abspath, so `..` cannot climb out) and the
    resolved one (os.path.realpath on the candidate and on every root, so a symlink or junction inside an
    allowed root that points elsewhere cannot be used to escape). `roots` may be a Roots (with its deny list).
    `protected` (security round 2, CWE-41): folders a network path may not lie in (protected_folders) - compared
    with the path as resolved too (long names, links of the share), by server identity.
    """
    if not path or "\x00" in path or path_too_long(path):
        return False
    if not os.path.isabs(os.path.expanduser(path)):
        return False
    deny = list(getattr(roots, "deny", None) or [])      # before the filter below (a plain list would drop it)
    roots = [r for r in roots if r and "\x00" not in r]
    np = _norm(path)
    # Spec 051 (A-12): the lexical check FIRST - nothing outside the roots is ever resolved, so a network path the
    # caller made up never makes the gateway open an SMB connection (and send its credentials) anywhere
    lexical = any(_within(np, _norm(r)) for r in roots)
    if not lexical:
        return False
    rp = _real(path)
    if rp is None:
        return False
    if _hits_deny(str(path), deny, resolved=rp):     # security round 1 (CWE-636): one resolution for both checks
        return False
    if protected and is_unc_path(rp) and network_overlaps_protected(rp, protected, contains=False):
        return False                                  # security round 2 (CWE-41): an alias of a protected folder
    if protected and is_unc_path(str(path)) and network_overlaps_protected(str(path), protected, contains=False):
        return False
    # security loop 4 round 4 (CWE-41): a network location is reached by its network spelling only. A path written
    # as a local one (through a link into a share) may lie only in a root written as a local one: every share-only
    # control - the share gate, the verified handles, the off-loop rule - is chosen by the path's spelling, so a
    # local spelling must never be let into a network location. (A local root that itself resolves onto a share,
    # such as a profiles root on a redirected drive, still holds its own paths.)
    local = not is_unc_path(str(path))
    for r in roots:
        if local and is_unc_path(str(r)):
            continue
        rr = _real_root(r)
        if rr is not None and _within(rp, rr):
            return True
    return False


def _plain_path(p: str) -> str:
    """Drop the \\\\?\\ / \\\\?\\UNC\\ prefixes, normalise, lower-case on Windows."""
    s = str(p or "").strip()
    if s[:8].upper() == "\\\\?\\UNC\\":
        s = "\\\\" + s[8:]
    elif s[:4] in ("\\\\?\\", "//?/"):
        s = s[4:]
    s = os.path.normpath(s)
    return s.lower() if sys.platform == "win32" else s


def _is_drive_or_share_root(p: str) -> bool:
    drive, rest = os.path.splitdrive(p)
    return rest.strip("\\/") == ""


def _same_or_inside(path: str, root: str) -> bool:
    return bool(root) and _within(path, root)


NETWORK_FOLDER_REASON = ("a network (UNC) or device path: the file browser, the members' agents and their sandbox "
                         "only use folders on a local drive (map the share to a drive letter, or copy the folder here)")


def network_folder_reason(path: Any) -> str:
    """Spec 047: why a team's folder cannot be a network (UNC) or device path; "" = it is local (or empty).
    Spec 051: a team LOCATION (allowed_roots / read_roots / deny_roots) may be a network location on Windows
    (network_location_problem); this reason now covers every other network or device path, and the team's main folder
    (share_folder), which stays on a local drive."""
    p = str(path or "")
    return NETWORK_FOLDER_REASON if is_unc_path(p) and network_location_problem(p) else ""


# ---------------------------------------------------------------------------------------------- network locations
# Spec 051: a network share as a team location. Windows: a UNC path `\\server\share[\folder...]`, granted to the
# members' MXC sandbox (spike 2026-12-23: MXC 1.0.1 honours read, write and denied grants on a share and keeps every
# other share unreachable) and served by the file API inside it only (A-12 still holds for every other network
# path). Linux: a mounted share is a local mount point - nothing here applies to it.
NETWORK_SHARE_ROOT_MAX = 255
_SERVER_RE = __import__("re").compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_\-]{0,62})(?:\.[A-Za-z0-9_\-]{1,63})*$")
_BAD_NAME_CHARS = set('<>"|?*')
_LOCAL_CACHE: dict[str, tuple[float, bool]] = {}
_LOCAL_CACHE_SECONDS = 300.0


def network_location(path: Any) -> str:
    r"""The canonical form `\\server\share[\rest]` of a Windows UNC path given as `\\s\sh\...`, `//s/sh/...` or
    `\\?\UNC\s\sh\...`; "" for anything else (a local path, a device path, no share, an empty component, Linux)."""
    if os.name != "nt":
        return ""
    raw = str(path or "").strip()
    if not is_unc_path(raw) or "\x00" in raw:
        return ""
    if raw.startswith("\\??\\"):
        return ""            # security round 4: the NT namespace (\??\UNC\...) is a device form, never a location
    s = raw.replace("/", "\\")
    if s[:8].upper() == "\\\\?\\UNC\\":
        s = "\\\\" + s[8:]
    elif s[:4] in ("\\\\?\\", "\\\\.\\"):
        return ""
    parts = s[2:].split("\\")
    if parts and parts[0] in ("?", ".", ".."):
        return ""            # hardening: \\?\UNC\?\C:\... or \\?\UNC\.\pipe\... - a device form, never a location
    while len(parts) > 2 and parts[-1] == "":
        parts.pop()                          # a trailing separator
    if len(parts) < 2 or any(p == "" for p in parts):
        return ""
    return "\\\\" + "\\".join(parts)


_OWN_ID: list = []             # [(time, names, addresses)] of this computer, kept 5 minutes


def _own_identity() -> tuple[set[str], set[str]]:
    """This computer's names (localhost forms, COMPUTERNAME, host name, FQDN) and addresses - local lookups only,
    kept for 5 minutes."""
    import socket
    import time as _t
    if _OWN_ID and _t.monotonic() - _OWN_ID[0][0] < _LOCAL_CACHE_SECONDS:
        return _OWN_ID[0][1], _OWN_ID[0][2]
    names = {"localhost", "localhost.localdomain", ".", "loopback"}
    for n in (os.environ.get("COMPUTERNAME"), socket.gethostname()):
        if n:
            names.update({n.lower(), n.lower().split(".")[0]})
    try:
        names.add(socket.getfqdn().lower())
    except OSError:
        pass
    own: set[str] = set()
    try:
        for fam, _, _, _, sa in socket.getaddrinfo(socket.gethostname(), None):
            own.add(sa[0].split("%")[0])
    except OSError:
        pass
    _OWN_ID[:] = [(_t.monotonic(), names, own)]
    return names, own


def _is_this_computer(server: str, fresh: bool = False) -> bool:
    """True when `server` names this computer: localhost, `.`, a loopback / unspecified address, one of this
    computer's names or addresses, or a name that resolves to one of them. A name that cannot be resolved counts
    as this computer (it cannot be shown not to be). Cached for 5 minutes; `fresh` (a save) asks again.
    Security round 1 (CWE-400): a host name is never looked up on the event loop - there the last answer counts (none
    yet = this computer: the location is refused until the background lookup has answered). Names of this computer
    and address literals need no lookup and are decided at once."""
    import ipaddress
    import time as _t
    key = server.lower().rstrip(".")
    hit = _LOCAL_CACHE.get(key)
    if hit and not fresh and _t.monotonic() - hit[0] < _LOCAL_CACHE_SECONDS:
        return hit[1]
    names, own = _own_identity()

    def local_addr(a: str) -> bool:
        try:
            ip = ipaddress.ip_address(a.split("%")[0])
        except ValueError:
            return True
        return ip.is_loopback or ip.is_unspecified or ip.is_link_local or str(ip) in own

    # any name whose first label is this computer's name counts as this computer (gw-host.lan, gw-host.<tailnet>);
    # another computer that happens to share the short name is refused too - failing closed
    result = key in names or key.split(".")[0] in names
    if not result:
        try:
            ipaddress.ip_address(key)
            result = local_addr(key)
        except ValueError:
            if not fresh and on_event_loop():
                _in_background(("local", key), _is_this_computer, server, True)
                return hit[1] if hit else True
            try:
                infos = _resolve(key)
                result = (not infos) or any(local_addr(a) for a in infos)
            except OSError:
                result = True
    if len(_LOCAL_CACHE) > 512:
        _LOCAL_CACHE.clear()
    _LOCAL_CACHE[key] = (_t.monotonic(), result)
    return result


def _resolve(name: str, budget: float = 3.0) -> list[str]:
    """The addresses `name` resolves to, within `budget` seconds (OSError when it takes longer or fails)."""
    import concurrent.futures
    import socket
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        fut = ex.submit(socket.getaddrinfo, name, None)
        try:
            infos = fut.result(timeout=budget)
        except concurrent.futures.TimeoutError:
            raise OSError(f"{name} did not resolve within {budget:.0f} s")
    finally:
        ex.shutdown(wait=False)
    return sorted({sa[0] for *_, sa in infos})


def network_location_problem(path: Any, fresh: bool = False) -> str:
    r"""Spec 051 FR-009: "" when `path` may be a team's network location, else why not (one sentence fragment).
    Windows only - on Linux a share is mounted and its mount point is a local folder. Refused: device paths
    (`\\.\`, `\\?\` other than UNC), a server name that is not a plain host name or IPv4 address (WebDAV forms such as
    `server@SSL`, IPv6 literal names), this computer under any name or address, administrative shares (any share
    ending in `$`), `.` / `..` components, `:` and the characters Windows forbids in a name, components ending in a
    space or a dot. `fresh`: resolve the server name again (a save), else a 5-minute cache answers."""
    if os.name != "nt":
        return ("a network (UNC) path: on Linux, mount the share (for example with CIFS or NFS) and add its mount "
                "point as the location")
    raw = str(path or "").strip()
    if not raw or "\x00" in raw:
        return "the folder is empty"
    s = raw.replace("/", "\\")
    if s[:4] == "\\\\.\\" or (s[:4] == "\\\\?\\" and s[4:8].upper() != "UNC\\"):
        return "device paths are not allowed"
    canon = network_location(raw)
    if not canon:
        return "not a network location of the form \\\\server\\share or \\\\server\\share\\folder"
    if len(canon) > NETWORK_SHARE_ROOT_MAX * 8 or path_too_long(canon):
        return "the path is too long"
    parts = canon[2:].split("\\")
    server, share = parts[0], parts[1]
    if not _SERVER_RE.fullmatch(server):
        return f"'{server[:60]}' is not a server name (use the computer's name or IPv4 address)"
    for p in parts:
        if p in (".", ".."):
            return "the path contains '.' or '..'"
        if ":" in p or any(ch in _BAD_NAME_CHARS or ord(ch) < 32 for ch in p):
            return "the path contains a character Windows does not allow in a name"
        if p != p.rstrip(" ."):
            return "a part of the path ends with a space or a dot"
    if share.endswith("$"):
        return "administrative shares (C$, ADMIN$, IPC$ and every share ending in $) are not allowed"
    if _is_this_computer(server, fresh=fresh):
        return (f"'{server}' is this computer (or cannot be resolved): a share of this computer is another name for "
                "one of its own folders - add the local folder instead")
    return ""


ROOT_LABEL_MAX = 60
UNC_CWD_REASON = ("a network location cannot be a chat's working folder on Windows (its command shell cannot work in a "
                  "network folder): start the chat in your workspace or the team folder and use the share by its path")


def clean_root_labels(labels: Any, folders: list[str] | None = None) -> dict[str, str]:
    """Spec 051 FR-010: {folder: name members see}. Names are 1-60 printable characters (collapsed whitespace);
    folders are kept in their stored form (a network location canonical). `folders` given: only labels of those
    folders are kept (a save drops the label of a removed folder)."""
    if not isinstance(labels, dict):
        return {}
    want = {_plain_path(network_location(f) or f) for f in folders} if folders is not None else None
    out: dict[str, str] = {}
    for k, v in list(labels.items())[:200]:
        if not isinstance(k, str) or not isinstance(v, str) or "\x00" in k:
            continue
        name = " ".join("".join(ch for ch in v if ch.isprintable()).split())[:ROOT_LABEL_MAX].strip()
        key = network_location(k.strip()) or k.strip()
        if not name or not key or (want is not None and _plain_path(key) not in want):
            continue
        pk = _plain_path(key)                # hardening: one name per folder, whichever way it is written
        for old in [x for x in out if _plain_path(x) == pk]:
            del out[old]
        out[key] = name
    return out


def root_label(labels: Any, folder: str) -> str:
    """The name of `folder` in `labels` (compared the way folders are), or ""."""
    if not isinstance(labels, dict) or not folder:
        return ""
    f = _plain_path(network_location(folder) or folder)
    for k, v in labels.items():
        if isinstance(k, str) and isinstance(v, str) and _plain_path(network_location(k) or k) == f:
            return v
    return ""


def usable_root(path: Any) -> bool:
    """Spec 051: may this configured folder be one of a member's folders? A local absolute path, or (Windows) an
    allowed network location. Every site that used to drop network paths asks this."""
    p = str(path or "").strip()
    if not p or p == ANY or "\x00" in p:
        return False
    if is_unc_path(p):
        return not network_location_problem(p)
    return True


# Spec 051, A-12: the network locations administrators configured (canonical, case-folded). A network path is ever
# resolved - and so an SMB connection ever opened - only when it lies inside one of them. Filled by _split_roots and
# Ctx.network_roots from the stored policies; never from what a member sends.
_KNOWN_NET_ROOTS: set[str] = set()
_UNC_REACH: dict[str, tuple[float, bool]] = {}
UNC_REACH_SECONDS = 30.0       # how long "the server answers / does not answer" is remembered
UNC_CONNECT_SECONDS = 1.5      # TCP connect to SMB (445, then 139) and the name lookup, each
UNC_RESOLVE_SECONDS = 5.0      # realpath of a path inside a reachable share
_UNC_POOL = None
UNC_POOL_SIZE = 16             # share resolutions at a time in all (security round 2) ...
UNC_INFLIGHT_PER_SERVER = 4    # ... and per server: a stalled server never holds the whole pool
UNC_RESOLVE_PARTS = 64         # levels below the share a path may have to be resolved (a deeper one is refused)
_UNC_INFLIGHT: dict[str, int] = {}
_UNC_LOCK = __import__("threading").Lock()


def register_network_roots(roots: Any) -> None:
    """Remember the network locations of a stored policy (configured by an administrator)."""
    for r in roots or []:
        canon = network_location(r) if isinstance(r, str) else ""
        if canon and not network_location_problem(canon):
            if len(_KNOWN_NET_ROOTS) > 4096:
                _KNOWN_NET_ROOTS.clear()
            _KNOWN_NET_ROOTS.add(_plain_path(canon))


def _known_location(canon: str) -> bool:
    c = _plain_path(canon)
    return any(_within(c, r) for r in _KNOWN_NET_ROOTS)


UNC_PROBE_BUDGET = 3.0         # one reachability probe in all: the name lookup and every connect (security round 1)
_UNC_PROBE_LOCKS: dict[str, Any] = {}
_NET_BG = None                 # the background thread that asks again for the event loop (never the loop itself)
_NET_BG_PENDING: set[Any] = set()


def on_event_loop() -> bool:
    """Security round 1 (CWE-400): True on a thread that runs an asyncio event loop - the gateway's request loop,
    where a network wait would stall every user. Request handlers check network paths in a worker thread
    (asyncio.to_thread); on the loop itself the network steps answer from what is already known and fail closed."""
    import asyncio
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


async def off_loop_for_network(fn: Any, *args: Any, **kw: Any) -> Any:
    """fn(*args, **kw) for a request handler - in a worker thread when an argument is a path on a share (its file
    system calls and checks wait on SMB: security round 1, CWE-400), else inline as before."""
    if any(isinstance(a, (str, os.PathLike)) and is_unc_path(str(a)) for a in (*args, *kw.values())):
        import asyncio
        return await asyncio.to_thread(fn, *args, **kw)
    return fn(*args, **kw)


def _in_background(key: Any, fn: Any, *args: Any) -> None:
    """Run fn(*args) once in the background network thread (a second ask for the same key while one runs is
    dropped). Used only to refresh a cached network answer for the event loop."""
    global _NET_BG
    import concurrent.futures
    if key in _NET_BG_PENDING:
        return
    if _NET_BG is None:
        _NET_BG = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="gw-net")
    if len(_NET_BG_PENDING) > 256:
        return
    _NET_BG_PENDING.add(key)

    def run() -> None:
        try:
            fn(*args)
        except Exception:
            pass
        finally:
            _NET_BG_PENDING.discard(key)
    try:
        _NET_BG.submit(run)
    except RuntimeError:           # shutting down
        _NET_BG_PENDING.discard(key)


def unc_reachable(path: Any) -> bool:
    """Spec 051: does the server of this KNOWN network location answer on SMB (TCP 445, else 139)? Asked at most
    every 30 s per server, once at a time (one probe per server; the others wait for its answer), in at most
    UNC_PROBE_BUDGET seconds in all. Security round 1 (CWE-400): never on the event loop - there it answers from the
    last probe (no probe yet = not reachable) while the background thread asks again."""
    canon = network_location(path)
    if not canon or not _known_location(canon):
        return False
    server = canon[2:].split("\\")[0].lower()
    hit = _UNC_REACH.get(server)
    import time as _t
    if hit and _t.monotonic() - hit[0] < UNC_REACH_SECONDS:
        return hit[1]
    if on_event_loop():
        _in_background(("reach", server), _probe_server, server)
        return bool(hit and hit[1])
    return _probe_server(server)


def _probe_server(server: str) -> bool:
    """One bounded SMB reachability probe of `server` (a known location's server), its answer kept 30 s."""
    import socket
    import threading
    import time as _t
    if len(_UNC_PROBE_LOCKS) > 512:
        _UNC_PROBE_LOCKS.clear()
    lock = _UNC_PROBE_LOCKS.setdefault(server, threading.Lock())
    if not lock.acquire(timeout=UNC_PROBE_BUDGET + 1.0):
        hit = _UNC_REACH.get(server)            # another probe of this server is still running: its last answer
        return bool(hit and hit[1])
    try:
        hit = _UNC_REACH.get(server)
        if hit and _t.monotonic() - hit[0] < UNC_REACH_SECONDS:
            return hit[1]                       # answered while this one waited
        deadline = _t.monotonic() + UNC_PROBE_BUDGET
        ok = False
        try:
            for addr in _resolve(server, budget=min(UNC_CONNECT_SECONDS, UNC_PROBE_BUDGET))[:3]:
                for port in (445, 139):
                    left = deadline - _t.monotonic()
                    if left <= 0.05:
                        break
                    try:
                        with socket.create_connection((addr, port), timeout=min(UNC_CONNECT_SECONDS, left)):
                            ok = True
                            break
                    except OSError:
                        continue
                if ok or deadline - _t.monotonic() <= 0.05:
                    break
        except OSError:
            ok = False
        if len(_UNC_REACH) > 512:
            _UNC_REACH.clear()
        _UNC_REACH[server] = (_t.monotonic(), ok)
        return ok
    finally:
        lock.release()


def _real_unc(p: str) -> str | None:
    """A network path resolved (long names, links of the share) - only inside a known network location whose
    server answers, within UNC_RESOLVE_SECONDS, and only when it stays on the same server and share (a DFS link or
    a redirect elsewhere is refused). None otherwise: the caller refuses the path."""
    global _UNC_POOL
    canon = network_location(p)
    # the known-location gate FIRST: a path outside every configured location is refused before any name lookup
    if not canon or not _known_location(canon):
        return None
    if on_event_loop():
        # security round 1 (CWE-400): resolving waits on SMB - the request handlers check network paths in a worker
        # thread; reaching this on the event loop is a missed call site, refused (fail closed) rather than stalling
        log.warning("policy: a network path was to be resolved on the event loop; refused (%s)", canon[:200])
        return None
    if network_location_problem(canon) or not unc_reachable(canon):
        return None
    parts = canon[2:].split("\\")
    if len(parts) > UNC_RESOLVE_PARTS + 2:
        return None          # security round 2 (CWE-770): deeper than any real share folder - not walked over SMB
    server = parts[0].lower()
    import concurrent.futures
    import time as _t
    with _UNC_LOCK:
        # security round 2 (CWE-770): a server that is slow to answer holds at most UNC_INFLIGHT_PER_SERVER workers
        # and the pool at most UNC_POOL_SIZE resolutions; beyond that a path is refused at once - nothing queues
        busy = _UNC_INFLIGHT.get(server, 0)
        if busy >= UNC_INFLIGHT_PER_SERVER or sum(_UNC_INFLIGHT.values()) >= UNC_POOL_SIZE:
            return None
        _UNC_INFLIGHT[server] = busy + 1
        if _UNC_POOL is None:
            _UNC_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=UNC_POOL_SIZE, thread_name_prefix="gw-unc")

    def resolve() -> str:
        try:
            return os.path.realpath(canon)
        finally:
            with _UNC_LOCK:
                left = _UNC_INFLIGHT.get(server, 1) - 1
                if left > 0:
                    _UNC_INFLIGHT[server] = left
                else:
                    _UNC_INFLIGHT.pop(server, None)
    try:
        fut = _UNC_POOL.submit(resolve)
    except RuntimeError:          # shutting down
        with _UNC_LOCK:
            _UNC_INFLIGHT.pop(server, None)
        return None
    try:
        r = fut.result(timeout=UNC_RESOLVE_SECONDS)
    except concurrent.futures.TimeoutError:
        # the server accepted the connection but does not answer: not reachable for the next UNC_REACH_SECONDS, so
        # the request's other paths (and everyone else's on this server) are refused at once instead of waiting
        _UNC_REACH[server] = (_t.monotonic(), False)
        return None
    except Exception:
        return None
    r = os.path.normpath(str(r))
    if r[:8].upper() == "\\\\?\\UNC\\":
        r = "\\\\" + r[8:]
    if not is_unc_path(r) or _plain_path(r).split("\\")[2:4] != _plain_path(canon).split("\\")[2:4]:
        return None
    return r.lower() if sys.platform == "win32" else r


def _real_root(p: str) -> str | None:
    """A CONFIGURED folder (a root, a denied folder) as it resolves - lexically for a network location (spec 051:
    comparing folders never opens an SMB connection; the path being accessed is still resolved with _real, so an 8.3
    or other alias of a denied folder on a share resolves to its long name before it is compared)."""
    if is_unc_path(str(p or "")):
        canon = network_location(p)
        return _plain_path(canon) if canon else None
    return _real(p)


_PROTECTED_NET: dict[tuple, tuple[float, list[str], bool]] = {}
PROTECTED_ON_SHARE = ("a protected folder is on this share at or below this folder, or the folder lies inside one "
                      "(Goose Web's system or profiles folder, a native Goose profile, Goose Web's install or the "
                      "account Goose Web runs as)")
_SERVER_ADDRS: dict[str, tuple[float, frozenset]] = {}
SERVER_ADDRS_FAILED_SECONDS = 30.0
PROTECTED_RESOLVE_SECONDS = 3.0


def _server_addrs(server: str) -> frozenset:
    """Security round 2 (CWE-41): the addresses a server name stands for (an address literal: itself), kept 5
    minutes; empty when unknown. Never looked up on the event loop - there the last answer counts while the
    background thread asks."""
    import ipaddress
    import time as _t
    key = str(server or "").lower().rstrip(".")
    try:
        return frozenset({str(ipaddress.ip_address(key))})
    except ValueError:
        pass
    hit = _SERVER_ADDRS.get(key)
    # security round 3: a failed lookup is no known answer - kept only briefly (it counts as "unknown", which
    # same_server treats as the same server), so a name server that answers again is asked again soon
    if hit and _t.monotonic() - hit[0] < (_LOCAL_CACHE_SECONDS if hit[1] else SERVER_ADDRS_FAILED_SECONDS):
        return hit[1]
    if on_event_loop():
        _in_background(("addrs", key), _server_addrs_fresh, key)
        return hit[1] if hit else frozenset()
    return _server_addrs_fresh(key)


def _server_addrs_fresh(key: str) -> frozenset:
    import time as _t
    try:
        addrs = frozenset(a.split("%")[0] for a in _resolve(key, budget=UNC_CONNECT_SECONDS))
    except OSError:
        addrs = frozenset()
    if len(_SERVER_ADDRS) > 512:
        _SERVER_ADDRS.clear()
    _SERVER_ADDRS[key] = (_t.monotonic(), addrs)
    return addrs


def same_server(a: str, b: str, unknown_is_same: bool = True) -> bool:
    """Security round 2 (CWE-41): do two server names stand for the same computer? The same name; one name's first
    label equal to the other (fs and fs.corp.local - counted as the same, failing closed, as _is_this_computer does);
    or address sets that meet (an IP address for a name, two names of one server)."""
    import ipaddress
    a, b = str(a or "").lower().rstrip("."), str(b or "").lower().rstrip(".")
    if not a or not b:
        return False
    if a == b:
        return True

    def literal(x: str) -> bool:
        try:
            ipaddress.ip_address(x)
            return True
        except ValueError:
            return False
    if not literal(a) and not literal(b) and a.split(".")[0] == b.split(".")[0]:
        return True              # two names of one host: fs and fs.corp.local (fails closed for look-alikes)
    aa, bb = _server_addrs(a), _server_addrs(b)
    if not aa or not bb:
        # security round 3 (CWE-636): a server whose addresses are not known (the lookup failed, timed out or has not
        # answered yet) counts as the same server - failing closed, as _is_this_computer does. Callers ask only after
        # the share names already match, so this refuses a location only when it might expose a protected folder.
        # `unknown_is_same` False: an admin-page warning, which only a known match should raise.
        return unknown_is_same
    return bool(aa & bb)


def _unc_parts(canon_plain: str) -> tuple[str, str, str]:
    """(server, share, rest) of a network form in _plain_path form; rest is '' or the folders below the share, each
    after a backslash."""
    parts = canon_plain[2:].split("\\")
    return parts[0], parts[1] if len(parts) > 1 else "", ("\\" + "\\".join(parts[2:])) if len(parts) > 2 else ""


DFS_NAMESPACE = "a DFS namespace"     # resolve_location_unc's place for a location on a DFS namespace share


def _realpath_and_physical(canon: str, dfs: bool = False) -> str:
    """os.path.realpath - and then, on Windows, for a network result, where it PHYSICALLY is: the resolved place
    opened through a handle and asked for its physical network name (winshare.physical_path). Security loop 2
    (CWE-367, DFS): GetFinalPathNameByHandleW, and so realpath, may give a DFS namespace path instead of its target;
    a physical place on another server or share is returned instead, so the caller sees where the location leads.
    `dfs` (a location): a share that is part of a DFS namespace gives DFS_NAMESPACE - its links can refer anywhere
    (loop 2 round 2, CWE-59: the sandbox would follow them). Raises OSError when a network place's physical place,
    or with `dfs` whether its share is a DFS namespace, cannot be told (the caller then refuses)."""
    r = str(os.path.realpath(canon))
    if r[:8].upper() == "\\\\?\\UNC\\":
        r = "\\\\" + r[8:]
    if os.name != "nt" or not network_location(r):
        return r
    from . import winshare
    q = r
    while True:          # the deepest part that exists (only its server and share are compared)
        try:
            h = winshare.open_verified(q, expect=lambda fp: True, directory=None)
            break
        except FileNotFoundError:
            up = os.path.dirname(q)
            if up == q or not network_location(up):
                raise
            q = up
    with winshare.held(h):
        phys = winshare.physical_path(h)
        on_dfs = winshare.share_is_dfs(h) if dfs else False
    if not phys or not network_location(phys):
        raise OSError("the physical place of the network location cannot be told")
    if on_dfs is None:
        raise OSError("whether the share is a DFS namespace cannot be told (no SMB 2/3 details)")
    if on_dfs:
        return DFS_NAMESPACE
    if _plain_path(phys).split("\\")[2:4] != _plain_path(r).split("\\")[2:4]:
        return phys
    return r


def _bounded_realpath(canon: str, seconds: float, physical: bool = False, dfs: bool = False) -> tuple[str, bool]:
    """(the realpath of a network path, True) within `seconds`, or ('', False) when it failed or took longer. In a
    thread of its own, so a share that does not answer costs at most `seconds` here. `physical`: also where it
    physically is, `dfs`: and whether its share is a DFS namespace (_realpath_and_physical)."""
    import concurrent.futures
    import functools
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="gw-resolve")
    fn = functools.partial(_realpath_and_physical, dfs=dfs) if physical else os.path.realpath
    try:
        r = str(ex.submit(fn, canon).result(timeout=seconds))
    except Exception:
        return "", False
    finally:
        ex.shutdown(wait=False)
    if r[:8].upper() == "\\\\?\\UNC\\":
        r = "\\\\" + r[8:]
    return r, True


def _resolve_protected_unc(canon: str) -> tuple[str, bool]:
    """A protected folder's network form resolved (a DFS namespace path gives its target, links of the share are
    followed) - bounded. (the resolved network form or '' when it is not a network path, True) or ('', False) when
    the resolution failed or timed out (security round 4: then the forms are incomplete). Protected folders are the
    administrator's own configuration: resolving them opens no connection a member chose."""
    r, ok = _bounded_realpath(canon, PROTECTED_RESOLVE_SECONDS)
    if not ok:
        return "", False
    return (network_location(r) if is_unc_path(r) else ""), True


def _protected_forms(key: tuple, resolve: bool) -> tuple[list[str], bool]:
    """(network forms, complete). `complete` is False when a resolution failed or timed out, or when nothing could
    be resolved here (the event loop): the forms may then miss a folder's real place (security round 4)."""
    out: list[str] = []
    complete = resolve
    for f in key:
        if "\x00" in f or path_too_long(f):
            continue
        if is_unc_path(f):
            canon = network_location(f)
            out.append(_plain_path(canon or f))
            if resolve and canon:
                r, ok = _resolve_protected_unc(canon)
                if not ok:
                    complete = False
                elif r:
                    out.append(_plain_path(r))
                    complete = _add_physical(out, r) and complete
            continue
        if not resolve:
            continue          # a local folder's network form (a mapped drive, a link) needs realpath: off the loop
        try:
            r = str(os.path.realpath(os.path.expanduser(f)))
        except (OSError, ValueError, RuntimeError):
            complete = False
            continue
        if r[:8].upper() == "\\\\?\\UNC\\":
            r = "\\\\" + r[8:]
        if is_unc_path(r):
            out.append(_plain_path(network_location(r) or r))
            if network_location(r):
                complete = _add_physical(out, network_location(r)) and complete
    return list(dict.fromkeys(out)), complete


def _add_physical(out: list[str], r: str) -> bool:
    """Security loop 2 round 2 (CWE-41): a protected folder's network form `r` is compared where it PHYSICALLY is too
    - reached through a DFS namespace, its target share (_realpath_and_physical) - so a location on that target is
    refused like one on the namespace path. False (the forms are incomplete) when that cannot be told in time."""
    p, ok = _bounded_realpath(r, PROTECTED_RESOLVE_SECONDS, physical=True)
    if not ok:
        return False
    canon = network_location(p)
    if canon and _plain_path(canon) != _plain_path(r):
        out.append(_plain_path(canon))
    return True


PROTECTED_INCOMPLETE_SECONDS = 10.0


def _protected_state(folders: Any) -> tuple[list[str], bool]:
    """(the network forms of the protected folders, complete) - see protected_network_forms. A complete answer is
    kept a minute, an incomplete one (a resolution failed or timed out) only PROTECTED_INCOMPLETE_SECONDS."""
    import time as _t
    key = tuple(sorted({str(f) for f in (folders or []) if f}))
    hit = _PROTECTED_NET.get(key)
    if hit and _t.monotonic() - hit[0] < (60.0 if hit[2] else PROTECTED_INCOMPLETE_SECONDS):
        return hit[1], hit[2]
    if on_event_loop():
        _in_background(("protected", key), _protected_forms_store, key)
        if hit:
            return hit[1], hit[2]
        return _protected_forms(key, resolve=False)
    return _protected_forms_store(key)


def protected_network_forms(folders: Any) -> list[str]:
    r"""Security round 1 (C-11 / A-6 on shares, CWE-284): the network forms of protected folders, in _plain_path form -
    each one written as a network path (\\server\share\...) and, security round 2 (CWE-41), its resolved form (a DFS
    namespace path gives its target), and each local one whose links resolve to a share (a mapped drive, a
    redirected AppData, a symbolic link). On the event loop nothing is resolved: the last answer, or the forms as
    written while the background thread resolves them. Whether the answer is complete: _protected_state."""
    return _protected_state(folders)[0]


def _protected_forms_store(key: tuple) -> tuple[list[str], bool]:
    import time as _t
    out, complete = _protected_forms(key, resolve=True)
    if len(_PROTECTED_NET) > 64:
        _PROTECTED_NET.clear()
    _PROTECTED_NET[key] = (_t.monotonic(), out, complete)
    return out, complete


def unc_contains(root: Any, path: Any, unknown_is_same: bool = True) -> bool:
    """Security round 4 (CWE-41): is the network path `path` the network folder `root` or inside it - the share and
    the folders below it as written (case-folded), the servers by identity (same_server: names, first labels,
    addresses; an unknown address counts as the same server unless `unknown_is_same` is False)?"""
    a, b = network_location(root), network_location(path)
    if not a or not b:
        return False
    rs, rsh, rrest = _unc_parts(_plain_path(a))
    ps, psh, prest = _unc_parts(_plain_path(b))
    if rsh != psh:
        return False
    r, q = "\\\\x\\" + rsh + rrest, "\\\\x\\" + psh + prest
    return (q == r or _within(q, r)) and same_server(rs, ps, unknown_is_same=unknown_is_same)


_LOCATION_REAL: dict[str, tuple[float, str, bool]] = {}
LOCATION_RESOLVE_SECONDS = 3.0


def resolve_location_unc(canon: str) -> tuple[str, bool]:
    """Security round 4 (CWE-41): a network LOCATION resolved - where it really leads (a DFS namespace path gives its
    target) - bounded, kept a minute (a failure 10 s). (resolved network form, True) - a place that is no network
    location as it is (it leads elsewhere) - or ('', False) when it failed, timed out or was asked on the event loop.
    Only for a location an administrator configured (A-12)."""
    import time as _t
    c = network_location(canon)
    if not c:
        return "", False
    key = _plain_path(c)
    hit = _LOCATION_REAL.get(key)
    if hit and _t.monotonic() - hit[0] < (60.0 if hit[2] else PROTECTED_INCOMPLETE_SECONDS):
        return hit[1], hit[2]
    if on_event_loop():
        return "", False
    # security loop 2: where it PHYSICALLY leads too (a DFS namespace path's target; _realpath_and_physical), and
    # round 2: a share that is a DFS namespace gives DFS_NAMESPACE (it leads elsewhere: its links refer anywhere)
    r, ok = _bounded_realpath(c, LOCATION_RESOLVE_SECONDS, physical=True, dfs=True)
    if ok:
        # security loop 2 (CWE-59): a place that is no network location (a local folder through a link on the share,
        # a device form) is reported as it is - it leads elsewhere - never dropped as "nothing to compare"
        r = (network_location(r) if is_unc_path(r) else "") or r
    else:
        r = ""
    if len(_LOCATION_REAL) > 512:
        _LOCATION_REAL.clear()
    _LOCATION_REAL[key] = (_t.monotonic(), r, ok)
    return r, ok


def location_leads_elsewhere(canon: str, resolved: str) -> bool:
    """True when a network location resolves to another server or share than it names (a DFS link, a redirect) -
    as policy._real_unc refuses such a path in the file API."""
    a, b = network_location(canon), network_location(resolved)
    if not a or not b:
        return bool(resolved) and not b
    return _plain_path(a).split("\\")[2:4] != _plain_path(b).split("\\")[2:4]


def network_overlaps_protected(path: Any, folders: Any, contains: bool = True, inside: bool = True) -> bool:
    """True when the network path `path` is the network form of a protected folder, or lies inside one (`inside`),
    or holds one (`contains`: a grant of a parent folder hands over everything below it). Security round 2
    (CWE-41): the servers are compared by identity (same_server: names, first labels, addresses), the share and the
    folders below it as written (case-folded)."""
    canon = network_location(path)
    if not canon:
        return False
    forms, complete = _protected_state(folders)
    if not complete:
        # security round 4 (CWE-636): a protected folder's real place is not known (its resolution failed or timed
        # out, or it cannot be resolved here): any network location may expose it - refused until it is known
        return True
    cs, csh, crest = _unc_parts(_plain_path(canon))
    for p in forms:
        ps, psh, prest = _unc_parts(p)
        if csh != psh or not same_server(cs, ps):
            continue
        c, q = "\\\\x\\" + csh + crest, "\\\\x\\" + psh + prest       # one server name for the comparison
        if c == q or (inside and _within(c, q)) or (contains and _within(q, c)):
            return True
    return False


def network_servers_holding_protected(path: Any, folders: Any) -> list[str]:
    """Security round 2: the protected network forms on the same SERVER as the network location `path`, on another
    share - another share of that server can name the same folder (the admin page warns)."""
    canon = network_location(path)
    if not canon:
        return []
    cs, csh, _ = _unc_parts(_plain_path(canon))
    return [p for p in protected_network_forms(folders)
            if _unc_parts(p)[1] != csh and same_server(cs, _unc_parts(p)[0], unknown_is_same=False)]


def protected_folders(*, profiles_root: str = "", system_dir: str = "", native_roots: Any = ()) -> list[str]:
    """The folders no team location may be, lie inside or hold (network_overlaps_protected): Goose Web's system and
    profiles folders, the native Goose roots (with %APPDATA%\\Block\\goose), the AppData folders of the account Goose
    Web runs as and Goose Web's install. Home folders are home_folders: only the folder itself and its parents."""
    env = os.environ
    out = [profiles_root, system_dir, *[str(n) for n in (native_roots or []) if n]]
    if env.get("APPDATA"):
        out += [os.path.join(env["APPDATA"], "Block", "goose"), env["APPDATA"]]
    if env.get("LOCALAPPDATA"):
        out.append(env["LOCALAPPDATA"])
    out.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))     # the Goose Web install
    return [str(x) for x in out if x]


def home_folders(own_home: str = "") -> list[str]:
    """The profile folder of the account Goose Web runs as (and `own_home`): a location may lie inside it (as a local
    one may - except AppData, in protected_folders) but may not be it or a folder above it."""
    return [x for x in (os.path.expanduser("~"), own_home) if x]


def network_location_protected(path: Any, *, profiles_root: str = "", system_dir: str = "", native_roots: Any = (),
                               own_home: str = "") -> bool:
    """Security round 1 (C-11 on shares): True when the network location `path` exposes a protected folder."""
    return network_overlaps_protected(path, protected_folders(profiles_root=profiles_root, system_dir=system_dir,
                                                              native_roots=native_roots)) or \
        network_overlaps_protected(path, home_folders(own_home), inside=False)


def folder_grant_problem(path: str, *, profiles_root: str, system_dir: str = "",
                         native_roots: list[str] | None = None, users_root: str = "",
                         own_home: str = "") -> str:
    """Why `path` must not be a team's extra folder (allowed_roots) or shared folder (share_folder); "" = fine.

    C-11 (security assessment 2026-11-09): members get these folders as chat roots and, with the sandbox, their
    container gets recursive Modify on them. Refused: relative paths, device paths and alternate data streams,
    drive and share roots, the profiles root, any folder inside it except the team folders (_teams) and any parent
    of it, system_dir (inside or a parent of it), the native Goose roots (inside or a parent: %APPDATA%\\Block\\goose
    and every native profile), %SystemRoot%, Program Files, ProgramData, the users folder (C:\\Users), any user's
    profile folder itself, and anything inside another user's profile or inside AppData. Both the given path and
    the path with junctions / symlinks resolved are checked. On Linux (spec 048): the POSIX equivalents - /,
    /etc, /usr, /bin, /sbin, /lib... (or a parent of them), the profiles root, the system folder, the native Goose
    root (~/.config/goose), /home and user home folders, /root, /tmp, /var, /opt, /srv, /run and the install."""
    raw = str(path or "").strip()
    if not raw or "\x00" in raw:
        return "the folder is empty"
    if raw[:4] in ("\\\\.\\", "//./"):
        return "device paths are not allowed"
    # Spec 047 / 051: a network path is a location only when it is an allowed network location (Windows UNC to
    # another computer, not an administrative share); then none of the local rules below applies to it - it cannot
    # name a folder of this computer. Resolved afresh: this is a save.
    if is_unc_path(raw):
        why = network_location_problem(raw, fresh=True)
        if why:
            return f"not usable as a network location: {why}" if os.name == "nt" else why
        # security round 1 (C-11 on shares, CWE-284): the folders the local rules protect may themselves be on a share
        # (a redirected AppData, a profiles or system folder on a file server) - never handed out that way either
        if network_location_protected(raw, profiles_root=profiles_root, system_dir=system_dir,
                                      native_roots=native_roots, own_home=own_home):
            return PROTECTED_ON_SHARE
        # security round 4 (CWE-41): where the location really leads (a DFS namespace path gives its target). One that
        # leads to another server or share is refused (the file API would refuse every path in it, as _real_unc does);
        # its real place is checked against the protected folders too. A share that cannot be reached now is saved:
        # the file API and the sandbox resolve it again before anything is reached.
        r, ok = resolve_location_unc(network_location(raw))
        if ok and r:
            if r == DFS_NAMESPACE:
                return ("the share is part of a DFS namespace (its links can lead to other servers): add each target "
                        "share itself as the location")
            if location_leads_elsewhere(network_location(raw), r):
                return (f"the share leads to another place ({r}, a DFS link or a redirect): add that folder itself as "
                        "the location")
            if network_location_protected(r, profiles_root=profiles_root, system_dir=system_dir,
                                          native_roots=native_roots, own_home=own_home):
                return PROTECTED_ON_SHARE
        return ""
    if os.name != "nt":
        return _folder_grant_problem_posix(raw, profiles_root=profiles_root, system_dir=system_dir,
                                           native_roots=native_roots, users_root=users_root, own_home=own_home)
    probe = raw[8:] if raw[:8].upper() == "\\\\?\\UNC\\" else raw[4:] if raw[:4] in ("\\\\?\\", "//?/") else raw
    drive, rest = os.path.splitdrive(probe)
    if ":" in rest:
        return "the folder name contains ':' (alternate data stream)"
    if not os.path.isabs(probe):
        return "the folder must be an absolute path"
    env = os.environ
    home_drive = env.get("SystemDrive", "C:")
    users = _plain_path(users_root or os.path.dirname(os.path.expanduser("~")) or home_drive + "\\Users")
    own = _plain_path(own_home or os.path.expanduser("~"))
    natives = [r for r in (native_roots or []) if r]
    if env.get("APPDATA"):
        natives.append(os.path.join(env["APPDATA"], "Block", "goose"))
    system_dirs = [env.get("SystemRoot") or env.get("windir") or home_drive + "\\Windows"]
    program = [env.get(k) for k in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData")
               if env.get(k)] or [home_drive + "\\Program Files", home_drive + "\\Program Files (x86)",
                                  home_drive + "\\ProgramData"]
    profiles = _plain_path(profiles_root) if profiles_root else ""
    teams = os.path.join(profiles, "_teams") if profiles else ""
    cands = [_plain_path(probe)]
    real = _real(probe)
    if real and is_unc_path(real):
        # spec 051: a local folder that is a link to a share - the sandbox and the file API compare the share's own
        # path, so the location must be named as the share
        return "the folder is a link to a network share: add the network location itself (\\\\server\\share\\...)"
    if real:
        cands.append(_plain_path(real))
    for p in dict.fromkeys(cands):
        if _is_drive_or_share_root(p):
            return "a drive or share root cannot be shared"
        if profiles and (_same_or_inside(profiles, p) or
                         _same_or_inside(p, profiles) and not (p != teams and _same_or_inside(p, teams))):
            return "the profiles root, a folder inside it (other than a team folder) or a parent of it " \
                   "cannot be shared"
        if system_dir and (_same_or_inside(p, _plain_path(system_dir)) or _same_or_inside(_plain_path(system_dir), p)):
            return "the Goose Web system folder (or a parent of it) cannot be shared"
        for n in natives:
            n = _plain_path(n)
            if _same_or_inside(p, n) or _same_or_inside(n, p):
                return "a native Goose profile (or a parent of it) cannot be shared"
        for s in system_dirs + program:
            if _same_or_inside(p, _plain_path(s)) or _same_or_inside(_plain_path(s), p):
                return "Windows and program folders cannot be shared"
        if users and (p == users or os.path.dirname(p) == users):
            return "the users folder or a user's profile folder cannot be shared"
        if users and _same_or_inside(p, users):
            if not _same_or_inside(p, own):
                return "folders inside another user's profile cannot be shared"
            if _same_or_inside(p, os.path.join(own, "appdata")):
                return "AppData cannot be shared"
    return ""


# System trees a team folder may not be (or sit above) on Linux: they are the programs the sandbox runs, the
# gateway's own install and the host's configuration - granting them Modify would hand a member the host.
_POSIX_SYSTEM_ROOTS = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/dev",
                       "/proc", "/sys", "/run", "/root", "/var", "/opt", "/srv")


def _folder_grant_problem_posix(raw: str, *, profiles_root: str, system_dir: str = "",
                                native_roots: list[str] | None = None, users_root: str = "",
                                own_home: str = "") -> str:
    """Linux branch of folder_grant_problem (spec 048): the POSIX equivalents of the Windows refusals."""
    if not raw.startswith("/"):
        return "the folder must be an absolute path"
    if raw.startswith("//"):
        return NETWORK_FOLDER_REASON
    if ":" in raw:
        return "the folder name contains ':'"
    home = _plain_path(own_home or os.path.expanduser("~"))
    users = _plain_path(users_root or os.path.dirname(home) or "/home")
    if users in ("", "/"):         # a home folder whose parent is / (a test account at /alice): no users root
        users = ""
    natives = [r for r in (native_roots or []) if r]
    natives.append(os.path.expanduser("~/.config/goose"))
    profiles = _plain_path(profiles_root) if profiles_root else ""
    teams = os.path.join(profiles, "_teams") if profiles else ""
    try:
        install_root = str(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    except Exception:
        install_root = ""
    cands = [_plain_path(raw)]
    real = _real(raw)
    if real:
        cands.append(_plain_path(real))
    for p in dict.fromkeys(cands):
        if p == "/":
            return "the root folder cannot be shared"
        if profiles and (_same_or_inside(profiles, p) or
                         _same_or_inside(p, profiles) and not (p != teams and _same_or_inside(p, teams))):
            return "the profiles root, a folder inside it (other than a team folder) or a parent of it " \
                   "cannot be shared"
        if system_dir and (_same_or_inside(p, _plain_path(system_dir)) or _same_or_inside(_plain_path(system_dir), p)):
            return "the Goose Web system folder (or a parent of it) cannot be shared"
        for n in natives:
            n = _plain_path(n)
            if _same_or_inside(p, n) or _same_or_inside(n, p):
                return "a native Goose profile (or a parent of it) cannot be shared"
        if install_root:
            ir = _plain_path(install_root)
            if _same_or_inside(p, ir) or _same_or_inside(ir, p):
                return "the Goose Web install folder (or a parent of it) cannot be shared"
        for s in _POSIX_SYSTEM_ROOTS:
            if _same_or_inside(p, s) or _same_or_inside(s, p):
                return "system folders (/etc, /usr, /var, /opt ...) cannot be shared"
        if home and (p == home or os.path.dirname(p) == home):
            return "a user's home folder itself cannot be shared"
        if users and _same_or_inside(p, users):
            if not _same_or_inside(p, home):
                return "folders inside another user's home folder cannot be shared"
    return ""


def network_alias_problem(raw: str, strict: bool = True) -> str:
    """Security loop 2 round 4 (CWE-41): a network denied or read-only folder is compared as it is written (lexically,
    by server identity), so it must be written as the folder really is - not through a link or a short (8.3) name on
    the server, around which a member would go by its real name. Resolved once (resolve_location_unc: bounded, off
    the event loop - an administrator's save). "" when it is written as it really is. Round 5 (CWE-636): when it
    cannot be resolved now, `strict` (a deny or read-only folder: nothing resolves it again later) refuses the save;
    otherwise (a location: every sandbox grant resolves it again, mxc.grant_problem) it is saved as written."""
    canon = network_location(raw)
    if not canon:
        return ""
    r, ok = resolve_location_unc(canon)
    if not ok:
        return ("the share did not answer, so whether the folder is written as it really is (no link or short name "
                "on the server) cannot be checked now - save it again when the share answers") if strict else ""
    real = network_location(r) if r and r != DFS_NAMESPACE else ""
    if real and _plain_path(real) != _plain_path(canon):
        return (f"the folder is reached through a link or a short name on the server (it really is {real}): enter "
                f"{real} itself, so it holds whatever name a member uses")
    return ""


def deny_grant_problem(path: str, *, profiles_root: str, system_dir: str = "",
                       native_roots: list[str] | None = None, own_team_folder: str = "") -> str:
    """Why `path` must not be a team's denied folder (policy deny_roots, spec 048); "" = fine. DENY WINS everywhere,
    so a denied folder may not be, or be a parent of, something every member needs: a drive / share / file-system
    root, the profiles root (their workspace and team folders live below it), the Goose Web system folder, a native
    Goose profile, or the team's own folder. A denied folder that is not inside a granted folder does no harm
    (nothing grants it in the first place)."""
    raw = str(path or "").strip()
    if not raw or "\x00" in raw:
        return "the folder is empty"
    if network_folder_reason(raw):
        return NETWORK_FOLDER_REASON
    if raw[:4] in ("\\\\.\\", "//./"):
        return "device paths are not allowed"
    raw = network_location(raw) or raw          # spec 051: a network location in its one canonical form
    probe = raw[8:] if raw[:8].upper() == "\\\\?\\UNC\\" else raw[4:] if raw[:4] in ("\\\\?\\", "//?/") else raw
    if not os.path.isabs(probe):
        return "the folder must be an absolute path"
    alias = network_alias_problem(raw)          # loop 2 round 4: a network deny as the folder really is
    if alias:
        return alias
    natives = [r for r in (native_roots or []) if r]
    if os.name == "nt" and os.environ.get("APPDATA"):
        natives.append(os.path.join(os.environ["APPDATA"], "Block", "goose"))
    if os.name != "nt":
        natives.append(os.path.expanduser("~/.config/goose"))
    profiles = _plain_path(profiles_root) if profiles_root else ""
    sysd = _plain_path(system_dir) if system_dir else ""
    team = _plain_path(own_team_folder) if own_team_folder else ""
    cands = [_plain_path(probe)]
    real = _real_root(probe)
    if real:
        cands.append(_plain_path(real))
    for p in dict.fromkeys(cands):
        if _is_drive_or_share_root(p):
            return "a drive or share root cannot be denied (it would deny everything inside it, workspace included)"
        if profiles and (_same_or_inside(profiles, p) or _same_or_inside(p, profiles)):
            return "the profiles root (or a folder holding members' profiles and workspaces) cannot be denied"
        if sysd and (_same_or_inside(sysd, p) or _same_or_inside(p, sysd)):
            return "the Goose Web system folder cannot be denied"
        for n in natives:
            n = _plain_path(n)
            if _same_or_inside(p, n) or _same_or_inside(n, p):
                return "a native Goose profile (or a parent of it) cannot be denied"
        if team and (_same_or_inside(team, p) or _same_or_inside(p, team)):
            return "the team's own folder (or a folder holding it) cannot be denied - deny a sub-folder instead"
    return ""


def check_team_folders(policy: dict, **where: Any) -> None:
    """Raise ValueError(reason) if the team policy's allowed_roots or share_folder is a dangerous folder
    (folder_grant_problem) or a deny_roots entry would deny something every member needs (deny_grant_problem).
    For the API's team policy normaliser (api._clean_policy)."""
    own_team_folder = str(where.pop("own_team_folder", "") or "")
    for r in [*(policy.get("allowed_roots") or []), *(policy.get("read_roots") or [])]:
        if r == ANY:
            continue
        why = folder_grant_problem(str(r), **where)
        if why:
            raise ValueError(f"{r}: {why}")
    # loop 2 rounds 4-5: a network read-only folder (strict) and a network location (round 5, CWE-41: its denied and
    # read-only folders must hold in the sandbox, which gets the location as written) as they really are
    for strict, key in ((True, "read_roots"), (False, "allowed_roots")):
        for r in policy.get(key) or []:
            if r != ANY and is_unc_path(str(r)):
                why = network_alias_problem(str(r), strict=strict)
                if why:
                    raise ValueError(f"{r}: {why}")
    sf = str(policy.get("share_folder") or "").strip()
    if sf and is_unc_path(sf):
        # spec 047 / 051: the team's own folder stays on a local drive; a share is a team location
        raise ValueError(f"{sf}: {NETWORK_FOLDER_REASON}; add the share as a team location instead")
    if sf:
        why = folder_grant_problem(sf, **where)
        if why:
            raise ValueError(f"{sf}: {why}")
    for r in policy.get("deny_roots") or []:
        if r == ANY:
            continue
        why = deny_grant_problem(str(r), profiles_root=where.get("profiles_root", ""),
                                 system_dir=where.get("system_dir", ""),
                                 native_roots=where.get("native_roots") or [],
                                 own_team_folder=own_team_folder)
        if why:
            raise ValueError(f"{r}: {why}")
    why = read_only_nesting_problem(policy.get("read_roots") or [],
                                    [*(policy.get("allowed_roots") or []), sf, own_team_folder])
    if why:
        raise ValueError(why)


def read_only_nesting_problem(read_roots: list, writable: list, who: str = "this team") -> str:
    """Spec 031: "" or why a read-only folder is not held - it is, or lies inside, a folder that can be written.
    A folder is writable when it lies inside ANY writable folder (Windows hands the outer folder's Modify entry
    down to it, and the file API checks the same way), so a read-only entry there would promise what is not kept.
    Compared as written and with links resolved."""
    ws = [str(w) for w in writable if w and w != ANY]
    for r in read_roots or []:
        if not r or r == ANY:
            continue
        for w in ws:
            pairs = [(_plain_path(str(r)), _plain_path(w))]
            rr, rw = _real_root(str(r)), _real_root(w)
            if rr and rw:
                pairs.append((_plain_path(rr), _plain_path(rw)))
            # security round 6 (CWE-41): two network locations by their server's identity too (another name of the
            # same server holds the same folders); an unknown address counts as the same server (read-only wins)
            nested_unc = is_unc_path(str(r)) and is_unc_path(w) and unc_contains(w, str(r))
            if nested_unc or any(_same_or_inside(a, b) for a, b in pairs):
                return (f"{r}: a read-only folder cannot be, or lie inside, a folder {who} can write "
                        f"({w}) - the write access to the outer folder would reach it")
    return ""


def _split_roots(policy: dict, workspace: str) -> tuple[Roots, Roots]:
    """(writable, read-only) folders of a member, each a Roots carrying the policy's deny list (spec 048: deny_roots
    are refused wherever a root is - path_allowed checks them). READ-ONLY WINS (spec 031; review 20261119_5, R-3):
    a folder of the team that is, or contains, a read-only folder is itself only read - a writable folder would hand
    its write access down to the read-only one (Windows inherits the entry; the file API looks at the outer folder).
    The lists can meet this way when they come from different places (a person's overrides and their team), which
    no check at saving time sees. The member's own workspace is always writable. Compared as written and with
    links resolved; nothing is resolved when there is no read-only folder.
    Spec 047: a network (UNC) path is left out - the file API and the sandbox refuse it (A-12, MX-6), so it would
    be shown to the member and unusable; folder_grant_problem refuses a new save with one, and team_warnings names
    one already stored."""
    # Spec 051: a network location (Windows UNC, network_location_problem "") is a folder like any other; every other
    # network path is still left out. The team's main folder stays local.
    extra = [str(network_location(r) or r) for r in policy.get("allowed_roots") or [] if r and r != ANY and usable_root(r)]
    team = [str(policy["team_folder"])] if policy.get("team_folder") and \
        not is_unc_path(str(policy["team_folder"])) else []
    ro = list(dict.fromkeys(str(network_location(r) or r) for r in policy.get("read_roots") or []
                            if r and r != ANY and usable_root(r)))
    # loop 2 round 3 (CWE-636): READ-ONLY WINS is decided against EVERY read-only folder in its lexical form, whatever
    # usable_root says at the moment (a failed name lookup makes a network one unusable for a while) - a read-only
    # folder only takes write access away, as deny_list keeps a network deny; usable_root decides only what is shown
    ro_all = list(dict.fromkeys(str(network_location(r) or r) for r in policy.get("read_roots") or []
                                if r and r != ANY and isinstance(r, str) and "\x00" not in r))
    register_network_roots([r for r in [*extra, *ro] if is_unc_path(r)])   # stored policy: administrator-made
    deny = deny_list(policy)
    if not ro_all:
        return Roots([workspace, *team, *extra], deny), Roots([], deny)
    write, demoted = [workspace], []
    for w in [*team, *extra]:
        (demoted if read_only_nesting_problem(ro_all, [w]) else write).append(w)
    seen = {_plain_path(x) for x in write if x}
    read: list[str] = []
    for r in [*demoted, *ro]:
        if _plain_path(r) not in seen:      # one folder once, however it is spelled
            seen.add(_plain_path(r))
            read.append(r)
    return Roots(write, deny), Roots(read, deny)


def user_write_roots(policy: dict, workspace: str) -> Roots:
    """The folders a member may read AND write: own workspace, the team's shared folder, then the team's extra
    folders ("*" is never a folder) - without any that is, or contains, a read-only folder (_split_roots). A Roots
    with the policy's deny list (spec 048)."""
    return _split_roots(policy, workspace)[0]


def user_read_roots(policy: dict, workspace: str = "") -> Roots:
    """The folders a member may only read (spec 031): the read-only folders, and any folder that would be writable
    but is, or contains, one of them."""
    return _split_roots(policy, workspace)[1]


def user_roots(policy: dict, workspace: str) -> Roots:
    """Every folder a member may be in: the writable ones first (the workspace is always the first), then the
    read-only ones. What may be WRITTEN is user_write_roots. A Roots with the policy's deny list (spec 048)."""
    w, r = _split_roots(policy, workspace)
    return Roots([*w, *r], w.deny)


def _ext_name(ext: dict | None) -> str:
    if not isinstance(ext, dict):
        return ""
    if ext.get("type") == "mcp":
        server = ext.get("server") or {}
        return str(server.get("name") or "").lower()
    return str(ext.get("name") or "").lower()


TOOLS_CALL = P + "tools/call"


def check_tool_call_target(params: dict) -> None:
    """A direct tool call (MCP Apps bridge) may only call a tool of the extension it names.

    Prefixed tool names have the form `<extension>__<tool>`. If the prefix differs from `extensionName`, an
    app of one extension could reach the tools of another (for example a shell tool), so the call is refused
    for every user. Unprefixed names are resolved inside `extensionName` by Goose and need no check; without
    `extensionName` there is nothing to mismatch (the allow_shell check in `check` still examines the prefix).
    """
    ext = params.get("extensionName")
    if ext is None or ext == "":
        return
    for key in ("name", "toolName"):
        name = str(params.get(key) or "")
        if "__" in name and name.split("__", 1)[0].lower() != str(ext).lower():
            raise Denied(f"tool '{name[:200]}' does not belong to extension '{str(ext)[:200]}': a tool call may "
                         "only use tools of the extension it names")


def enabled_extension_map(listing: Any, only_enabled: bool = True) -> dict[str, dict]:
    """{ext_key(name): config entry} of the ENABLED (or all) extensions in a `config/extensions/list` result."""
    out: dict[str, dict] = {}
    items = listing.get("extensions") if isinstance(listing, dict) else None
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict) or only_enabled and not item.get("enabled"):
            continue
        e = item.get("extension") if isinstance(item.get("extension"), dict) else {}
        for n in (item.get("configKey"), e.get("name")):
            if n:
                out[ext_key(n)] = e
    return out


def _same_command(a: dict, b: dict | None) -> bool:
    if not isinstance(b, dict):
        return False
    keys = ("type", "cmd", "args", "code", "uri", "envs", "env_keys")
    return all((a.get(k) or None) == (b.get(k) or None) for k in keys)


def recipe_extension_names(recipe: Any) -> list[str]:
    exts = recipe.get("extensions") if isinstance(recipe, dict) else None
    return [str(e.get("name") or (e.get("server") or {}).get("name") or "?")[:100]
            for e in exts or [] if isinstance(e, dict)][:50]


def recipe_problems(recipe: Any, policy: dict, enabled: dict[str, dict] | None) -> list[str]:
    """Why a non-admin may not run `recipe` (empty = allowed). B-1 (security assessment 2026-11-09): Goose starts
    every entry of recipe.extensions when a session starts from a recipe (session/new `_meta.recipeId` /
    `recipeDeeplink`, schedules), a stdio entry being any command line, so a recipe may only bring:
    - extensions already enabled in the member's config (same type and command), or any non-command extension
      with extensions_edit;
    - command extensions (stdio, inline_python), shell-capable or extension-starting ones (GUARDED_EXTENSIONS)
      only with allow_shell (and extensions_edit when not already enabled);
    - sub_recipes (they run through summon) and retry checks / on_failure (shell commands) only with allow_shell;
    - a provider / model the team allows.
    `enabled` = enabled_extension_map(config/extensions/list); None = unknown: only the rules that do not depend on
    the member's config apply (the hub repeats the check with the real map)."""
    if not isinstance(recipe, dict):
        return ["could not be read"]
    out: list[str] = []
    exts = recipe.get("extensions")
    if exts is not None and not isinstance(exts, list):
        return ["has an unreadable extensions list"]
    for e in exts or []:
        if not isinstance(e, dict):
            out.append("has an unreadable extension entry")
            continue
        name = str(e.get("name") or (e.get("server") or {}).get("name") or "")
        key = ext_key(name)
        current = (enabled or {}).get(key)
        label = f"extension '{name[:80]}'"
        if is_command_extension(e):
            need = ["allow_shell"] + ([] if _same_command(e, current) else ["extensions_edit"])
            label = f"command extension '{name[:80]}'"
        elif extension_needs(name):
            need = extension_requires(name) + ([] if current is not None else ["extensions_edit"])
        elif str(e.get("type") or "").lower() in ("platform", "builtin") and current is not None:
            need = []
        elif current is not None and _same_command(e, current):
            need = []
        else:
            need = ["extensions_edit"] if enabled is not None else []
        lack = missing(policy, need)
        if lack:
            out.append(f"starts the {label}, which needs the {' and '.join(lack)} permission")
    if recipe.get("sub_recipes") and not policy.get("allow_shell"):
        out.append("runs sub-recipes (through summon), which needs the allow_shell permission")
    retry = recipe.get("retry")
    if isinstance(retry, dict) and (retry.get("checks") or retry.get("on_failure")) and not policy.get("allow_shell"):
        out.append("runs retry checks (shell commands), which needs the allow_shell permission")
    settings = recipe.get("settings") if isinstance(recipe.get("settings"), dict) else {}
    if settings.get("goose_provider") and not allows(policy, "allowed_providers", settings["goose_provider"]):
        out.append(f"uses the provider '{str(settings['goose_provider'])[:80]}', which your team does not allow")
    if settings.get("goose_model") and not model_allowed(policy, settings["goose_model"], settings.get("goose_provider")):
        out.append(f"uses the model '{str(settings['goose_model'])[:80]}', which your team does not allow")
    return out


def check_recipe(recipe: Any, policy: dict, enabled: dict[str, dict] | None, *, what: str = "this recipe") -> None:
    probs = recipe_problems(recipe, policy, enabled)
    if probs:
        title = str((recipe or {}).get("title") or "") if isinstance(recipe, dict) else ""
        raise Denied(f"{what}{' ' + repr(title[:80]) if title else ''} {probs[0]}"
                     + (f" (and {len(probs) - 1} more problem(s))" if len(probs) > 1 else ""))


def enabled_extensions_names(value: Any) -> list[str]:
    """session/new `_meta.enabledExtensions`: a list of names / extension configs, or a {name: bool} map."""
    if isinstance(value, dict):
        return [str(k) for k, v in value.items() if v]
    if isinstance(value, list):
        out = []
        for v in value:
            if isinstance(v, dict):
                out.append(str(v.get("name") or v.get("configKey") or v.get("key") or ""))
            else:
                out.append(str(v))
        return out
    return [str(value)] if value else []


def check_enabled_extensions(value: Any, policy: dict, configured: dict[str, dict] | None = None) -> None:
    """Members choosing session extensions (session/new `_meta.enabledExtensions`): extensions_edit, plus
    allow_shell for shell-capable / extension-starting names and for command entries of the member's config."""
    if not policy.get("extensions_edit"):
        raise Denied("choosing session extensions needs the extensions_edit permission")
    if isinstance(value, list) and any(isinstance(v, dict) and is_command_extension(v) for v in value):
        if not policy.get("allow_shell"):
            raise Denied("command-running extensions need the allow_shell permission")
    for n in enabled_extensions_names(value):
        lack = missing(policy, extension_requires(n))
        entry = (configured or {}).get(ext_key(n))
        if not lack and entry is not None and is_command_extension(entry):
            lack = missing(policy, ["allow_shell"])
        if lack:
            raise Denied(f"the extension '{n[:80]}'{lack_reason(lack)}")


IMPORT_DROP_FOR_MEMBERS = ("container",)


def sanitize_session_import(params: dict, policy: dict) -> dict | None:
    """A non-admin's session/import: Goose restores `extension_data.enabled_extensions*` of an imported session on
    session/load and starts every extension in it (a crafted stdio entry ran its command - measured on Goose 1.57).
    Keep only the harmless bundled entries of that state (platform / builtin, not GUARDED_EXTENSIONS; Goose does not
    fall back to the member's config for an imported session), drop a system-prompt override
    without prompts_edit, and return the imported recipe (if any) for check_recipe. The input must be a JSON object."""
    raw = params.get("input")
    if not isinstance(raw, str):
        raise Denied("session import needs the exported session JSON in 'input'")
    try:
        import json as _json
        data = _json.loads(raw)
    except ValueError:
        raise Denied("only JSON session exports can be imported")
    if not isinstance(data, dict):
        raise Denied("only JSON session exports can be imported")
    ed = data.get("extension_data")
    if isinstance(ed, dict):
        clean = {}
        for k, v in ed.items():
            if not str(k).lower().startswith("enabled_extensions"):
                clean[k] = v
                continue
            # keep the harmless bundled ones (todo, skills, memory, ...) so the chat still has its tools
            exts = v.get("extensions") if isinstance(v, dict) else None
            keep = [e for e in exts or [] if isinstance(e, dict)
                    and str(e.get("type") or "").lower() in ("platform", "builtin")
                    and not is_command_extension(e) and not extension_needs(e.get("name"))]
            clean[k] = {**v, "extensions": keep} if isinstance(v, dict) else {"extensions": keep}
        data["extension_data"] = clean
    elif ed is not None:
        data["extension_data"] = {}
    for k in IMPORT_DROP_FOR_MEMBERS:
        data.pop(k, None)
    if not policy.get("prompts_edit"):
        data.pop("system_prompt_override", None)
        data.pop("system_prompt_extras", None)
    params["input"] = _json.dumps(data)
    for k in [k for k in params if k not in ("input", "source")]:
        params.pop(k, None)
    return data.get("recipe") if isinstance(data.get("recipe"), dict) else None


def check(method: str, params: Any, *, is_admin: bool, policy: dict, roots: list[str]) -> None:
    """Raise Denied(reason) if the call is not allowed. May normalise params in place."""
    if not isinstance(method, str) or not method:
        raise Denied("invalid method")
    params = params if isinstance(params, dict) else {}
    if method == "session/new":
        meta = params.get("_meta")
        if not isinstance(meta, dict):
            meta = {}
        meta.pop("hidden", None)
        if not is_admin:
            # B-1: only the keys the SPA sends; recipe keys are resolved and checked by the hub (Upstream).
            meta = {k: v for k, v in meta.items() if k in MEMBER_NEW_META_KEYS}
            if meta.get("enabledExtensions") is not None:
                check_enabled_extensions(meta["enabledExtensions"], policy)
            for k in ("recipeId", "recipeDeeplink"):
                if k in meta and not isinstance(meta[k], str):
                    raise Denied(f"{k} must be a string")
        meta["client"] = "goose-web"
        params["_meta"] = meta
    if method in ("session/load", "session/resume") and not is_admin and "_meta" in params:
        params.pop("_meta", None)   # the SPA sends none; nothing else reaches Goose from a non-admin (B-1)
    if method in ("session/new", "session/load", "session/fork", "session/resume"):
        # Goose persists per-session MCP servers given on ANY of these (prepare_session_for_activation), and a
        # stdio server is an arbitrary command: same rule for all four (1.7.0 security fix NEW-30; GW-32).
        if params.get("mcpServers") and not is_admin and not policy.get("allow_shell"):
            raise Denied("per-session MCP servers need the allow_shell permission")
    if method == "session/fork" and not is_admin:
        meta = params.get("_meta")
        if isinstance(meta, dict):   # only the cut point (Edit > Branch); nothing else reaches Goose from a non-admin
            params["_meta"] = {k: v for k, v in meta.items() if k == "conversationBefore"}
    if method == TOOLS_CALL:
        check_tool_call_target(params)  # every user, admins included (NEW-01)
    if method in ("session/new", "session/load", "session/fork", "session/resume"):
        # 1.28.0 verification J-1: every extra folder is resolved below, on the event loop - 1,000 deep ones took 8.5 s
        extra = params.get("additionalDirectories")
        if extra is not None and (not isinstance(extra, list) or len(extra) > MAX_EXTRA_DIRS):
            raise Denied(f"additionalDirectories: a list of at most {MAX_EXTRA_DIRS} folders")
        canonical_dirs(params)   # SD-5: every check below and Goose itself see the same, canonical folder
        # Spec 051: a network location is an extra folder of a chat, never its working folder on Windows - cmd.exe
        # cannot use a UNC working folder (it falls back to the Windows folder) and the sandbox cannot either
        # (spike s2). For administrators too.
        if os.name == "nt" and is_unc_path(str(params.get("cwd") or "")):
            raise Denied(UNC_CWD_REASON)
    if method == P + "session/working-dir/update" and os.name == "nt" and \
            is_unc_path(str(params.get("workingDir") or "")):
        raise Denied(UNC_CWD_REASON)
    if is_admin:
        return
    if method in ("session/new", "session/fork", "session/prompt"):
        why = chat_block(policy)
        if why:
            raise Denied(why)
    if method in ("session/new", "session/load", "session/fork", "session/resume"):
        cwd = params.get("cwd")
        if cwd is not None and not path_allowed(str(cwd), roots):
            raise Denied(f"folder not allowed: {cwd}")
        for d in params.get("additionalDirectories") or []:
            if not path_allowed(str(d), roots):
                raise Denied(f"folder not allowed: {d}")
    if method == "session/new":
        # NEW-36: Goose would start the MCP servers (commands) of every plugin in <cwd>/.agents/plugins.
        # SD-2 (security review 2026-11-11): in a folder other members can write (the team folder, the team's extra
        # folders) a plugin may be someone else's program, which would run as THIS member - refused whatever the
        # member's permissions. Only the member's own workspace allows plugins, and only with allow_shell.
        found = project_plugins(params.get("cwd"))
        if found:
            names = ", ".join(n[:40] for n in found[:3]) + (", ..." if len(found) > 3 else "")
            own = bool(roots) and path_allowed(str(params.get("cwd") or ""), roots[:1])
            if not own:
                raise Denied(f"this shared folder has Goose plugins in .agents/plugins ({names}); plugins run "
                             "programs as the person who starts the chat, so chats cannot start here. Ask your "
                             "administrator to remove them, or start the chat in your own workspace")
            if not policy.get("allow_shell"):
                raise Denied(f"this folder has Goose plugins in .agents/plugins ({names}); plugins run programs, so "
                             "chats in this folder need the allow_shell permission")
    if method == P + "session/working-dir/update" and not path_allowed(str(params.get("workingDir") or ""), roots):
        raise Denied("folder not allowed")
    if method == "session/set_mode" and not allows(policy, "allowed_modes", params.get("modeId")):
        raise Denied(f"mode not allowed: {params.get('modeId')}")
    if method == "session/set_config_option":
        cid, val = params.get("configId"), params.get("value")
        key = {"provider": "allowed_providers", "model": "allowed_models", "mode": "allowed_modes"}.get(cid)
        # a model given to this person with a provider (spec 038): the pair is held at the prompt (check_session_choice)
        if key and not (model_allowed(policy, val) if key == "allowed_models" else allows(policy, key, val)):
            raise Denied(f"{cid} not allowed: {val}")
    if method in (P + "config/upsert", P + "config/remove"):
        managed = str(params.get("key") or "").strip().upper()
        if managed in MANAGED_CONFIG_KEYS or managed.startswith(MANAGED_CONFIG_PREFIXES):
            raise Denied(f"{params.get('key')} is managed by Goose Web")
    if method == P + "session/import":
        sanitize_session_import(params, policy)   # the hub checks the imported recipe (if any)
    if method == P + "tools/permissions/set" and guard_on(policy):
        # spec 018: an "always allow" tool is never asked about again, so the guard would never see its calls
        for e in params.get("toolPermissions") or []:
            if isinstance(e, dict) and str(e.get("permission") or "").lower().replace("-", "_") == "always_allow":
                raise Denied("your team uses the Goose Web guard, so tools cannot be set to 'always allow'")
    if method in ALWAYS:
        return
    if method in SOURCE_METHODS:
        perm = SOURCE_PERMISSION.get(str(params.get("type") or "skill"), "skills_edit")
        if not policy.get(perm):
            raise Denied(f"needs the {perm} permission")
        target = params.get("target") or {}
        # SD-3: project skills / agents land in <projectDir>/.agents and are read by everyone who chats there, so a
        # member may only write them into their own workspace (never the shared team folder)
        if isinstance(target, dict) and target.get("scope") == "projectDir" and \
                not path_allowed(str(target.get("projectDir") or ""), roots[:1]):
            raise Denied("project skills and agents can only be saved in your own workspace")
        return
    if method == P + "config/read" and str(params.get("key")) in READABLE_CONFIG_KEYS and not params.get("isSecret"):
        return
    for perm, methods in BY_PERMISSION.items():
        if method in methods:
            if not policy.get(perm):
                raise Denied(f"needs the {perm} permission")
            if method in (P + "session/extensions/add", P + "config/extensions/add"):
                ext = params.get("extension") or {}
                name = _ext_name(ext)
                if (extension_needs(name) or is_command_extension(ext)) and not policy.get("allow_shell"):
                    raise Denied("command-running extensions need the allow_shell permission")
                if "code_mode" in missing(policy, extension_requires(name)):   # spec 043
                    raise Denied(f"this extension: {CODE_MODE_OFF_REASON}")
            if method == P + "config/extensions/set-enabled" and params.get("enabled"):
                lack = missing(policy, extension_requires(params.get("configKey") or params.get("name")))
                if lack:
                    raise Denied(f"this extension{lack_reason(lack)}")
            if method == P + "config/extensions/remove":
                # Goose enables a bundled platform extension that is missing from config.yaml (developer, scheduler,
                # ...): removing the pinned `enabled: false` entry would turn it on (B-2).
                key = params.get("configKey") or params.get("name") or params.get("key")
                lack = missing(policy, extension_requires(key))
                if lack:
                    raise Denied(f"removing this extension would turn it on{lack_reason(lack)}" if "code_mode" in lack
                                 else f"removing this extension would turn it on; it{lack_reason(lack)}")
            if method == P + "tools/call":
                tool_ext = ext_key(params.get("extensionName"))
                name = str(params.get("name") or params.get("toolName") or "")
                tool_prefix = ext_key(name.split("__", 1)[0]) if "__" in name else ""
                if not tool_ext and not tool_prefix:
                    raise Denied("a direct tool call must name its extension (extensionName)")
                for k in {tool_ext, tool_prefix} - {""}:
                    lack = missing(policy, extension_requires(k))
                    if lack:   # B-3: extensionmanager enables developer; summon / scheduler run recipes
                        raise Denied(f"direct calls to the {_GUARDED_KEYS.get(k, k)} extension: {CODE_MODE_OFF_REASON}"
                                     if "code_mode" in lack else
                                     f"direct calls to the {_GUARDED_KEYS.get(k, k)} extension need the "
                                     f"{' and '.join(lack)} permission")
            if method in (P + "config/upsert", P + "config/remove") and \
                    str(params.get("key") or "").lower().split(".", 1)[0] == "extensions":
                lack = missing(policy, ["extensions_edit", "allow_shell"])
                if lack:   # the raw extensions map can hold stdio commands and re-enable developer
                    raise Denied(f"editing the raw extensions config needs the {' and '.join(lack)} permission")
            if method in (P + "schedules/create", P + "schedules/update") and "recipe" in params:
                # a scheduled recipe starts its extensions (a stdio entry ran its command on run-now - measured);
                # the hub repeats this check with the member's enabled extensions
                check_recipe(params.get("recipe"), policy, None, what="the scheduled recipe")
            if method == P + "config/upsert":
                key = CONFIG_LIST_KEYS.get(str(params.get("key")).upper())
                val = params.get("value")
                if key and val is not None and \
                        not (model_allowed(policy, val) if key == "allowed_models" else allows(policy, key, val)):
                    raise Denied(f"{params.get('key')} value not allowed by your team")
            if method == P + "defaults/save":
                if not allows(policy, "allowed_providers", params.get("providerId")):
                    raise Denied("provider not allowed")
                if params.get("modelId") and not model_allowed(policy, params.get("modelId"), params.get("providerId")):
                    raise Denied("model not allowed")
            return
    raise Denied(f"method not available to your account: {method}")
