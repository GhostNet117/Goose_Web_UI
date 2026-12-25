r"""Hardening of spec 051 (2026-12-24): bugs a fuzz-design pass found by probing the code. Each test fails on the code
before the fix:

- modelgw.review_verdict raised on a reviewer answer whose message is not an object (it must be "no verdict");
  review_reply raised on a malformed `created`;
- modelgw.reviewer_body: a route's request_params lowered Goose's output limit through the OTHER key (max_tokens vs
  max_completion_tokens - a server honours either);
- policy.network_location returned a device form for \\?\UNC\?\C:\... and \\?\UNC\.\pipe\...;
- root labels: a person's name for a folder written another way did not replace the team's, and one map kept two
  names for one folder;
- context.share_thread (CWE-770): a cancelled call gave its slot back while its worker thread still ran, so more
  threads ran at once than the caps allow.
"""
from __future__ import annotations

import asyncio
import sys
import threading

import pytest

from goose_web import context as ctxmod
from goose_web import policy as pol
from goose_web.context import HTTPError
from goose_web.modelgw import ModelRoute, review_reply, review_verdict, reviewer_body

from test_reviewer_model import review

WIN = sys.platform == "win32"


@pytest.mark.parametrize("msg", ["ALLOW", ["ALLOW"], 5, True, 1.5])
def test_a_message_that_is_not_an_object_is_no_verdict(msg):
    assert review_verdict({"choices": [{"message": msg, "finish_reason": "stop"}]}) is None


@pytest.mark.parametrize("created", ["soon", None, [], {}, True, -5, 10 ** 20, float("nan")])
def test_a_malformed_created_never_breaks_the_reply(created):
    for stream in (False, True):
        r = review_reply({"created": created, "id": "x" * 5000}, "ALLOW\nfine", stream=stream, include_usage=True)
        assert r.status_code == 200


@pytest.mark.parametrize("goose,route_params,want", [
    ({"max_tokens": 4096}, {"max_completion_tokens": 64}, 64),
    ({"max_completion_tokens": 4096}, {"max_tokens": 64}, 64),
    ({"max_tokens": 4096}, {"max_tokens": 64, "max_completion_tokens": 32}, 32),
    ({"max_tokens": 100}, {"max_completion_tokens": 4096}, 100),        # Goose's own limit stands below the cap
    ({"max_tokens": 4096}, {"temperature": 0}, 4096),                   # nothing declared: Goose's stands
])
def test_a_declared_limit_caps_the_review_in_every_limit_key(goose, route_params, want):
    """Loop 2 round 3 (CWE-770): the reviewer route's declared output limit is a cap a review-shaped request cannot
    lift (the member controls Goose's value); below it, and where none is declared, Goose's limit stands - in every
    limit key that is sent, so neither key gets around the other."""
    route = ModelRoute(id="r", base_url="https://h/v1", credential="c", models=["fast"],
                       model_meta=[{"name": "fast", "request_params": route_params}])
    out = reviewer_body(review(**goose), route, "fast")
    limits = {k: out[k] for k in ("max_tokens", "max_completion_tokens") if k in out}
    assert limits and all(v == want for v in limits.values()), out


def test_without_a_limit_from_goose_the_routes_own_stands():
    route = ModelRoute(id="r", base_url="https://h/v1", credential="c", models=["fast"],
                       model_meta=[{"name": "fast", "request_params": {"max_completion_tokens": 64}}])
    assert reviewer_body(review(), route, "fast")["max_completion_tokens"] == 64


@pytest.mark.skipif(not WIN, reason="network locations are Windows UNC paths (elsewhere network_location is '')")
@pytest.mark.parametrize("p", [r"\\?\UNC\?\C:\Windows", r"\\?\UNC\.\pipe\x", r"\\?\UNC\..\share\x",
                               "//?/UNC/?/C:/Windows", r"\\?\unc\.\pipe\x"])
def test_a_device_form_behind_the_unc_prefix_is_no_location(p):
    assert pol.network_location(p) == ""


def _spellings(tmp_path):
    folder = str(tmp_path / "kb")
    return folder, (folder.upper() + "\\" if WIN else folder + "/")


def test_one_name_per_folder_whichever_way_it_is_written(tmp_path):
    folder, other = _spellings(tmp_path)
    out = pol.clean_root_labels({folder: "A", other: "B"})
    assert list(out.values()) == ["B"]
    assert pol.root_label(out, folder) == "B"


def test_a_persons_name_for_a_folder_replaces_the_teams_in_any_spelling(tmp_path):
    folder, other = _spellings(tmp_path)
    team = {"id": 1, "name": "T", "policy": {"allowed_roots": [folder], "root_labels": {folder: "Team"}}}
    person = {"id": 5, "role": "user", "policy_overrides": {"root_labels": {other: "Mine"}}}
    eff = pol.effective_policy(person, [team])
    assert pol.root_label(eff["root_labels"], folder) == "Mine"
    assert len(eff["root_labels"]) == 1


def test_a_cancelled_share_call_keeps_its_slot_until_its_thread_has_ended(monkeypatch):
    monkeypatch.setattr(ctxmod, "SHARE_CHECKS_PER_PERSON", 2)
    monkeypatch.setattr(ctxmod, "SHARE_WORK_TOTAL", 8)
    release, running = threading.Event(), []

    def slow():
        running.append(1)
        release.wait(20)
        return "done"

    async def main():
        user = {"id": 77}
        tasks = [asyncio.create_task(ctxmod.share_thread(user, slow)) for _ in range(2)]
        for _ in range(500):
            if len(running) == 2:
                break
            await asyncio.sleep(0.01)
        assert len(running) == 2
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        try:
            with pytest.raises(HTTPError) as e:            # both threads still run: their slots are still taken
                await ctxmod.share_thread(user, lambda: "x")
            assert e.value.status == 429 and e.value.code == "busy"
        finally:
            release.set()
        for _ in range(500):                               # the threads end: the slots come back
            await asyncio.sleep(0.01)
            try:
                return await ctxmod.share_thread(user, lambda: "free")
            except HTTPError:
                continue
        raise AssertionError("the slots never came back")

    assert asyncio.run(main()) == "free"


def test_a_request_gives_its_slots_back_only_after_its_threads():
    async def main():
        gate, total = asyncio.Semaphore(1), asyncio.Semaphore(1)
        await gate.acquire()
        await total.acquire()
        hold = ctxmod._ShareHold()
        hold.gate, hold.total, hold.running = gate, total, 1
        ctxmod._give_back(hold)                            # a thread of the request still runs
        assert gate.locked() and total.locked() and hold.owed
        hold.running = 0
        ctxmod._give_back(hold)                            # it ended
        assert not gate.locked() and not total.locked() and hold.gate is None

    asyncio.run(main())


def test_an_error_after_a_cancelled_caller_still_frees_the_slot(monkeypatch):
    monkeypatch.setattr(ctxmod, "SHARE_CHECKS_PER_PERSON", 1)
    monkeypatch.setattr(ctxmod, "SHARE_WORK_TOTAL", 4)
    release, running = threading.Event(), []

    def boom():
        running.append(1)
        release.wait(20)
        raise OSError("the share went away")

    async def main():
        user = {"id": 78}
        t = asyncio.create_task(ctxmod.share_thread(user, boom))
        for _ in range(500):
            if running:
                break
            await asyncio.sleep(0.01)
        t.cancel()
        await asyncio.gather(t, return_exceptions=True)
        release.set()
        for _ in range(500):
            await asyncio.sleep(0.01)
            try:
                return await ctxmod.share_thread(user, lambda: "free")
            except HTTPError:
                continue
        raise AssertionError("the slot never came back")

    assert asyncio.run(main()) == "free"


@pytest.mark.parametrize("first", ["BLOC\u212a", "\u0410LLOW", "ALL\u039fW", "BL\u041eCK", "\uff21LLOW", "ALLOW\u0301"])
def test_a_look_alike_verdict_is_no_verdict(first):
    """Only the ASCII words count: a Unicode look-alike (KELVIN SIGN, Cyrillic or Greek letters, full-width forms) is no
    verdict - never a first line that Goose would not read as ALLOW or BLOCK."""
    got = review_verdict({"choices": [{"message": {"content": first + "\nreason"}, "finish_reason": "stop"}]})
    assert got is None or got.split("\n", 1)[0] in ("ALLOW", "BLOCK")
    assert got is None or got.isascii() or got.split("\n", 1)[0] in ("ALLOW", "BLOCK")


@pytest.mark.parametrize("first", ["ALLOWED", "ALLOW\u00e9", "ALLOW\u0430", "Allowing"])
def test_a_word_that_only_starts_with_allow_is_no_verdict(first):
    """A letter of any script right after ALLOW means it is another word - no verdict (the chat's own model
    reviews), never an ALLOW read out of it."""
    assert review_verdict({"choices": [{"message": {"content": first + "\nreason"}, "finish_reason": "stop"}]}) is None


@pytest.mark.parametrize("first", ["BLOCKS", "BLOCKED: it deletes files", "Blocking - it deletes files", "BLOCK\u00e9",
                                   "BLOCK\u4e00", "**Blocked**"])
def test_a_word_that_starts_with_block_is_a_block(first):
    """Loop 2 round 4 (CWE-636): the reviewer's refusal in another form of the word fails closed - it is a BLOCK,
    never a second judgement by the chat's own model."""
    got = review_verdict({"choices": [{"message": {"content": first + "\nreason"}, "finish_reason": "stop"}]})
    assert got is not None and got.split("\n", 1)[0] == "BLOCK", got


def test_the_verdict_handed_to_goose_is_one_of_the_two_words():
    for content in ("allow\nok", "Block - deletes", "**ALLOW**", "bLoCk"):
        got = review_verdict({"choices": [{"message": {"content": content}, "finish_reason": "stop"}]})
        assert got.split("\n", 1)[0] in ("ALLOW", "BLOCK"), got
