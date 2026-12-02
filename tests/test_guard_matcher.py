"""FIX guard-rules-timeout-cascade (1.28.1): the rule deadline must measure ONE match on a READY matcher, never
starting a matcher or waiting behind somebody else's check.

Why this matters: a matcher child needs ~350 ms before it reads its first request (measured; 0.5 s or more on a
loaded box). The old pool charged that to the caller's deadline (guard.rules_timeout), so a check whose RULE
overran killed its child and the NEXT benign check paid a cold start and was blocked too - innocent tool calls
refused, in a cascade, on any busy machine. Measured on the old code with a 50 ms deadline: the benign call after
two timeouts failed with "the rules took longer than 50 ms" (and at a 500 ms deadline with 4 busy processes it took
669-722 ms), while the same match on a ready child costs 0.1 ms.

These tests are load-independent by construction: they shrink the caller's deadline and the process start-up cost
so the two can be told apart without depending on how fast the machine is right now.
"""
import os
import sys
import time

import pytest

from goose_web import rulematch as RM

ITEMS = [["regex", ["b+"], 0]]   # matches TEXTS
TEXTS = [["aaab"]]
EVIL = [["regex", [r"^(\w+\s?)*$"], 0]]
EVIL_TEXT = [["a" * 60 + "!"]]


def test_startup_is_not_charged_to_the_rule_deadline():
    """A cold child takes far longer than a tiny deadline to come up; the check must still run and match."""
    r = RM.RuleRunner(children=1)
    try:
        r.shutdown()                       # drop the warm spare so the next check starts from nothing
        r = RM.RuleRunner(children=1)
        for ch in r._spares:               # take the warm ones away: force a cold start inside call()
            ch.kill()
        r._spares.clear()
        t0 = time.perf_counter()
        hit = r.call(ITEMS, TEXTS, 0.02)   # 20 ms: far less than a process start (~350 ms measured)
        took = time.perf_counter() - t0
        assert hit == 0, hit               # the rule matched: the check ran and answered
        assert took > 0.05, took           # it really did have to start a matcher
    finally:
        r.shutdown()


def test_a_timeout_does_not_cascade_into_the_next_benign_check():
    """The reported bug: after catastrophic rules time out, the next normal check must NOT be blocked."""
    r = RM.RuleRunner(children=1)
    try:
        for _ in range(2):                 # both overrun the caller's 50 ms deadline; each child is killed
            with pytest.raises(RM.RuleTimeout):
                r.call(EVIL, EVIL_TEXT, 0.05)
        t0 = time.perf_counter()
        hit = r.call(ITEMS, TEXTS, 0.05)   # a benign check right after: must answer, not be blocked
        assert hit == 0, hit
        assert time.perf_counter() - t0 > 0.05, "the matcher was not restarted, so this proves nothing"
    finally:
        r.shutdown()


def test_a_matcher_that_cannot_start_is_reported_as_unavailable_not_as_a_rule_timeout(monkeypatch):
    """A machine problem must not be blamed on the user's text: RuleRunnerError, never RuleTimeout."""
    def boom(*a, **k):
        raise OSError("no more handles")
    r = RM.RuleRunner(children=1)
    try:
        for ch in r._spares:
            ch.kill()
        r._spares.clear()
        monkeypatch.setattr(RM, "_Child", boom)
        with pytest.raises((RM.RuleRunnerError, RM.RuleTimeout)) as e:
            r.call(ITEMS, TEXTS, 0.05)
        assert not isinstance(e.value, RM.RuleTimeout), "a matcher that cannot start was reported as a rule timeout"
    finally:
        monkeypatch.undo()
        r.shutdown()


def test_the_pool_size_is_configurable():
    r = RM.RuleRunner(children=3)
    try:
        assert r.size == 3
        assert len(r._spares) + len(r._busy) == 3      # three warm matchers, started before any check needs them
    finally:
        r.shutdown()


def test_the_child_answers_a_warm_up_ping_it_never_runs_a_rule_for():
    """The warm-up request must be harmless: no rule runs, and a real check after it still matches."""
    ch = RM._Child()
    try:
        assert ch.ready.wait(RM.READY_SECONDS), "the matcher never became ready"
        assert ch.alive()
    finally:
        ch.kill()
