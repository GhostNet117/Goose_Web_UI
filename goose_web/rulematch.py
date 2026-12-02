"""Prompt-guard rule matching in a child process (security review 2026-11-11, SA-2 / SD-1).

Python's `re` backtracks, and it holds the GIL while it does: a slow pattern on long text stops the whole asyncio
event loop (every user's chats, sign-ins and health checks), and running it in a thread would not help. The gateway
therefore matches its rules in up to `CHILDREN` small child processes and only waits on their pipes:

* each check has a hard deadline; a child that overruns is killed (and replaced on the next check) and the caller
  gets RuleTimeout, which the guard treats as a match (fail closed);
* the child runs `python -E -s -c "from goose_web.rulematch import serve; serve()"` and imports nothing but the
  standard library and this module;
* protocol: one JSON object per line. Request {"items": [[kind, [patterns...], texts_index], ...],
  "texts": [[str, ...], ...]} -> {"hit": index of the first matching item, or -1} or {"error": "..."}.

The matching functions (`pipeline_commands`, `words_pattern`, `match_items`) are also used in-process by the unit
tests and by guard.evaluate_* (which tests call directly); the gateway itself always goes through RuleRunner.
"""
from __future__ import annotations

import asyncio
import json
import os
import queue
import re
import subprocess  # nosec B404 - runs this module's own matcher with the gateway's Python, fixed arguments
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

CHILDREN = 2                 # concurrent matcher processes
READY_SECONDS = 20.0         # FIX guard-rules-timeout-cascade: how long a NEW matcher may take to answer
_CACHE_MAX = 4000            # compiled patterns kept per child
_CMD_HEAD = re.compile(r"\s*([A-Za-z_][\w-]*)")


# ---------------------------------------------------------------------------------------------- matching (pure)
def pipeline_commands(text: str) -> list[str]:
    """SPL-aware: the command at the start of every pipeline segment (split on `|` and at subsearch `[`, outside
    double quotes; backslash escapes inside quotes), lower case. Single quotes are NOT quotes here: in SPL they only
    quote field names inside eval/where expressions, and the base search treats them as ordinary characters, so a
    `'` must not hide a following `| outputlookup` (security review 2026-11-11, SA-5)."""
    cmds: list[str] = []
    seg: list[str] = []
    quote = False
    esc = False

    def close():
        m = _CMD_HEAD.match("".join(seg))
        if m:
            cmds.append(m.group(1).lower())
        seg.clear()
    for ch in text:
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                quote = False
            continue
        if ch == '"':
            quote = True
            seg.append(" ")
            continue
        if ch in "|[":
            close()
            continue
        seg.append(ch)
    close()
    return cmds


def words_pattern(phrase: str) -> str:
    """The regex of a `words` rule entry: the words in order, any whitespace between them, not inside a word."""
    return r"(?<!\w)" + r"\s+".join(re.escape(w) for w in str(phrase).split()) + r"(?!\w)"


def _compiled(kind: str, p: str, cache: dict) -> re.Pattern:
    key = (kind, p)
    rx = cache.get(key)
    if rx is None:
        if len(cache) > _CACHE_MAX:
            cache.clear()
        rx = cache[key] = re.compile(words_pattern(p) if kind == "words" else p, re.IGNORECASE)
    return rx


def match_items(items: list, texts: list, cache: dict | None = None) -> int:
    """Index of the first item whose patterns match one of its texts, else -1."""
    cache = {} if cache is None else cache
    for i, item in enumerate(items):
        kind, patterns, ti = item[0], item[1], int(item[2])
        tl = texts[ti] if 0 <= ti < len(texts) else []
        if kind == "pipeline":
            words = {str(p).lower() for p in patterns}
            for t in tl:
                if t and words.intersection(pipeline_commands(t)):
                    return i
            continue
        rxs = [_compiled(kind, str(p), cache) for p in patterns]
        for t in tl:
            if not t:
                continue
            for rx in rxs:
                if rx.search(t):
                    return i
    return -1


# ---------------------------------------------------------------------------------------------- child process
def serve() -> None:
    """The child: answer one request per line until stdin closes (the gateway stopped or killed it)."""
    inp, out = sys.stdin.buffer, sys.stdout.buffer
    cache: dict = {}
    while True:
        line = inp.readline()
        if not line:
            return
        try:
            req = json.loads(line)
            res: dict[str, Any] = {"hit": match_items(req.get("items") or [], req.get("texts") or [], cache)}
        except Exception as e:  # a bad request must not kill the matcher
            res = {"error": f"{e.__class__.__name__}: {e}"[:300]}
        out.write((json.dumps(res) + "\n").encode("ascii"))
        out.flush()


class RuleTimeout(Exception):
    """The rules did not finish within the deadline (or no matcher was free in time)."""


class RuleRunnerError(Exception):
    """The matcher could not be started or answered with an error."""


_CHILD_CODE = "from goose_web.rulematch import serve; serve()"


class _Child:
    """One matcher process, kept warm: it is started when the pool fills and answers its warm-up request
    immediately, so the ~350 ms interpreter + import start-up never lands inside a check's deadline."""

    def __init__(self) -> None:
        flags = 0x08000000 if os.name == "nt" else 0   # CREATE_NO_WINDOW
        self.ready = threading.Event()
        # sys.executable is the gateway's own interpreter; the arguments are fixed (no user input).
        self.proc = subprocess.Popen(  # nosec B603
            [sys.executable, "-E", "-s", "-c", _CHILD_CODE], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, cwd=str(Path(__file__).resolve().parent.parent), creationflags=flags)
        self.lines: queue.Queue = queue.Queue()
        threading.Thread(target=self._read, name="guard-rules-reader", daemon=True).start()
        threading.Thread(target=self._warm, name="guard-rules-warm", daemon=True).start()

    def _read(self) -> None:
        try:
            for line in self.proc.stdout:
                self.lines.put(line)
        except (OSError, ValueError):
            pass
        self.lines.put(None)
        self.ready.set()          # never leave a waiter hanging on a child that died

    def _warm(self) -> None:
        """One round trip the check deadline never counts: if the child is up, it is up for every later check."""
        try:
            self.proc.stdin.write(b'{"items": [], "texts": [[]]}\n')
            self.proc.stdin.flush()
            if self.lines.get(timeout=READY_SECONDS) is not None:
                self.ready.set()
        except (OSError, ValueError, queue.Empty):
            pass

    def alive(self) -> bool:
        return self.proc.poll() is None

    def kill(self) -> None:
        self.ready.set()
        try:
            self.proc.kill()
        except OSError:
            pass
        for f in (self.proc.stdin, self.proc.stdout):
            try:
                f.close()
            except (OSError, ValueError):
                pass


class RuleRunner:
    """A small pool of matcher processes. `match()` is awaited by the guard; the event loop only waits.

    Fail-closed rules (unchanged): a rule that runs longer than the caller's deadline is a RuleTimeout, the child is
    killed, and the guard blocks what was checked. What is NOT a rule timeout: starting a matcher - those have their
    own budget, and running out of it raises RuleRunnerError ("could not check"), which the guard also blocks but
    reports and audits as a matcher problem instead of blaming the user's text."""

    def __init__(self, children: int = CHILDREN):
        self.size = max(1, int(children))
        self._cond = threading.Condition()
        self._pool = ThreadPoolExecutor(max_workers=self.size * 8, thread_name_prefix="guard-rules")
        self._spares: list[_Child] = []    # started already, taken by the next check
        self._busy: set[_Child] = set()
        self.spawned = 0
        self.killed = 0
        self._fill()

    # ------------------------------------------------------------------ warm matchers
    def _fill(self) -> None:
        """Keep warm spares, one per slot not in use. Called with the lock held."""
        while len(self._spares) + len(self._busy) < self.size:
            try:
                ch = _Child()
            except Exception as e:      # cannot start: the next check reports it (RuleRunnerError), not a match
                if not (self._spares or self._busy):
                    raise RuleRunnerError(f"cannot start the rule matcher: {e}") from e
                return
            self.spawned += 1
            self._spares.append(ch)

    def _take(self) -> _Child:
        with self._cond:
            if not self._spares:
                self._fill()
            ch = self._spares.pop(0)
            self._busy.add(ch)
        # refill in the background: the next check must find a warm child too
        threading.Thread(target=self._fill_quietly, name="guard-rules-fill", daemon=True).start()
        return ch

    def _fill_quietly(self) -> None:
        try:
            with self._cond:
                self._fill()
        except Exception:
            pass

    def _release(self, ch: _Child, ok: bool) -> None:
        with self._cond:
            self._busy.discard(ch)
            if ok and ch.alive():
                self._spares.append(ch)
            else:
                ch.kill()
                self.killed += 1
        threading.Thread(target=self._fill_quietly, name="guard-rules-fill", daemon=True).start()

    # ------------------------------------------------------------------ checks
    @staticmethod
    def _payload(items: list, texts: list) -> bytes:
        return (json.dumps({"items": items, "texts": texts}, ensure_ascii=True, separators=(",", ":"))
                + "\n").encode("ascii")

    def call(self, items: list, texts: list, timeout: float) -> int:
        """Blocking (run in a thread): the index of the first matching item, -1 for none.

        `timeout` bounds ONE match on a ready child. Starting the child is bounded by READY_SECONDS and is not
        charged to it."""
        payload = self._payload(items, texts)
        ch = self._take()
        ok = False
        try:
            if not ch.ready.wait(READY_SECONDS):
                raise RuleRunnerError(f"the rule matcher did not start within {READY_SECONDS:.0f} s")
            try:
                ch.proc.stdin.write(payload)
                ch.proc.stdin.flush()
            except (OSError, ValueError) as e:
                raise RuleRunnerError(f"the rule matcher stopped: {e}") from e
            try:
                line = ch.lines.get(timeout=max(0.01, timeout))
            except queue.Empty:
                raise RuleTimeout(f"the rules took longer than {timeout * 1000:.0f} ms") from None
            if line is None:
                raise RuleRunnerError("the rule matcher stopped")
            res = json.loads(line)
            if "error" in res:
                ok = True   # the child is fine; the request was bad
                raise RuleRunnerError(str(res["error"]))
            ok = True
            return int(res.get("hit", -1))
        finally:
            self._release(ch, ok)

    async def match(self, items: list, texts: list, timeout: float) -> int:
        if not items:
            return -1
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._pool, self.call, items, texts, timeout)

    def shutdown(self) -> None:
        with self._cond:
            spares, self._spares = self._spares, []
            busy = list(self._busy)
        for ch in spares + busy:
            ch.kill()


_RUNNER: RuleRunner | None = None
_RUNNER_LOCK = threading.Lock()


def runner(children: int | None = None) -> RuleRunner:
    """The process-wide matcher pool (created on first use). `children` sets its size the first time; later calls
    keep the pool that exists (changing the size needs a gateway restart, like every other guard start-up value)."""
    global _RUNNER
    with _RUNNER_LOCK:
        if _RUNNER is None:
            _RUNNER = RuleRunner(children or CHILDREN)
        return _RUNNER


def shutdown() -> None:
    global _RUNNER
    with _RUNNER_LOCK:
        r, _RUNNER = _RUNNER, None
    if r is not None:
        r.shutdown()
