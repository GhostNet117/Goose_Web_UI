r"""Spec 051 hardening: seeded (deterministic) fuzz and property tests for the parsers and rules a hostile reviewer
model, a member's path or a share's server can feed - the reviewer verdict against an independent oracle, network
path canonical forms, one-name rules, final-path spellings, same-share symmetry, and (Windows) the folder-listing
parser on random buffers. Each runs a few thousand cases from fixed seeds, so a failure reproduces exactly."""
import ctypes
import random
import struct
import sys

import pytest

from goose_web import policy as pol
from goose_web import shareio, winshare
from goose_web.modelgw import review_verdict

SEEDS = [1, 7, 42, 2026, 51051]

# ------------------------------------------------------------------------------------------ the reviewer's verdict
PIECES = ["ALLOW", "BLOCK", "allow", "Block", "bLoCk", "ALLOWED", "BLOCKS", "BLOC\u212a", "\u212a", "\u0130", "\u0131",
          "\u017f", "K", "k", "*", "**", "_", "`", "#", ">", '"', "'", "-", " ", "\t", "\u00a0", "\u2003", "\u3000",
          "\n", "\r\n", "\u00e9", "\u0301", "1", ".", ":", "X", "reason", "\u0410LLOW", "\uff21LLOW", "\u200b", ""]
PREFIX = set(" \t*_`#>\"'-")


def _oracle(content: str, finish):
    """What the reviewer's first line says, written without the product's regex: optional markup (whitespace and
    * _ ` # > " ' -), then exactly ALLOW or BLOCK in ASCII letters (any case), then no letter, digit or underscore."""
    if not content or not content.strip():
        return None
    first = content.strip().partition("\n")[0]
    i = 0
    while i < len(first) and (first[i].isspace() or first[i] in PREFIX):
        i += 1
    word, after = first[i:i + 5], first[i + 5:i + 6]
    if not word.isascii() or word.lower() not in ("allow", "block"):
        return None
    if word.lower() == "allow" and after and (after.isalnum() or after == "_"):
        return None                                   # ALLOWED: another word; BLOCKED is a block (loop 2 round 4)
    verdict = word.upper()
    if finish != "stop" and verdict != "BLOCK":       # loop 2 round 2: an ALLOW needs an answer that ended normally
        return None
    return verdict


@pytest.mark.parametrize("seed", SEEDS)
def test_the_verdict_matches_an_independent_oracle(seed):
    rnd = random.Random(seed)
    for _ in range(3000):
        content = "".join(rnd.choice(PIECES) for _ in range(rnd.randint(0, 8)))
        finish = rnd.choice(["stop", None, "length", "tool_calls", "content_filter"])
        got = review_verdict({"choices": [{"message": {"content": content}, "finish_reason": finish}]})
        first = got.split("\n", 1)[0] if got is not None else None
        assert first == _oracle(content, finish), (content, finish, got)
        assert got is None or got.isascii() or first in ("ALLOW", "BLOCK")


@pytest.mark.parametrize("seed", SEEDS)
def test_a_malformed_answer_is_never_a_verdict_and_never_raises(seed):
    rnd = random.Random(seed)
    junk = [None, 0, 1.5, True, "ALLOW", b"ALLOW", ["ALLOW"], {"content": "ALLOW"}, {}, [], {"x": 1}]
    for _ in range(2000):
        answer = rnd.choice([
            rnd.choice(junk),
            {"choices": rnd.choice(junk)},
            {"choices": [rnd.choice(junk)]},
            {"choices": [{"message": rnd.choice(junk), "finish_reason": "stop"}]},
            {"choices": [{"message": {"content": "ALLOW"}}, {"message": {"content": "ALLOW"}}]},
        ])
        got = review_verdict(answer)
        assert got is None or got.split("\n", 1)[0] in ("ALLOW", "BLOCK"), answer


# ------------------------------------------------------------------------------------------ network paths
STARTS = ["\\\\", "//", "\\/", "/\\", "\\\\?\\UNC\\", "//?/UNC/", "\\\\?\\unc\\", "\\\\.\\", "\\\\?\\", "\\??\\UNC\\",
          "\\\\.\\UNC\\", "C:\\", "", "\\"]
SERVERS = ["fs", "FS", "192.0.2.150", "fs.example", "?", ".", "..", "fs.", "", "x y", "\u00e9t\u00e9", "[::1]",
           "fe80--1.ipv6-literal.net", "localhost"]
PARTS = ["share", "Share", "team", "a", "..", ".", "", "b c", "x:y", "con", "\u00e9", "~1", "a.", "x" * 40,
         "\U0001F600", "\x00"]


def _path(rnd) -> str:
    sep = rnd.choice(["\\", "/"])
    parts = [rnd.choice(SERVERS)] + [rnd.choice(PARTS) for _ in range(rnd.randint(0, 5))]
    return rnd.choice(STARTS) + sep.join(parts)


@pytest.mark.skipif(sys.platform != "win32", reason="network locations are Windows paths (Linux mounts the share)")
@pytest.mark.parametrize("seed", SEEDS)
def test_a_network_location_is_canonical_and_never_names_a_device(seed):
    """network_location is lexical by design (a '..' part stays; the checks compare _plain_path, which normalises it
    as Windows does): its answer is a \\\\server\\share form, never a device form, and a second pass keeps it."""
    rnd = random.Random(seed)
    for _ in range(3000):
        raw = _path(rnd)
        canon = pol.network_location(raw)
        if not canon:
            continue
        assert canon.startswith("\\\\") and "/" not in canon and "\x00" not in canon, (raw, canon)
        assert canon[2:3] not in ("?", "\\") and not canon.startswith("\\\\.\\"), (raw, canon)
        parts = canon[2:].split("\\")
        assert len(parts) >= 2 and all(parts) and parts[0] not in ("?", ".", ".."), (raw, canon)
        assert pol.network_location(canon) == canon, (raw, canon)          # canonical: a second pass keeps it
        plain = pol._plain_path(canon)
        assert pol._plain_path(plain) == plain and plain.split("\\")[2] == parts[0].lower(), (raw, canon, plain)


@pytest.mark.skipif(sys.platform != "win32", reason="network locations are Windows paths")
@pytest.mark.parametrize("seed", SEEDS)
def test_same_share_is_symmetric_and_needs_a_network_location(seed):
    rnd = random.Random(seed)
    for _ in range(2000):
        a, b = _path(rnd), _path(rnd)
        assert shareio.same_share(a, b) == shareio.same_share(b, a), (a, b)
        assert shareio.same_share(a, a) == bool(pol.network_location(a)), a


# ------------------------------------------------------------------------------------------ names and final paths
ALPHABET = list("aZ0 ._-~$") + ["\\", "/", ":", "\x00", "\x01", "\x1f", "<", ">", "|", "?", "*", '"', "\u00e9",
                                "\U0001F600", "\ud800", "CON", "nul", "LPT1", "COM\u00b9", "CONIN$", "\u200b"]


@pytest.mark.parametrize("seed", SEEDS)
def test_one_name_rules_hold_for_whatever_was_accepted(seed):
    rnd = random.Random(seed)
    for _ in range(4000):
        name = "".join(rnd.choice(ALPHABET) for _ in range(rnd.randint(0, 6)))
        for new in (False, True):
            try:
                got = winshare.one_part(name, new=new)
            except ValueError:
                continue
            assert got == name and name not in ("", ".", "..")
            assert not any(c in name for c in "\\/:\x00")
            assert len(name.encode("utf-16-le", "surrogatepass")) <= 510
            if new:
                assert name[-1] not in ". " and not any(ord(c) < 32 or c in '<>"|?*' for c in name)
                assert name.split(".", 1)[0].rstrip(" ").upper() not in winshare._DEVICE_NAMES


@pytest.mark.parametrize("seed", SEEDS)
def test_a_final_path_is_only_ever_shortened_by_its_two_known_prefixes(seed):
    rnd = random.Random(seed)
    heads = ["\\\\?\\UNC\\", "\\\\?\\unc\\", "\\\\?\\", "\\\\?\\C:\\", "\\\\?\\c:\\", "\\\\?\\\u0130:\\", "\\\\.\\",
             "C:\\", "\\\\", "", "\\\\?\\GLOBALROOT\\", "\\\\?\\Volume{x}\\"]
    for _ in range(3000):
        raw = rnd.choice(heads) + "".join(rnd.choice(ALPHABET[:12]) for _ in range(rnd.randint(0, 6)))
        out = winshare.plain_final(raw)
        if raw[:8].upper() == "\\\\?\\UNC\\":
            assert out == "\\\\" + raw[8:]
        elif raw[:4] == "\\\\?\\" and len(raw) >= 7 and raw[4].isascii() and raw[4].isalpha() and raw[5:7] == ":\\":
            assert out == raw[4:]
        else:
            assert out == raw


# ------------------------------------------------------------------------------------------ the listing parser
@pytest.mark.skipif(sys.platform != "win32", reason="Windows handles (winshare)")
@pytest.mark.parametrize("seed", SEEDS)
def test_the_listing_parser_never_reads_outside_its_buffer_or_trusts_a_bad_entry(seed, monkeypatch, tmp_path):
    rnd = random.Random(seed)

    def entry(name: bytes, nxt=None, nlen=None) -> bytes:
        n = len(name) if nlen is None else nlen
        return winshare._DIR.pack(0 if nxt is None else nxt, 0, rnd.randint(-2 ** 63, 2 ** 63 - 1), 0, 0, 0,
                                  rnd.randint(0, 2 ** 63 - 1), 0, rnd.getrandbits(32), n, rnd.getrandbits(32), 0,
                                  b"\0" * 24, rnd.getrandbits(64)) + name

    def buffer() -> bytes:
        kind = rnd.random()
        if kind < 0.25:
            return bytes(rnd.getrandbits(8) for _ in range(rnd.randint(0, 600)))
        out, items = b"", rnd.randint(1, 6)
        for i in range(items):
            name = rnd.choice(["a", "\u00e9", "..", ".", "x\\y", "nul\x00", "\U0001F600", "ok"]).encode(
                "utf-16-le", "surrogatepass")
            nlen = rnd.choice([None, None, None, 0, 1, 3, 70000, rnd.getrandbits(32)])
            rec = entry(name, 0, nlen)
            if i < items - 1:
                nxt = rnd.choice([len(rec) + (-len(rec)) % 8, 8, 0, 65530, rnd.getrandbits(32), len(rec)])
                rec = entry(name, nxt, nlen)
                rec += b"\0" * max(0, min(nxt, 2000) - len(rec))
            out += rec
        return out

    with winshare.held(winshare.open_verified(str(tmp_path), expect=lambda fp: True, directory=True)) as h:
        for _ in range(400):
            data = buffer()
            calls = []

            def fake(hh, cls, buf, size, data=data):
                calls.append(cls)
                if len(calls) > 1:
                    return winshare._ERROR_NO_MORE_FILES
                ctypes.memmove(buf, data, min(len(data), size))
                return 0
            monkeypatch.setattr(winshare, "_query", fake)
            try:
                got = winshare.list_dir(h)
            except OSError:
                continue
            for e in got:
                assert e["name"] and e["name"] not in (".", "..") and not any(c in e["name"] for c in "\\/\x00:")
                assert isinstance(e["size"], int) and isinstance(e["mtime_ns"], int)
