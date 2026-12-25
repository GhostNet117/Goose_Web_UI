"""FIX 2026-12-24-rename-utf16-length: on Windows a rename or a move sized the new path in code points instead of UTF-16
units - a path with two characters outside the Basic Multilingual Plane (two emoji) failed with "string too long", and
one only worked because Windows read past the buffer to a NUL. files._hrename now goes through winshare.rename, which
sizes the name in UTF-16 units."""
import os
import sys

import pytest

from goose_web import files
from tests.test_files import crew
from tests.test_team_profiles import client_for, env, sign_in  # noqa: F401  (env: fixture)

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="the Windows rename through a handle")
NAMES = ["one\U0001F600.txt", "two\U0001F600\U0001F601.txt", "\U0001F600" * 20 + ".txt", "end\U0001F600"]


@pytest.mark.parametrize("target", NAMES)
def test_a_held_item_is_renamed_to_exactly_the_name(tmp_path, target):
    src = tmp_path / "src.txt"
    src.write_bytes(b"x")
    fd = files._hopen(src, files._DELETE, follow=False)
    try:
        files._hrename(fd, str(tmp_path / target))
    finally:
        os.close(fd)
    assert os.listdir(tmp_path) == [target]
    assert (tmp_path / target).read_bytes() == b"x"


def test_rename_and_move_with_emoji_through_the_files_api(env):
    s, db, pr, c = env
    dee, tid, tf = crew(env, names=("dee",))
    (tf / "a.txt").write_text("A")
    (tf / "Fotos \U0001F600\U0001F601").mkdir()
    with client_for(c) as tc:
        h = sign_in(tc, c, dee)
        r = tc.post("/api/files/rename", json={"path": str(tf / "a.txt"), "name": "b \U0001F600\U0001F601.txt"},
                    headers=h)
        assert r.status_code == 200, r.text
        assert (tf / "b \U0001F600\U0001F601.txt").read_text() == "A"
        r = tc.post("/api/files/move", json={"paths": [str(tf / "b \U0001F600\U0001F601.txt")],
                                             "to": str(tf / "Fotos \U0001F600\U0001F601")}, headers=h)
        assert r.status_code == 200, r.text
        assert (tf / "Fotos \U0001F600\U0001F601" / "b \U0001F600\U0001F601.txt").read_text() == "A"
