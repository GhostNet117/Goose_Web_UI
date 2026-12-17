"""One place to update both halves of the stack (spec 046 C).

The page used to show one product. Goose Web runs on a Goose, and an administrator who updates only the web front
end leaves goose.exe behind - which is how a box ends up on the newest Goose Web with an agent two releases old.
This module is a thin façade over the two updaters, so the page and the API have one shape:

    describe(settings)            -> {web: {...}, goose: {...}, products: ["web", "goose"]}
    check(settings, force)        -> both, freshly checked
    status(settings)              -> both states (progress lines included)
    start(settings, product=..., force=...) -> the product's own start()

Nothing here knows how an update is performed: `selfupdate` runs scripts\\upgrade.ps1 (Windows; scripts/upgrade.sh
on Linux, spec 048) and `gooseupdate` runs the box's goose installer (Windows only - on Linux the Goose half is
listed with the reason it cannot update from here). `force` means "do not wait for idle" in both, and both record
that it was forced.
"""
from __future__ import annotations

import os
from typing import Any

from . import gooseupdate, selfupdate

PRODUCTS = ("web", "goose")
IS_WINDOWS = os.name == "nt"
GOOSE_LINUX_REASON = ("Updating the Goose binary from the browser is available on Windows only (spec 046 C runs the "
                      "box's goose installer script). On Linux, install goose with its own installer and point "
                      "goose.binary in config.yaml at it.")


class UpdatesError(RuntimeError):
    """A request the page cannot honour; the message is for the administrator."""


def describe(settings) -> dict:
    """Both products as the page shows them. A product that cannot update itself says why and stays listed."""
    web = selfupdate.describe(settings)
    gcfg = gooseupdate.config(settings)
    cur = gooseupdate._binary_version(str(settings.goose_binary or ""))
    goose = {"supported": bool(gcfg["exists"] and gcfg["programDirWritable"]),
             "script": gcfg["script"], "exists": gcfg["exists"], "programDir": gcfg["programDir"],
             "programDirWritable": gcfg["programDirWritable"],
             "current": cur, "repository": gcfg["repository"],
             "reason": "" if (gcfg["exists"] and gcfg["programDirWritable"]) else
             ((f"The goose installer was not found ({gcfg['script']})." if gcfg["script"] else
               "No goose installer is configured (goose_update.script).") if not gcfg["exists"] else
              f"{gcfg['programDir']} is not writable by the gateway's account (precondition P16).")}
    if not IS_WINDOWS:
        # spec 048: the Goose half (gooseupdate) is the Windows box installer; on Linux it stays listed with why
        goose = {**goose, "supported": False, "reason": GOOSE_LINUX_REASON}
    return {"products": list(PRODUCTS), "web": web, "goose": goose}


def check(settings, force: bool = False) -> dict:
    web = selfupdate.check(settings, force=force)
    goose = gooseupdate.check(settings, force=force)
    goose["current"] = goose.get("current") or gooseupdate._binary_version(str(settings.goose_binary or ""))
    return {"web": web, "goose": goose}


def status(settings) -> dict:
    return {"web": selfupdate.status(settings), "goose": gooseupdate.status(settings)}


def start(settings, *, product: str, by: str, launch=None, force: bool = False, **what: Any) -> dict:
    """Start one product's update. What the product needs comes from its own check, never from the request:
    `tag` + `commit` for Goose Web, `version` for goose."""
    p = str(product or "").strip().lower()
    if p not in PRODUCTS:
        raise UpdatesError("Choose Goose Web or Goose.")
    if p == "web":
        return selfupdate.start(settings, tag=what.get("tag", ""), commit=what.get("commit", ""), by=by,
                                launch=launch, force=force)
    if not IS_WINDOWS:
        raise UpdatesError(GOOSE_LINUX_REASON)
    return gooseupdate.start(settings, version=what.get("version", ""), by=by, launch=launch, force=force)


def report_outcome(settings, db) -> dict:
    """At gateway start: audit whatever finished while the gateway was down (both products, once each)."""
    return {"web": selfupdate.report_outcome(settings, db), "goose": gooseupdate.report_outcome(settings, db)}
