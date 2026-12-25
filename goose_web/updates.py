"""One place to update both halves of the stack (spec 046 C).

The page used to show one product. Goose Web runs on a Goose, and an administrator who updates only the web front
end leaves goose.exe behind - which is how a box ends up on the newest Goose Web with an agent two releases old.
This module is a thin façade over the two updaters, so the page and the API have one shape:

    describe(settings)            -> {web: {...}, goose: {...}, products: ["web", "goose"]}
    check(settings, force)        -> both, freshly checked
    status(settings)              -> both states (progress lines included)
    start(settings, product=..., force=...) -> the product's own start()

Nothing here knows how an update is performed: `selfupdate` runs scripts\\upgrade.ps1 (Windows; scripts/upgrade.sh
on Linux, spec 048) and `gooseupdate` runs the box's goose installer (Windows) or the Linux Goose updater
(spec 049: the release's linux-gnu tarball, its SHA-256 checked against the release digest, installed by the
root-owned goose-update worker or directly when the gateway account owns the folder). `force` means "do not wait
for idle" in both, and both record that it was forced.
"""
from __future__ import annotations

from typing import Any

from . import gooseupdate, selfupdate

PRODUCTS = ("web", "goose")
IS_WINDOWS = gooseupdate.IS_WINDOWS


class UpdatesError(RuntimeError):
    """A request the page cannot honour; the message is for the administrator."""


def describe(settings) -> dict:
    """Both products as the page shows them. A product that cannot update itself says why and stays listed."""
    web = selfupdate.describe(settings)
    gcfg = gooseupdate.config(settings)
    cur = gooseupdate._binary_version(str(settings.goose_binary or ""))
    supported = bool(gcfg["exists"] and gcfg["programDirWritable"])
    if supported:
        reason = ""
    elif IS_WINDOWS:
        reason = ((f"The goose installer was not found ({gcfg['script']})." if gcfg["script"] else
                   "No Goose installer is set up, so Goose cannot be updated from this page: set goose_update.script in "
                   "config.yaml to the Goose installer (docs/ADMINISTRATION.md, Updates).") if not gcfg["exists"] else
                  f"{gcfg['programDir']} is not writable by Goose Web's account (precondition P16).")
    else:
        # spec 049: Linux - the binary's own folder is root-owned and the root-owned worker (scripts/install.sh)
        # is what may replace it
        if not gcfg["programDir"]:
            reason = ("goose.binary in config.yaml is not an absolute path, so there is no binary file this page "
                      "could replace. Set goose.binary to the full path of the goose binary.")
        elif gcfg.get("worker") and gcfg.get("workerBinary") and gcfg["workerBinary"] != gcfg["target"]:
            reason = (f"The root-owned goose-update worker is pinned to {gcfg['workerBinary']}, but goose.binary is "
                      f"{gcfg['target']}. Run scripts/install.sh again on this host (it rewrites the worker's unit "
                      "for the current goose.binary), or set goose.binary to the pinned path.")
        else:
            reason = (f"{gcfg['programDir']} is not writable by the gateway's account and the root-owned "
                      "goose-update worker is not installed. Run scripts/install.sh on this host (it installs "
                      "/usr/local/lib/goose-web/goose-update-worker.sh and its units), or put goose.binary in "
                      "a folder this account owns.")
    goose = {"supported": supported, "script": gcfg["script"], "exists": gcfg["exists"],
             "programDir": gcfg["programDir"], "programDirWritable": gcfg["programDirWritable"],
             "worker": gcfg.get("worker", False), "current": cur, "repository": gcfg["repository"],
             "reason": reason}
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
    return gooseupdate.start(settings, version=what.get("version", ""), by=by, launch=launch, force=force)


def report_outcome(settings, db) -> dict:
    """At gateway start: audit whatever finished while the gateway was down (both products, once each)."""
    return {"web": selfupdate.report_outcome(settings, db), "goose": gooseupdate.report_outcome(settings, db)}
