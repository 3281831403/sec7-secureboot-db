"""UEFI secure boot signature databases: signature lists, update authority,
revocation lookups and the authenticated update pipeline.

An update walks ``presented -> authorized -> validated -> applied -> sealed`` and
the store handed in by the caller is never modified in place.
"""

from __future__ import annotations

import copy
import re

VARIABLES = ("db", "dbx", "kek", "pk")
KINDS = ("sha1", "sha256", "x509")
STAGES = ("presented", "authorized", "validated", "applied", "sealed")
AUTHORITY = {
    "pk": ("pk",),
    "kek": ("pk",),
    "db": ("kek", "pk"),
    "dbx": ("kek", "pk"),
}
ENTRY_BYTES = {"sha1": 20, "sha256": 32, "x509": None}
MIN_X509 = 32
MAX_X509 = 2048

_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_HEX = re.compile(r"[0-9a-f]+\Z")
_ID = re.compile(r"(sha1|sha256|x509):[0-9a-f]+\Z")


def _whole(value, what):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("%s must be an integer" % what)
    return value


def parse_esl(data):
    """Validate one EFI signature list."""
    if not isinstance(data, dict):
        raise ValueError("signature list must be a mapping")
    owner = data.get("owner")
    if not isinstance(owner, str) or not _GUID.match(owner):
        raise ValueError("owner must be a lowercase GUID")
    kind = data.get("kind")
    if kind not in ENTRY_BYTES:
        raise ValueError("unknown signature kind: %r" % (kind,))
    entries = data.get("entries")
    if not isinstance(entries, (list, tuple)) or not entries:
        raise ValueError("a signature list needs entries")
    clean = []
    seen = set()
    for item in entries:
        if not isinstance(item, str) or not item or not _HEX.match(item) or len(item) % 2:
            raise ValueError("signature entries must be lowercase hex")
        if kind == "x509":
            if not MIN_X509 * 2 <= len(item) <= MAX_X509 * 2:
                raise ValueError("x509 entries must be between 32 and 2048 bytes")
        elif len(item) != ENTRY_BYTES[kind] * 2:
            raise ValueError("%s entries must be %d bytes" % (kind, ENTRY_BYTES[kind]))
        if item in seen:
            raise ValueError("duplicate signature entry")
        seen.add(item)
        clean.append(item)
    return {"owner": owner, "kind": kind, "entries": clean}


def signature_id(entry):
    """Return the stable identity of one signature."""
    if not isinstance(entry, dict):
        raise ValueError("signature must be a mapping")
    kind = entry.get("kind")
    if kind not in ENTRY_BYTES:
        raise ValueError("unknown signature kind: %r" % (kind,))
    value = entry.get("value")
    if not isinstance(value, str) or not value or not _HEX.match(value) or len(value) % 2:
        raise ValueError("signature value must be lowercase hex")
    return "%s:%s" % (kind, value)


def authorize(variable, signer):
    """Check whether ``signer`` may update ``variable``."""
    if variable not in AUTHORITY:
        raise ValueError("unknown secure boot variable: %r" % (variable,))
    if signer not in ("db", "dbx", "kek", "none", "pk"):
        raise ValueError("unknown signing authority: %r" % (signer,))
    if signer not in AUTHORITY[variable]:
        raise ValueError("%s may not update %s" % (signer, variable))
    return True


def is_revoked(entry, dbx_entries):
    """Return whether the signature is present in the revocation list."""
    if not isinstance(dbx_entries, (list, tuple)):
        raise ValueError("revocation list must be a sequence")
    ident = signature_id(entry)
    for item in dbx_entries:
        if not isinstance(item, dict):
            raise ValueError("revocation entries must be mappings")
        if signature_id(item) == ident:
            return True
    return False


def _validate_store(store):
    if not isinstance(store, dict):
        raise ValueError("store must be a mapping")
    for variable in VARIABLES:
        if variable not in store:
            raise ValueError("store is missing %s" % variable)
    if store["pk"] is not None:
        if not isinstance(store["pk"], str) or not _ID.match(store["pk"]):
            raise ValueError("pk must be a signature id")
    for variable in ("db", "dbx", "kek"):
        values = store[variable]
        if not isinstance(values, (list, tuple)):
            raise ValueError("%s must be a sequence" % variable)
        for item in values:
            if not isinstance(item, str) or not _ID.match(item):
                raise ValueError("bad signature id in %s" % variable)
    _whole(store.get("updated_at"), "updated_at")
    return store


def _validate_update(update):
    if not isinstance(update, dict):
        raise ValueError("update must be a mapping")
    if update.get("variable") not in AUTHORITY:
        raise ValueError("unknown secure boot variable")
    if update.get("signer") not in ("db", "dbx", "kek", "none", "pk"):
        raise ValueError("unknown signing authority")
    _whole(update.get("timestamp"), "update timestamp")
    for field in ("add", "remove"):
        values = update.get(field, ())
        if not isinstance(values, (list, tuple)):
            raise ValueError("%s must be a sequence" % field)
        for item in values:
            if field == "add":
                signature_id(item)
            elif not isinstance(item, str) or not _ID.match(item):
                raise ValueError("remove entries must be signature ids")
    return update


def apply_update(store, update):
    """Return a new store with ``update`` applied."""
    _validate_store(store)
    _validate_update(update)
    state = copy.deepcopy(store)
    variable = update["variable"]
    timestamp = update["timestamp"]
    if timestamp < store["updated_at"]:
        raise ValueError("update timestamp went backwards")
    adds = [signature_id(entry) for entry in update.get("add", ())]
    removes = list(update.get("remove", ()))
    if variable == "pk":
        current = state["pk"]
        if removes:
            for ident in removes:
                if ident != current:
                    raise ValueError(
                        "cannot remove an unknown signature: %s" % ident)
        for ident in adds:
            if ident == current:
                raise ValueError("signature is already present: %s" % ident)
        if removes:
            state["pk"] = None
        if adds:
            state["pk"] = adds[-1]
    else:
        if variable == "dbx" and removes:
            raise ValueError("revoked signatures cannot be removed")
        existing = set(state[variable])
        for ident in adds:
            if ident in existing:
                raise ValueError("signature is already present: %s" % ident)
            existing.add(ident)
        for ident in removes:
            if ident not in existing:
                raise ValueError(
                    "cannot remove an unknown signature: %s" % ident)
            existing.discard(ident)
        values = list(state[variable])
        for ident in adds:
            values.append(ident)
        for ident in removes:
            values.remove(ident)
        state[variable] = values
    state["updated_at"] = timestamp
    return state


def open_update(store, update):
    """Open an update session at the presented stage."""
    _validate_store(store)
    _validate_update(update)
    return {
        "stage": "presented",
        "store": copy.deepcopy(store),
        "update": copy.deepcopy(update),
        "authorized": False,
        "store_after": None,
        "sealed": False,
    }


def advance_update(session, stage, payload=None):
    """Return a new update session moved exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live update")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = session["stage"]
    current_index = STAGES.index(current)
    target_index = STAGES.index(stage)
    if target_index <= current_index:
        raise ValueError("update stages only move forward")
    if target_index != current_index + 1:
        raise ValueError("update stages advance one step at a time")
    state = copy.deepcopy(session)
    if stage == "authorized":
        if payload is not None:
            raise ValueError("authorisation takes no payload")
        authorize(state["update"]["variable"], state["update"]["signer"])
        state["authorized"] = True
    elif stage == "validated":
        if payload is not None:
            raise ValueError("validation takes no payload")
        if state["update"]["timestamp"] < state["store"]["updated_at"]:
            raise ValueError("update timestamp went backwards")
        if state["update"]["variable"] == "dbx" and state["update"].get("remove"):
            raise ValueError("revoked signatures cannot be removed")
    elif stage == "applied":
        if payload is not None:
            raise ValueError("application takes no payload")
        state["store_after"] = apply_update(state["store"], state["update"])
    else:
        if payload is not None:
            raise ValueError("sealing takes no payload")
        if state["store_after"] is None:
            raise ValueError("nothing has been applied yet")
        state["sealed"] = True
    state["stage"] = stage
    return state