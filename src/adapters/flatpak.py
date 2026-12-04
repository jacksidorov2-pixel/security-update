"""Embedded libflatpak adapter, executed with the system Python in isolated mode.

Only installed refs from existing signed remotes may be selected. Resolve inside
a real FlatpakTransaction and abort at ready before deploying anything; apply
repeats resolution and compares the *whole* transaction in the ready signal.
No shell, user-supplied paths, new remotes, rebases, or uninstall operations.
"""
import json
import os
import re
import sys

import gi
gi.require_version("Flatpak", "1.0")
from gi.repository import Flatpak, GLib

TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
COMMIT = re.compile(r"[a-f0-9]{64}\Z")
LIMIT = 25_000


def check(ok, message):
    if not ok:
        raise ValueError(message)


def name(remote, ref):
    parts = ref.split("/")
    check(remote and len(remote) <= 120 and TOKEN.fullmatch(remote)
          and len(parts) == 4 and parts[0] in ("app", "runtime")
          and "." in parts[1] and all(TOKEN.fullmatch(p) and len(p) <= 200 for p in parts[1:])
          and len(remote + ":" + ref) <= 300, "invalid origin or full ref")
    return remote + ":" + ref


def commit(v):
    check(v and COMMIT.fullmatch(v), "invalid OSTree commit")
    return v


def installed(installation):
    result = {}
    for ref in installation.list_installed_refs(None):
        full = ref.format_ref()
        key = name(ref.get_origin(), full)
        check(full not in result, "duplicate installed ref")
        result[full] = (key, commit(ref.get_commit()), ref)
    check(len(result) <= LIMIT, "too many installed Flatpak refs")
    return result


def signed(installation, remote):
    r = installation.get_remote_by_name(remote, None)
    check(r.get_gpg_verify() and not r.get_disabled(), "remote not enabled with GPG verification: " + remote)
    return r


def remote_head(installation, remote, ref):
    signed(installation, remote)
    kind, app, arch, branch = ref.split("/")
    kind = Flatpak.RefKind.APP if kind == "app" else Flatpak.RefKind.RUNTIME
    return commit(installation.fetch_remote_ref_sync(remote, kind, app, arch, branch, None).get_commit())


def catalog(installation):
    refs = installed(installation)
    output = {"installed": [{"name": key, "version": version} for key, version, _ in refs.values()],
              "available": [], "updates_ok": False}
    try:
        # Flatpak's own list honours masks and installed-ref update semantics.
        for offered in installation.list_installed_refs_for_update(None):
            full = offered.format_ref()
            key, old, ref = refs[full]
            remote = ref.get_origin()
            r = installation.get_remote_by_name(remote, None)
            if not r.get_gpg_verify() or r.get_disabled():
                continue
            target = remote_head(installation, remote, full)
            if target != old:
                output["available"].append({"name": key, "target": target})
        output["updates_ok"] = True
    except Exception as exc:
        output["available"] = []
        output["detail"] = str(exc)[:300]
    return output


def decode(plan, source, original=False):
    check(isinstance(plan, dict) and set(plan) == {"updates"}, "invalid Flatpak plan")
    rows = plan["updates"]
    check(isinstance(rows, list) and 0 < len(rows) <= LIMIT, "invalid Flatpak plan size")
    found = {}
    for u in rows:
        check(set(u) == {"source", "name", "installed", "target"} and u["source"] == source,
              "wrong Flatpak scope")
        remote, ref = u["name"].split(":", 1)
        check(name(remote, ref) == u["name"] and ref not in found, "invalid or duplicate Flatpak ref")
        commit(u["target"])
        if u["installed"]:
            commit(u["installed"])
        else:
            check(not original and ref.startswith("runtime/"), "new applications not allowed")
        check(u["target"] != u["installed"], "unchanged ref")
        found[ref] = u
    return found


def transaction(installation, source, original, effective):
    old = installed(installation)
    approved = decode(original, source, True)
    expected = None if effective is None else decode(effective, source)
    if expected is not None:
        check(all(expected.get(ref) == u for ref, u in approved.items()), "approved versions changed")
        check(all(ref in approved or ref.startswith("runtime/") for ref in expected), "unapproved app")
    # Require the actual currently offered remote head, not an arbitrary older
    # commit picked by the operator. Recheck under elevation, not just at scan.
    offered = {r.format_ref() for r in installation.list_installed_refs_for_update(None)}
    for ref, u in approved.items():
        check(ref in old and old[ref][:2] == (u["name"], u["installed"]), "installed ref changed: " + ref)
        check(ref in offered, "ref is not offered for update (possibly masked): " + ref)
        check(remote_head(installation, u["name"].split(":", 1)[0], ref) == u["target"], "remote commit changed: " + ref)
    tx = Flatpak.Transaction.new_for_installation(installation, None)
    tx.set_no_interaction(True)
    tx.set_disable_prune(True)
    # No extra dependency installations (e.g. other user's profile) are added.
    # Refuse new remotes, including automatic EOL rebases.
    tx.connect("add-new-remote", lambda *_: False)
    tx.connect("end-of-lifed-with-rebase", lambda *_: False)
    for ref, u in approved.items():
        check(tx.add_update(ref, None, u["target"]), "cannot add update: " + ref)
    state = {"ready": False, "error": None, "rows": None}

    def ready(t):
        try:
            actual = {}
            current = installed(installation)
            for op in t.get_operations():
                ref = op.get_ref()
                remote = op.get_remote()
                action = op.get_operation_type()
                check(action in (Flatpak.TransactionOperationType.UPDATE, Flatpak.TransactionOperationType.INSTALL),
                      "removal, rebase or unsupported operation: " + ref)
                key = name(remote, ref)
                target = commit(op.get_commit())
                signed(installation, remote)
                before = current.get(ref)
                if action == Flatpak.TransactionOperationType.UPDATE:
                    check(before is not None and before[0] == key, "installed origin changed: " + ref)
                else:
                    check(before is None, "unexpected replacement: " + ref)
                version = before[1] if before else ""
                check(version != target, "same-commit operation requires manual review: " + ref)
                check(ref not in actual and (ref in approved or ref.startswith("runtime/")), "unapproved app or duplicate: " + ref)
                # Additional refs must also be the signed remote's current head.
                check(remote_head(installation, remote, ref) == target, "dependency commit changed: " + ref)
                actual[ref] = {"source": source, "name": key, "installed": version, "target": target}
            check(all(actual.get(ref) == u for ref, u in approved.items()), "resolved transaction changed approved refs")
            if expected is not None:
                check(actual == expected, "resolved Flatpak transaction differs from recorded plan")
            state["rows"] = list(actual.values())
            state["ready"] = True
            return effective is not None
        except Exception as exc:
            state["error"] = str(exc)
            return False

    # ready-pre-auth allows read-only planning as an ordinary employee;
    # ready for apply checks the final authenticated transaction.
    tx.connect("ready-pre-auth" if effective is None else "ready", ready)
    try:
        success = tx.run(None)
    except GLib.Error:
        if state["error"]:
            raise ValueError(state["error"])
        if effective is not None or not state["ready"]:
            raise
        success = False
    check(state["ready"], state["error"] or "Flatpak transaction was not resolved")
    if effective is not None:
        check(success, "Flatpak transaction failed")
    else:
        check(not success, "planning unexpectedly finished without abort")
    return {"updates": state["rows"]}


def main():
    mode, source = sys.argv[1:]
    check(source in ("flatpak_user", "flatpak_system"), "invalid scope")
    # Root must never resolve paths in a user's home using the user scope.
    check(source != "flatpak_user" or os.geteuid() != 0, "user scope must run as employee")
    if mode == "apply":
        check((os.geteuid() == 0) == (source == "flatpak_system"), "incorrect installation privileges")
    installation = (Flatpak.Installation.new_user(None) if source == "flatpak_user"
                    else Flatpak.Installation.new_system(None))
    installation.set_no_interaction(True)
    if mode == "catalog":
        result = catalog(installation)
    else:
        check(mode in ("resolve", "apply"), "unknown Flatpak mode")
        raw = sys.stdin.buffer.read(16 * 1024 * 1024 + 1)
        check(len(raw) <= 16 * 1024 * 1024, "plan too large")
        request = json.loads(raw)
        check(set(request) == {"original", "effective"}, "incorrect request")
        check((request["effective"] is None) == (mode == "resolve"), "incorrect mode")
        result = transaction(installation, source, request["original"], request["effective"])
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("Flatpak: " + str(exc), file=sys.stderr)
        sys.exit(1)
