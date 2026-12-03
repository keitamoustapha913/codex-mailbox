"""Retire a verified terminal acceptance DB without changing its bytes."""

import os
import sqlite3
import stat

from deployment_acceptance import Acceptance, AcceptanceError


def archive_terminal(state, directory, cutover, *, manager_lock, worker_exited):
    """Call only with the verified old supervisor identity and its exit check."""
    filename = cutover + ".db"
    if len(cutover) != 32 or any(ch not in "0123456789abcdef" for ch in cutover):
        raise AcceptanceError()
    Acceptance._private(directory, 0o700, stat.S_ISDIR)
    destination = directory / filename
    # Match the guard's acceptance -> manager ordering. The old lock stays in
    # place. No active or nonterminal state may be moved.
    with state.locked(), manager_lock():
        if not worker_exited():
            raise AcceptanceError()
        if os.path.lexists(destination):
            # A prior interruption may have completed the rename. Never replace
            # an archive or archive two different files under one cutover.
            if os.path.lexists(state.path):
                raise AcceptanceError()
            source = destination
        else:
            source = state.path
        Acceptance._private(source, 0o600, stat.S_ISREG)
        if any(os.path.lexists(str(source) + suffix) for suffix in ("-journal", "-wal", "-shm")):
            raise AcceptanceError()
        db = sqlite3.connect(source.absolute().as_uri() + "?mode=ro", uri=True)
        try:
            row = db.execute("SELECT cutover,phase FROM cutover").fetchall()
            if (len(row) != 1 or row[0][0] != cutover
                    or row[0][1] not in {"accepted", "rolled_back", "aborted"}
                    or db.execute("PRAGMA quick_check").fetchall() != [("ok",)]):
                raise AcceptanceError()
        finally:
            db.close()
        if source != destination:
            os.rename(source, destination)
        for folder in (state.path.parent, directory):
            fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    return destination
