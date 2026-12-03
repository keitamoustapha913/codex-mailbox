"""Nonvolatile cutover evidence and retention rules for stopped snapshots."""

import hashlib
import os
import stat


def grant_history(db, now):
    # A refresh retains its family, client, audience, scopes and absolute
    # expiry. Access keys and consumed refresh keys are intentionally volatile.
    query = """SELECT family,client_id,resource,scopes,MAX(expires) FROM {}.credentials
               WHERE kind='refresh' GROUP BY family,client_id,resource,scopes"""
    prior = {tuple(row[:4]): row[4] for row in db.execute(query.format("backup"))}
    current = {tuple(row[:4]): row[4] for row in db.execute(query.format("main"))}
    return (all(prior.get(key) == expires for key, expires in current.items())
            and all(current.get(key) == expires or (key not in current and expires <= now)
                    for key, expires in prior.items()))


def notification_history(db, now, cutoff):
    if (db.execute("SELECT retention_seconds FROM main.notification_settings").fetchone()
            != db.execute("SELECT retention_seconds FROM backup.notification_settings").fetchone()):
        return False
    rules = {
        "notification_deliveries": ("delivery_id",
            "b.state IN ('delivered','failed','expired','disabled') AND b.updated_at < :cutoff"),
        "notification_events": ("event_id",
            "b.event_time < :cutoff AND NOT EXISTS (SELECT 1 FROM main.notification_deliveries d WHERE d.event_id=b.event_id)"),
        "notification_completion_intents": ("task_id",
            "b.processed=1 AND b.created_at < :cutoff"),
        "notification_subscriptions": ("subscription_id",
            "(b.active=0 OR b.expires_at <= :now) AND b.updated_at < :cutoff "
            "AND NOT EXISTS (SELECT 1 FROM main.notification_deliveries d WHERE d.subscription_id=b.subscription_id)"),
    }
    for table, (key, can_prune) in rules.items():
        # An eligible row can disappear, but an existing row may not silently change.
        # Credential rotation does not modify notification subscriptions.
        missing = db.execute(f"""SELECT b.* FROM backup.{table} b
            WHERE EXISTS (SELECT 1 FROM main.{table} m WHERE m.{key}=b.{key})
               OR NOT ({can_prune})
            EXCEPT SELECT * FROM main.{table} LIMIT 1""", {"cutoff": cutoff, "now": now}).fetchone()
        if missing is not None:
            return False
    return db.execute("""SELECT subscription_id FROM main.notification_subscriptions
                         EXCEPT SELECT subscription_id FROM backup.notification_subscriptions LIMIT 1""").fetchone() is None


def recovery_receipts(home):
    """Fingerprint the documented top-level private recovery backup receipts."""
    result = {}
    for folder in home.glob("mailbox-*"):
        receipt = folder / "verified-evidence.json"
        if not os.path.lexists(receipt):
            continue
        parent = folder.lstat()
        if not (stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.getuid()
                and stat.S_IMODE(parent.st_mode) == 0o700):
            raise ValueError("unsafe recovery receipt directory")
        open_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fd = os.open(receipt.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=open_fd)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 1024 * 1024):
                    raise ValueError("unsafe recovery receipt")
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
                after = os.stat(receipt.name, dir_fd=open_fd, follow_symlinks=False)
                keys = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
                if any(getattr(info, key) != getattr(after, key) for key in keys):
                    raise ValueError("unstable recovery receipt")
                result[folder.name] = digest
        finally:
            os.close(open_fd)
    return result
