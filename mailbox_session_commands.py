"""Interactive helpers for linking mailbox sessions to exact Codex threads."""

from argparse import Namespace
import asyncio
from pathlib import Path
from mailbox_store import Mailbox, MailboxError


class SessionCommandError(ValueError):
    """A fixed, safe diagnostic for an expected session-command failure."""


async def discover(args):
    """Use the adapter's App Server discovery after modules finish loading."""
    from codex_adapter import discover as adapter_discover

    return await adapter_discover(args)


async def make_link(args, mailbox, journal, control):
    """Reuse the adapter's validated, per-session link operation."""
    from codex_adapter import make_link as adapter_make_link

    return await adapter_make_link(args, mailbox, journal, control)


def _ask(prompt, input_fn=None):
    return (input_fn or input)(prompt)


def _say(message, output_fn=None):
    (output_fn or print)(message)


def _confirm(prompt, *, yes, input_fn=None):
    if yes:
        return
    answer = _ask(f"{prompt} [y/N] ", input_fn).strip().lower()
    if answer not in {"y", "yes"}:
        raise SessionCommandError("Operation cancelled.")


def _display(value):
    """Escape terminal control characters in names and paths from thread data."""
    text = str(value)
    return "".join(char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
                   for char in text)


def _pick(rows, label, *, input_fn=None, output_fn=None):
    if not rows:
        raise SessionCommandError(f"No {label} are available.")
    for index, row in enumerate(rows, 1):
        if row.get("thread_id"):
            state = "loaded" if row.get("loaded") else "saved"
            detail = (f"{row['thread_id']} | cwd {_display(row.get('cwd', 'unknown'))} | {state}")
        else:
            detail = row.get("session_id", "")
        _say(f"{index}. {_display(row['name'])} ({detail})", output_fn)
    if len(rows) == 1:
        return rows[0]
    answer = _ask(f"Choose {label} by number: ", input_fn).strip()
    if not answer.isdecimal() or not 1 <= int(answer) <= len(rows):
        raise SessionCommandError(f"Choose a number from 1 to {len(rows)}.")
    return rows[int(answer) - 1]


def _match_exact(rows, value, *, id_key, name_key, label):
    if value is None:
        return None
    by_id = [row for row in rows if row.get(id_key) == value]
    if by_id:
        return by_id[0]
    by_name = [row for row in rows if row.get(name_key) == value]
    if len(by_name) > 1:
        raise SessionCommandError(f"More than one {label} has that exact name; use its ID.")
    if not by_name:
        raise SessionCommandError(f"No {label} matches that exact ID or name.")
    return by_name[0]


def _select_thread(rows, value, *, input_fn=None, output_fn=None):
    if value is None:
        return _pick(rows, "Codex threads", input_fn=input_fn, output_fn=output_fn)
    return _match_exact(rows, value, id_key="thread_id", name_key="name", label="Codex thread")


def _select_session(mailbox, value, *, input_fn=None, output_fn=None):
    sessions = mailbox.list_sessions()
    if value is not None:
        return _match_exact(sessions, value, id_key="session_id", name_key="name", label="mailbox session")
    return None


def _resolve_cwd(args, thread):
    value = getattr(args, "cwd", None) or thread.get("cwd")
    if not value:
        raise SessionCommandError("The selected thread has no working directory; provide --cwd.")
    try:
        path = Path(value).resolve(strict=True)
    except (OSError, RuntimeError, TypeError, ValueError):
        raise SessionCommandError("The selected working directory is unavailable; provide a valid --cwd.") from None
    if not path.is_dir():
        raise SessionCommandError("The selected working directory is not a directory.")
    return path


async def link(args, mailbox: Mailbox, journal, control, *, input_fn=None, output_fn=None):
    """Select an exact discovered thread and safely create or reuse a mailbox session."""
    if getattr(args, "yes", False) and not getattr(args, "thread_id", None):
        raise SessionCommandError("Scripting with --yes requires an explicit --thread value.")

    try:
        rows = await discover(args)
    except SessionCommandError:
        raise
    except Exception:
        raise SessionCommandError("Codex thread discovery failed; check the App Server socket and try again.") from None
    include_saved = bool(getattr(args, "include_saved", False))
    available = [row for row in rows if row.get("loaded") or include_saved]
    requested_thread = getattr(args, "thread_id", None)
    if requested_thread and not include_saved and any(
        row.get("thread_id") == requested_thread and not row.get("loaded") for row in rows
    ):
        raise SessionCommandError("This thread is saved but not loaded; pass --include-saved to select it.")
    thread = _select_thread(available, requested_thread,
                            input_fn=input_fn, output_fn=output_fn)
    if not thread.get("loaded") and not include_saved:
        raise SessionCommandError("Saved threads require --include-saved.")
    allow_resume = bool(getattr(args, "allow_resume", False))
    cwd = _resolve_cwd(args, thread)

    session = _select_session(mailbox, getattr(args, "session_id", None))
    requested_name = getattr(args, "name", None)
    if session is not None:
        if requested_name and requested_name != session["name"]:
            raise SessionCommandError("--name must match the selected registered mailbox session.")
        name = session["name"]
    else:
        name = requested_name
        if getattr(args, "session_id", None) is not None:
            # A supplied session selector must resolve to a registered session;
            # never silently create a different one after a typo.
            raise SessionCommandError("Register the mailbox session before linking it.")
        if not name:
            short_id = str(thread["thread_id"]).replace("-", "")[:8]
            default_name = f"{cwd.name or 'Codex session'} {short_id}"
            if getattr(args, "yes", False):
                name = default_name
            else:
                name = _ask(f"Mailbox session name [{_display(default_name)}]: ", input_fn).strip() or default_name
        if not isinstance(name, str):
            raise SessionCommandError("Mailbox session name must be text.")
        name = name.strip()
        if not name or len(name) > 120 or not name.isprintable():
            raise SessionCommandError("Mailbox session name must contain 1 to 120 printable characters.")
        matches = [row for row in mailbox.list_sessions() if row["name"] == name]
        if len(matches) > 1:
            raise SessionCommandError("More than one mailbox session has that exact name; use --session with its ID.")
        session = matches[0] if matches else None

    if session is not None and journal.get_link(session["session_id"]) is not None:
        raise SessionCommandError("This mailbox session already has a Codex link; unlink it first.")
    resume_notice = " This grants permission to resume and open the saved thread." if allow_resume else ""
    _confirm(f"Link mailbox session '{_display(name)}' to Codex thread "
             f"'{_display(thread.get('name') or thread['thread_id'])}'?{resume_notice}",
             yes=bool(getattr(args, "yes", False)), input_fn=input_fn)
    socket = getattr(args, "socket", None)
    if socket is None:
        raise SessionCommandError("A Codex App Server socket is required.")

    newly_registered = session is None
    if newly_registered:
        # Reuse a registered exact-name match; otherwise create only after all
        # local selection and confirmation steps have succeeded.
        created = mailbox.register(name)
        session = {**created, "session_id": created["session_id"]}
    make_args = Namespace(
        session_id=session["session_id"],
        thread_id=thread["thread_id"],
        socket=socket,
        cwd=cwd,
        allow_resume=allow_resume,
    )
    try:
        return await make_link(make_args, mailbox, journal, control)
    except (Exception, asyncio.CancelledError, KeyboardInterrupt) as error:
        if newly_registered:
            try:
                mailbox.unregister(session["session_id"])
            except Exception as rollback_error:
                raise SessionCommandError(
                    "Link creation failed and its new mailbox registration could not be disabled. "
                    "Unregister this session before retrying."
                ) from rollback_error
        if isinstance(error, (asyncio.CancelledError, KeyboardInterrupt)):
            raise
        raise SessionCommandError(
            "Codex link verification failed; check the socket, thread UUID, working directory, and resume setting."
        ) from None


def _select_link(journal, mailbox, value, *, input_fn=None, output_fn=None):
    links = journal.links()
    if value is not None:
        sessions = mailbox.list_sessions()
        names = {entry["session_id"]: entry["name"] for entry in sessions}
        candidates = [dict(session_id=item.session_id, name=names.get(item.session_id, item.name))
                      for item in links]
        return _match_exact(candidates, value, id_key="session_id", name_key="name", label="linked session")
    candidates = [dict(session_id=item.session_id, name=item.name) for item in links]
    return _pick(candidates, "linked sessions", input_fn=input_fn, output_fn=output_fn)


def unlink(args, mailbox: Mailbox, journal, control, *, input_fn=None, output_fn=None):
    """Stop mailbox exposure and remove an idle link, preserving task history."""
    selector = getattr(args, "session_id", None)
    if getattr(args, "yes", False) and selector is None:
        raise SessionCommandError("Scripting unlink requires an explicit --session ID or exact name with --yes.")
    selected = _select_link(journal, mailbox, selector, input_fn=input_fn, output_fn=output_fn)
    session_id = selected["session_id"]
    _confirm(f"Unregister mailbox session '{_display(selected['name'])}' and unlink its Codex thread?",
             yes=bool(getattr(args, "yes", False)), input_fn=input_fn)

    with control.session_lock(session_id):
        binding = journal.get_link(session_id)
        if binding is None:
            raise SessionCommandError("The Codex link was already removed.")
        if mailbox.adapter_active(session_id) is not None:
            raise SessionCommandError("The link has unfinished work. Complete or resolve it before unlinking.")
        previous = journal.unfinished(session_id)
        if previous is not None:
            saved = mailbox.adapter_task(session_id, previous["task_id"])
            if saved and saved["status"] in {"completed", "failed", "interrupted"}:
                journal.update(previous["task_id"], state=saved["status"], recovery_state=None)
            else:
                raise SessionCommandError("The link has unfinished work. Complete or resolve it before unlinking.")
        try:
            mailbox.unregister_if_idle(session_id)
        except MailboxError:
            raise SessionCommandError(
                "Mailbox tasks are unfinished or the session is unavailable; resolve them before retrying unlink."
            ) from None
        try:
            journal.unlink(session_id)
        except Exception:
            raise SessionCommandError(
                "Mailbox submissions are stopped, but the Codex link remains. Retry unlink for this inactive session."
            ) from None
    return {"unlinked": session_id}
