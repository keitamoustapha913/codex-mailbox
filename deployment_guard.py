"""Restartable deployment coordinator. Host actions are supplied by the supervisor.

Action implementations must have bounded timeouts and never leave child commands
running after the supervisor is killed. Recovery must be idempotent and preserve
the current databases. No host action is registered by importing this module.
"""

from contextlib import contextmanager
from typing import ContextManager, Protocol

from deployment_acceptance import Acceptance, AcceptanceError, DEDICATED, ECHO_REQUIRED


class Maintenance(Protocol):
    def ready(self) -> bool:
        """Check exact clean revisions, report/final/delivery fence, owner readiness and quiet gates."""

    def exclusive(self) -> ContextManager:
        """Acquire the existing manager/maintenance lock with a bounded timeout."""

    def quiesce(self) -> bool:
        """Close admission and verify both writers stopped and no work slipped in."""

    def backup(self) -> None:
        """Verify and record all four private consistent backup databases."""

    def install(self) -> None:
        """Fast-forward exact target and start only HTTP/adapter, with admissions fenced."""

    def verify_target(self) -> None:
        """Verify local state, public reachability and four exact links, or raise."""

    def restore(self) -> None:
        """Idempotently restore baseline services or software and verify four links."""


TERMINAL = frozenset({"accepted", "aborted", "rolled_back"})


class Guard:
    def __init__(self, state: Acceptance, maintenance: Maintenance, revision: str,
                 *, wait_until: float, cutover_seconds: int, recovery_seconds: int, echo_required: bool = False,
                 cutover: str | None = None, registry_manifest=None):
        if not (0 < cutover_seconds <= 600 and 0 < recovery_seconds <= 600):
            raise ValueError("Invalid maintenance deadline.")
        self.state = state
        self.maintenance = maintenance
        self.revision = revision
        self.policy = ECHO_REQUIRED if echo_required else DEDICATED
        self.cutover = cutover
        self.registry_manifest = registry_manifest
        self.wait_until = wait_until
        self.cutover_seconds = cutover_seconds
        self.recovery_seconds = recovery_seconds

    @contextmanager
    def _row(self):
        with self.state.transaction() as db:
            row = self.state.row(db)
            if row["revision"] != self.revision or (self.cutover is not None and row["cutover"] != self.cutover):
                raise AcceptanceError()
            yield db, row

    def _registry_matches(self, row):
        try:
            return self.state.registry_manifest(row) == self.registry_manifest
        except AcceptanceError:
            return False

    def _phase(self, phase, deadline=None):
        with self._row() as (db, _):
            db.execute("UPDATE cutover SET phase=?, phase_deadline=? WHERE id=1", (phase, deadline))

    def status(self):
        with self._row() as (_, row):
            return {key: row[key] for key in ("phase", "revision", "cutover", "deadline", "phase_deadline", "wait_deadline")}

    def cancel(self):
        with self.state.locked(), self._row() as (db, row):
            if row["phase"] != "prepared":
                raise AcceptanceError()
            db.execute("UPDATE cutover SET phase='aborted', wait_deadline=COALESCE(wait_deadline, ?) WHERE id=1",
                       (self.wait_until,))

    def _check_deadline(self):
        with self._row() as (_, row):
            if self.state.clock() >= row["phase_deadline"]:
                raise TimeoutError()

    def _restore(self):
        with self._row() as (db, row):
            now = self.state.clock()
            if row["phase"] != "rolling_back":
                db.execute("""UPDATE cutover SET phase='rolling_back', phase_deadline=?,
                           challenge=NULL WHERE id=1""", (now + self.recovery_seconds,))
            elif row["recovery_running"]:
                # Resume a rollback the worker already entered, even if its
                # budget for starting a fresh attempt expired during the crash.
                if row["recovery_restarts"] >= 3:
                    return "operator_recovery_required"
                db.execute("UPDATE cutover SET recovery_restarts=recovery_restarts+1 WHERE id=1")
            elif now >= row["phase_deadline"]:
                return "operator_recovery_required"
            db.execute("UPDATE cutover SET recovery_running=1 WHERE id=1")
        try:
            self.maintenance.restore()
        except Exception:
            # This attempt finished unsuccessfully. The deadline only limits
            # starting another attempt, not completing or verifying this one.
            with self._row() as (db, _):
                db.execute("UPDATE cutover SET recovery_running=0 WHERE id=1")
            return "rolling_back"
        self._phase("rolled_back")
        return "rolled_back"

    def _cutover(self):
        # Record intent before the first host mutation, so an interrupted call
        # can only lead to recovery on the next supervisor invocation.
        self._phase("cutover", self.state.clock() + self.cutover_seconds)
        try:
            with self._row() as (_, row):
                valid_registry = self._registry_matches(row)
            if not valid_registry or not self.maintenance.quiesce():
                return self._restore()
            self._check_deadline()
            self.maintenance.backup()
            self._check_deadline()
            self.maintenance.install()
            self._check_deadline()
            with self._row() as (db, _):
                db.execute("UPDATE cutover SET phase='local_checks' WHERE id=1")
            identity = self.maintenance.verify_target()
            runtime = self.maintenance.acceptance_runtime() if self.policy == ECHO_REQUIRED else None
            if runtime != identity and self.policy == ECHO_REQUIRED:
                raise AcceptanceError()
            self.state.begin(self.revision, policy=self.policy, runtime=runtime)
            return "remote"
        except Exception:
            return self._restore()

    def step(self):
        """One bounded supervisor iteration. Restart with the same private state."""
        with self.state.locked():
            self.state.set_wait_deadline(self.revision, self.wait_until)
            with self._row() as (db, row):
                phase = row["phase"]
                now = self.state.clock()
                if phase in TERMINAL:
                    return phase
                if phase == "remote":
                    receipt = self._registry_matches(row) and self.state.receipt_valid(db, row, self.policy)
                    runtime_valid = (self.policy == DEDICATED
                                     or ("runtime" in row.keys()
                                         and self.state._runtime(row, self.maintenance.acceptance_runtime())))
                    runtime_valid = runtime_valid and self._registry_matches(row)
                    if receipt and runtime_valid:
                        phase = "confirm_local"
                    elif runtime_valid and self.state.window_valid(row, now):
                        return "remote"
                    else:
                        # Serialize expiry against acknowledgement ingestion.
                        db.execute("""UPDATE cutover SET phase='rolling_back', phase_deadline=?,
                                   challenge=NULL WHERE id=1""", (now + self.recovery_seconds,))
                if phase == "prepared" and (now >= self.wait_until or self.state.policy(row) != self.policy
                                            or not self._registry_matches(row)):
                    db.execute("UPDATE cutover SET phase='aborted' WHERE id=1")
                    return "aborted"

            if phase == "prepared" and not self.maintenance.ready():
                return "prepared"

            with self.maintenance.exclusive():
                if phase == "prepared":
                    if self.state.clock() >= self.wait_until:
                        self._phase("aborted")
                        return "aborted"
                    if not self.maintenance.ready():
                        return "prepared"
                    if self.state.clock() >= self.wait_until:
                        self._phase("aborted")
                        return "aborted"
                    return self._cutover()
                if phase == "confirm_local":
                    try:
                        identity = self.maintenance.verify_target()
                    except Exception:
                        return self._restore()
                    with self._row() as (db, row):
                        if (self._registry_matches(row) and self.state.receipt_valid(db, row, self.policy)
                                and (self.policy == DEDICATED
                                     or (self.state._runtime(row, identity)
                                         and identity == self.maintenance.acceptance_runtime()))):
                            db.execute("UPDATE cutover SET phase='accepted', phase_deadline=NULL WHERE id=1")
                            return "accepted"
                    return self._restore()
                return self._restore()
