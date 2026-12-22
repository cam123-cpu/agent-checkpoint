"""The audit log, written in step with the books.

The books (`books.db`) and the tamper-evident log (`ledger.db`) are separate databases, so one commit
can't cover both. Writing to the log in the middle of a books transaction would leave a decision in
the log that the books never got if anything failed before the commit, and the log is what replays
and idempotency read.

So inside a books transaction, log entries go into an `outbox` table in the books database and
commit (or roll back) with everything else. Right after the commit, still holding the books lock,
they are copied to the log in order and removed from the outbox. If the process dies in between,
the next start copies what is left. Each entry has a unique id that the log remembers, so an entry
is never added twice.

If the log can't be written, the entries wait in the outbox, `require_ready` refuses every new action,
and `verify` says so. Opening the company still works, so it can be repaired. `verify` also compares the
books with the log: an entry that vanished between the two (a planted trigger, a deleted outbox row, a
shortened log) leaves something in the books that the log doesn't know.
"""

from __future__ import annotations

import json
import uuid

from .ledger import Ledger, storable
from .store import Store, StoreAltered


class LogUnavailable(Exception):
    """Something already done is still not in the audit log, so nothing more may be done."""


class Journal:
    def __init__(self, ledger: Ledger, store: Store):
        self.ledger, self.store = ledger, store
        self._reconciled: tuple | None = None
        store._on_commit.append(self.flush)
        try:
            self.flush()  # anything a crash left in the outbox
        except Exception:  # noqa: BLE001  the company must still open: verify and require_ready report it
            pass

    def append(self, kind: str, request_id: str, body: dict) -> str:
        if self.store.queues_log:
            self.store.outbox_add(uuid.uuid4().hex, storable(kind), storable(request_id), json.dumps(body, sort_keys=True))
            return ""
        return self.ledger.append(kind, request_id, body)

    def require_ready(self) -> None:
        """Called inside a books transaction before anything new is done: the log must have caught up, and its
        database must be the one this program made."""
        try:
            self.ledger.check_schema()
            self.flush()
        except Exception as exc:
            raise LogUnavailable(f"The audit log can't be written ({type(exc).__name__}), so nothing was done. "
                                 "Run `agent-checkpoint verify` and fix the log first.") from exc

    def verify(self, expected_head: dict | None = None) -> tuple[bool, str]:
        """The whole chain, then: is anything waiting to be written, and do the books and the log agree?"""
        ok, why = self.ledger.verify(expected_head)
        if not ok:
            return ok, why
        problem = self._disagreement()
        return (False, problem) if problem else (True, why)

    def verify_cached(self) -> tuple[bool, str]:
        ok, why = self.ledger.verify_cached()
        if not ok:
            return ok, why
        db, head = self.store.db, self.ledger.head()
        key = (head["hash"], db.total_changes, db.execute("PRAGMA data_version").fetchone()[0])
        if self._reconciled is None or self._reconciled[0] != key:
            self._reconciled = (key, self._disagreement())
        problem = self._reconciled[1]
        return (False, problem) if problem else (True, why)

    def _disagreement(self) -> str:
        try:
            with self.store.tx():  # no other process can be between the books' commit and the log
                try:
                    self.flush()
                except Exception as exc:  # noqa: BLE001
                    return (f"{self.pending()} entries are waiting and can't be written to the log "
                            f"({type(exc).__name__}: {exc})")
                return self._reconcile()
        except StoreAltered as exc:
            return str(exc)

    def _reconcile(self) -> str:
        logged: dict[str, set[str]] = {}
        moved: set[str] = set()
        for kind, rid, body in self.ledger._db.execute("SELECT kind, request_id, body FROM ledger"):
            logged.setdefault(kind, set()).add(rid)
            if kind == "executed":
                b = json.loads(body)
                if b.get("action") in ("pay", "refund") and b.get("books_changed", True):
                    moved.add(rid)

        def ids(sql: str) -> set[str]:
            return {r[0] for r in self.store.q(sql)}

        none: set[str] = set()
        decided = logged.get("decision", none)
        done, failed = logged.get("executed", none), logged.get("execution_failed", none)
        unknown = logged.get("execution_unknown", none)
        in_books = ids("SELECT request_id FROM payments")
        checks = [
            ("requests in the books with no decision in the log", ids("SELECT request_id FROM requests") - decided),
            ("transfers with no result in the log",
             ids("SELECT request_id FROM transfers") - done - unknown
             - ids("SELECT request_id FROM executions WHERE status = 'pending'")),
            ("finished payments with no result in the log",
             (ids("SELECT request_id FROM executions WHERE status = 'executed'") - done)
             | (ids("SELECT request_id FROM executions WHERE status = 'failed'") - failed)
             | (ids("SELECT request_id FROM executions WHERE status = 'unknown'") - unknown)),
            ("decided tickets with no decision by a person in the log",
             ids("SELECT request_id FROM tickets WHERE status != 'open'") - logged.get("human_decision", none)),
            ("releases in the books that are not in the log",
             ids("SELECT run_id FROM releases") - logged.get("release_issued", none)),
            ("payments in the log that are gone from the books", moved - in_books),
        ]
        for what, missing in checks:
            if missing:
                some = ", ".join(sorted(missing)[:5])
                return f"the books and the log disagree: {len(missing)} {what} ({some})"
        return ""

    def flush(self) -> int:
        n = 0
        for uid, kind, request_id, text in self.store.outbox():
            try:
                body = json.loads(text)
            except ValueError:  # damaged in the database: log what is there rather than block everything behind it
                body = None
            if not isinstance(body, dict):
                body = {"unreadable_entry": str(text)[:4000]}
            self.ledger.append(kind, request_id, body, uid=uid)
            self.store.outbox_done(uid)
            n += 1
        return n

    def find(self, request_id: str, kind: str) -> dict | None:
        """Entries already in the log first; then ones this transaction queued and hasn't committed yet."""
        hit = self.ledger.find(request_id, kind)
        if hit is None and self.store.queues_log:
            for _uid, k, rid, body in self.store.outbox():
                if k == kind and rid == request_id:
                    return json.loads(body)
        return hit

    def pending(self) -> int:
        return len(self.store.outbox())

    def __getattr__(self, name):
        return getattr(self.ledger, name)
