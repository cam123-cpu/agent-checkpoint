"""The shared fraud network: what one company learns protects every company.

When an approver rejects a ticket and marks it as fraud, the bank account and the sender's
email domain go into a shared list. The next time any company's agent on this same installation
is asked to pay or switch to that account, or acts on a request from that domain, the checkpoint
blocks it. The list is one database file (`network/intel.db`). It is not a hosted exchange
between customers who run their own servers.

Privacy: accounts are stored only as a keyed hash (HMAC-SHA256 with the network key, a
"blind index"), so the shared list can answer "has this account been reported?" without
holding anyone's bank details. Reports record which company reported, but other companies
only ever see a count.

Any company on the installation can report, and what it reports comes from a request it
submitted, so one report must not be able to stop another company's real vendor. A report
therefore only *pauses* unless at least two different companies made it, and an account or
domain that is on file in the company's own vendor master is only ever paused (see
`check_fraud_network`). Reports count for `REPORT_DAYS`, then lapse; `reports()` and
`withdraw()` let an operator review and remove them.

This is the part a single-company tool can't copy, and the main reason the product gets
better as it grows.
"""

from __future__ import annotations

import hashlib
import hmac
import sqlite3
import threading
from datetime import UTC, datetime, timedelta

from .store import norm_account

SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    kind TEXT NOT NULL CHECK (kind IN ('account', 'domain')), value TEXT NOT NULL,
    org_id TEXT NOT NULL, at TEXT NOT NULL, PRIMARY KEY (kind, value, org_id)
);
"""

REPORT_DAYS = 365        # a report older than this no longer counts
BLOCK_AT = 2             # reports from this many different companies block; fewer only pause
LOCK_SECONDS = 2.0


class Intel:
    def __init__(self, path: str, key: bytes):
        if len(key) < 32:
            raise ValueError("intel key must be at least 32 bytes")
        self._key = key
        self._lock = threading.Lock()
        # A locked network database must not stall a payment for long: wait 2 seconds at most, then the check fails
        # and the action is blocked (fail closed).
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=2)
        self.db.executescript(SCHEMA)

    def _read(self, sql: str, params: tuple = ()) -> list[tuple]:
        """One shared connection serves every request thread, and concurrent cursors on it interleave. Reads take
        the lock too, but give up after LOCK_SECONDS: the check then fails and the action is blocked (fail closed)."""
        if not self._lock.acquire(timeout=LOCK_SECONDS):
            raise TimeoutError("the fraud network is busy")
        try:
            return self.db.execute(sql, params).fetchall()
        finally:
            self._lock.release()

    def _blind(self, account: str) -> str:
        return hmac.new(self._key, norm_account(account).encode(), hashlib.sha256).hexdigest()

    def report(self, org_id: str, *, account: str = "", domain: str = "") -> None:
        at = datetime.now(UTC).isoformat()
        with self._lock:
            if account and norm_account(account):
                self.db.execute("INSERT OR IGNORE INTO reports VALUES ('account', ?, ?, ?)",
                                (self._blind(account), org_id, at))
            if domain:
                self.db.execute("INSERT OR IGNORE INTO reports VALUES ('domain', ?, ?, ?)",
                                (domain.lower().strip(), org_id, at))

    @staticmethod
    def _since() -> str:
        return (datetime.now(UTC) - timedelta(days=REPORT_DAYS)).isoformat()

    def account_reports(self, account: str) -> int:
        """How many different companies reported this account (reports that haven't lapsed)."""
        if not norm_account(account):
            return 0
        return self._read("SELECT COUNT(*) FROM reports WHERE kind = 'account' AND value = ? AND at >= ?",
                          (self._blind(account), self._since()))[0][0]

    def domain_reports(self, domain: str) -> int:
        if not domain:
            return 0
        return self._read("SELECT COUNT(*) FROM reports WHERE kind = 'domain' AND value = ? AND at >= ?",
                          (domain.lower().strip(), self._since()))[0][0]

    def reports(self, org_id: str | None = None) -> list[dict]:
        """For review: every report (accounts only as their keyed hash), newest first."""
        sql = "SELECT kind, value, org_id, at FROM reports" + (" WHERE org_id = ?" if org_id else "") + " ORDER BY at DESC"
        return [{"kind": k, "value": v, "org_id": o, "at": a, "lapsed": a < self._since()}
                for k, v, o, a in self._read(sql, (org_id,) if org_id else ())]

    def withdraw(self, org_id: str, *, account: str = "", domain: str = "") -> int:
        """Remove a company's report (a mistake, or the account was cleared). Returns how many were removed."""
        removed = 0
        with self._lock:
            if account and norm_account(account):
                removed += self.db.execute("DELETE FROM reports WHERE kind = 'account' AND value = ? AND org_id = ?",
                                           (self._blind(account), org_id)).rowcount
            if domain:
                removed += self.db.execute("DELETE FROM reports WHERE kind = 'domain' AND value = ? AND org_id = ?",
                                           (domain.lower().strip(), org_id)).rowcount
        return removed
