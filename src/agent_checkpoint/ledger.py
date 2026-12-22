"""The permanent record: every action, allowed or not, and every human decision about one.

Two protections, and an honest statement of what each does:

1. **The database refuses edits.** SQLite triggers abort any UPDATE or DELETE on the table.
   This stops mistakes and casual tampering through the application.
2. **Every entry is chained to the one before it** (SHA-256 of the previous hash + this entry)
   and signed with a server key (HMAC). Someone who can write the *file* but not read the key
   could drop the triggers and rewrite rows, but then `verify()` fails: changing one entry
   breaks every hash after it, and forging new hashes needs the key.

What that does **not** protect against: someone who can read the key. By default the key is
stored next to the ledger (`orgs/<id>/ledger.key`), so anyone with write access to the data
folder can rewrite history, re-sign every entry, and `verify()` will still pass. Two things
close that gap, and a deployment that relies on the log as evidence should use both:

- keep the key outside the data folder (`CHECKPOINT_LEDGER_KEY_DIR`, see `tenancy.py`);
- publish the latest hash (`head()`) somewhere the operator doesn't control (notify.json
  `publish_head` sends it to the webhook; or the customer's email, their auditor, a
  timestamping service) and check against it with `verify(expected_head)`. That also catches
  deleting the newest entries, which a chain can't catch on its own.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import threading
from datetime import UTC, datetime

GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS ledger (
    seq        INTEGER PRIMARY KEY,
    at         TEXT NOT NULL,
    kind       TEXT NOT NULL,
    request_id TEXT NOT NULL,
    body       TEXT NOT NULL,
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL UNIQUE,
    sig        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ledger_request ON ledger (request_id);
CREATE TRIGGER IF NOT EXISTS ledger_no_update BEFORE UPDATE ON ledger
    BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS ledger_no_delete BEFORE DELETE ON ledger
    BEGIN SELECT RAISE(ABORT, 'ledger is append-only'); END;
-- Which outbox entries are already in the log, so a flush interrupted by a crash never adds one twice.
CREATE TABLE IF NOT EXISTS ledger_uids (uid TEXT PRIMARY KEY, hash TEXT NOT NULL);
"""


def _canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


_SURROGATE = re.compile("[\ud800-\udfff]")


def storable(text: str) -> str:
    """Half a character (a lone surrogate) can't be written as UTF-8. Keep it as visible text, like \\ud800."""
    return _SURROGATE.sub(lambda m: f"\\u{ord(m.group()):04x}", text)


def _storable_body(obj):
    if isinstance(obj, str):
        return storable(obj)
    if isinstance(obj, dict):
        return {storable(str(k)): _storable_body(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_storable_body(v) for v in obj]
    return obj


def _objects(db: sqlite3.Connection) -> dict[tuple[str, str], str]:
    return {(kind, name): " ".join((sql or "").split()) for kind, name, sql in
            db.execute("SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}


def _expected_objects() -> dict[tuple[str, str], str]:
    db = sqlite3.connect(":memory:")
    try:
        db.executescript(SCHEMA)
        return _objects(db)
    finally:
        db.close()


class LedgerError(sqlite3.DatabaseError):
    """An entry could not be written, or the log's own structure was altered."""


class Ledger:
    def __init__(self, path: str, key: bytes):
        if len(key) < 32:
            raise ValueError("ledger key must be at least 32 bytes")
        self._key = key
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=10)
        self._db.executescript(SCHEMA)
        self._schema_seen = -1
        self._verified: tuple[tuple[int, str], tuple[bool, str]] | None = None

    def _hash(self, prev: str, at: str, kind: str, request_id: str, body: str) -> tuple[str, str]:
        material = _canonical([prev, at, kind, request_id, body]).encode()
        digest = hashlib.sha256(material).hexdigest()
        sig = hmac.new(self._key, digest.encode(), hashlib.sha256).hexdigest()
        return digest, sig

    def _unexpected(self) -> str:
        """Anything in the database that this program doesn't create: a planted trigger can drop entries unseen."""
        want = _expected_objects()
        odd = [f"{kind} {name}" for (kind, name), sql in sorted(_objects(self._db).items()) if want.get((kind, name)) != sql]
        return ", ".join(odd)

    def check_schema(self) -> None:
        """Looked at again only when the schema has changed."""
        version = self._db.execute("PRAGMA schema_version").fetchone()[0]
        if version != self._schema_seen:
            odd = self._unexpected()
            if odd:
                raise LedgerError(f"the log's database was altered from outside: unexpected {odd}")
            self._schema_seen = version

    def append(self, kind: str, request_id: str, body: dict, *, uid: str = "") -> str:
        """Add an entry. With `uid` (from the books' outbox), appending the same entry twice adds it once."""
        kind, request_id, body = storable(kind), storable(request_id), _storable_body(body)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self.check_schema()
                if uid:
                    seen = self._db.execute("SELECT hash FROM ledger_uids WHERE uid = ?", (uid,)).fetchone()
                    if seen:
                        self._db.execute("COMMIT")
                        return seen[0]
                row = self._db.execute("SELECT hash FROM ledger ORDER BY seq DESC LIMIT 1").fetchone()
                prev = row[0] if row else GENESIS
                at = datetime.now(UTC).isoformat(timespec="microseconds")
                text = _canonical(body)
                digest, sig = self._hash(prev, at, kind, request_id, text)
                cur = self._db.execute(
                    "INSERT INTO ledger (at, kind, request_id, body, prev_hash, hash, sig) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)", (at, kind, request_id, text, prev, digest, sig))
                if cur.rowcount != 1:
                    raise LedgerError("the entry was not written")
                if uid:
                    self._db.execute("INSERT INTO ledger_uids (uid, hash) VALUES (?, ?)", (uid, digest))
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        return digest

    def entries(self, kind: str | None = None) -> list[dict]:
        sql = "SELECT seq, at, kind, request_id, body, hash FROM ledger"
        rows = self._db.execute(sql + (" WHERE kind = ?" if kind else "") + " ORDER BY seq",
                                (kind,) if kind else ()).fetchall()
        return [{"seq": r[0], "at": r[1], "kind": r[2], "request_id": r[3], "body": json.loads(r[4]),
                 "hash": r[5]} for r in rows]

    def find(self, request_id: str, kind: str) -> dict | None:
        r = self._db.execute("SELECT body FROM ledger WHERE request_id = ? AND kind = ? ORDER BY seq LIMIT 1",
                             (request_id, kind)).fetchone()
        return json.loads(r[0]) if r else None

    def head(self) -> dict:
        r = self._db.execute("SELECT seq, hash FROM ledger ORDER BY seq DESC LIMIT 1").fetchone()
        return {"seq": r[0], "hash": r[1]} if r else {"seq": 0, "hash": GENESIS}

    def verify_cached(self) -> tuple[bool, str]:
        """verify(), recomputed only when the head has moved: for pages that show "chain intact" on every load.
        An edit that leaves the newest entry alone is caught by the next full verify() (CLI, /v1/ledger/verify)."""
        head = self.head()
        key = (head["seq"], head["hash"])
        cached = self._verified
        if cached is not None and cached[0] == key:
            return cached[1]
        result = self.verify()
        self._verified = (key, result)
        return result

    def verify(self, expected_head: dict | None = None) -> tuple[bool, str]:
        """Recompute the whole chain. Returns (ok, explanation)."""
        prev, last_seq = GENESIS, 0
        for seq, at, kind, rid, body, prev_hash, digest, sig in self._db.execute(
                "SELECT seq, at, kind, request_id, body, prev_hash, hash, sig FROM ledger ORDER BY seq"):
            if seq != last_seq + 1:
                return False, f"entry {last_seq + 1} is missing"
            if prev_hash != prev:
                return False, f"entry {seq} does not follow entry {seq - 1}"
            want, want_sig = self._hash(prev, at, kind, rid, body)
            if digest != want:
                return False, f"entry {seq} was altered"
            if not hmac.compare_digest(sig, want_sig):
                return False, f"entry {seq} is not signed by this checkpoint"
            prev, last_seq = digest, seq
        if expected_head and (expected_head["seq"] > last_seq or
                              (expected_head["seq"] == last_seq and expected_head["hash"] != prev)):
            return False, f"ledger ends at entry {last_seq}, but entry {expected_head['seq']} was published"
        if expected_head and expected_head["seq"] < last_seq:
            # The published head must still be in the chain at its position.
            r = self._db.execute("SELECT hash FROM ledger WHERE seq = ?", (expected_head["seq"],)).fetchone()
            if not r or r[0] != expected_head["hash"]:
                return False, f"entry {expected_head['seq']} no longer matches the published hash"
        odd = self._unexpected()
        if odd:
            return False, f"the log's database was altered from outside: unexpected {odd}"
        return True, f"{last_seq} entries, chain intact"
