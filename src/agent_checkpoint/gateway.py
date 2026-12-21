"""The checkpoint: every agent action goes through `submit`, every human decision through `resolve`.

Modes (set per company in policy.json):

- **shadow**: the agent is told GO and its own tools carry on; the checkpoint records what it
  *would* have done. Builds the "here's what I would have stopped" report with no risk to
  the customer.
- **enforce**: the agent gets the real verdict, and money moves only through the checkpoint's
  rail with a signed receipt. PAUSE opens a ticket and notifies approvers. Above the dual-approval
  limit, two different people must approve. Unanswered tickets expire (fail closed). When the
  last approval arrives, the checks run again, so something that changed in the meantime (the
  same invoice paid another way, say) is caught before money moves.

Every step is written to the ledger: the request, the verdict and why, who approved, the receipt.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
import uuid
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta

from .checks import Context, IntelSnapshot, _sender_strings, domain_of, evaluate, intel_snapshot, learned_weights
from .intel import Intel, shared_domain
from .ledger import Ledger
from .models import RANK, ActionRequest, Decision, Finding, Verdict, money
from .notify import Notifier
from .policy import Policy, norm_person
from .rails import Rail
from .receipts import ReceiptError, Signer
from .release import account_tag
from .release import sign as sign_doc
from .store import Payment, Store, StoreBusy, last4, norm_account, norm_invoice


class CheckpointError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


@dataclass
class Org:
    org_id: str
    name: str
    store: Store
    ledger: Ledger
    policy: Policy
    signer: Signer
    rail: Rail
    notifier: Notifier
    intel: Intel | None = None


def utcnow() -> datetime:
    return datetime.now(UTC)


def phone_message(org: Org, req: ActionRequest, findings) -> str:
    v = org.store.vendor(req.vendor_id)
    who = v.name if v else req.vendor_id
    verb = {"pay": f"pay {money(req.amount_cents)} to", "refund": f"refund {money(req.amount_cents)} to",
            "change_bank": f"change the bank account (to {last4(req.bank_account)}) for",
            "edit_record": f"edit invoice {req.invoice_number} for"}[req.action]
    reasons = "; ".join(f.message for f in findings if f.verdict is Verdict.PAUSE)
    return f"{org.name}: agent {req.agent_id} wants to {verb} {who}. {reasons}. Approve?"


# Request ids the checkpoint makes itself: payment-run lines, bank changes made in the app, imported history.
# An agent using one could collide with them and have its payment reported as a payment-run line.
RESERVED_IDS = ("run-", "bank-", "hist-")

_ACCOUNTISH = re.compile(r"\b(?=[A-Za-z0-9 ]*\d{6})[A-Za-z]{0,4}\d[\dA-Za-z ]{7,40}\d\b")


def masked_request(req: dict, crypto) -> dict:
    """What the audit log keeps: account numbers as last 4 + a keyed fingerprint, never in full."""
    d = json.loads(json.dumps(req))
    for k in ("bank_account", "bank_account_on_invoice"):
        if d.get(k):
            d[k] = f"{last4(d[k])} fp:{crypto.fingerprint(norm_account(d[k]))}"
    for e in d.get("evidence", []):
        if e.get("excerpt"):
            e["excerpt"] = _ACCOUNTISH.sub(lambda m: f"[account {last4(m.group(0))}]", e["excerpt"])
    return d


def pilot_measure(summary: dict, limit_pct: float) -> dict:
    """The number that decides a pilot: how much of an ordinary file was held. Over the limit, people stop
    working the queue, and the checks don't fit their books."""
    total = sum(v["count"] for v in summary.values())
    held = summary["pause"]["count"] + summary["block"]["count"]
    pct = round(100 * held / total, 1) if total else 0.0
    return {"lines": total, "not_ready": held, "not_ready_pct": pct, "limit_pct": limit_pct,
            "over_limit": pct > limit_pct}


def _digits(phone: str) -> str:
    return "".join(ch for ch in (phone or "") if ch.isdigit())


def _run_row(row: dict) -> dict:
    return {"line": row["line"], "vendor_id": row["vendor_id"], "vendor_name": row["vendor_name"],
            "invoice_number": row["invoice_number"], "amount_cents": row["amount_cents"],
            "account_in_file": last4(row["bank_account"]) if row.get("bank_account") else ""}


@dataclass
class _Pending:
    """A money movement recorded in the books, waiting to be sent to the rail."""
    req: ActionRequest
    approved_by: list[str]
    now: datetime
    receipt: dict
    payee: str
    po_number: str


def _findings_from(rows) -> tuple[Finding, ...]:
    return tuple(Finding(f["check"], Verdict(f["verdict"]), f["message"], f.get("weight", 0.0)) for f in rows)


class Gateway:
    def __init__(self, org: Org, clock: Callable[[], datetime] = utcnow):
        self.org = org
        self.clock = clock
        self.person_disabled: Callable[[str], bool] = lambda person: False  # set by Registry from web accounts
        self.refresh: Callable[[], None] = lambda: None  # set by Registry: picks up policy.json edited elsewhere
        # Optional: send the ledger head somewhere the operator doesn't control (notify.json publish_head).
        self.head_publisher: Callable[[str, dict], None] | None = None
        self.publish_head_seconds = 3600.0
        self._published: tuple[int, float] = (0, float("-inf"))

    # --- agents -----------------------------------------------------------------------

    def submit(self, raw: dict, *, agent_id: str, actor: str = "agent") -> Decision:
        self.refresh()
        org, start, now = self.org, time.perf_counter(), self.clock()
        try:
            req = ActionRequest.from_dict(raw, agent_id=agent_id, on=now.date())
            if actor == "agent" and req.request_id.lower().startswith(RESERVED_IDS):
                raise ValueError(f"request_id may not start with {', '.join(RESERVED_IDS)} (the checkpoint uses those)")
        except ValueError as exc:
            rid = str(raw.get("request_id", "-"))[:128] if isinstance(raw, dict) else "-"
            org.ledger.append("rejected", rid, {"agent_id": agent_id, "error": str(exc)})
            raise CheckpointError(422, str(exc)) from exc

        notify = pending = None
        intel = self._intel_for(req, now)  # before the lock: a slow network database must not hold the books
        with self._tx():
            previous = org.ledger.find(req.request_id, "decision")
            if previous is not None:
                stored = org.store.get_request(req.request_id)
                if stored is None:  # the decision was logged but its books write was lost: never guess
                    raise CheckpointError(409, "request_id was already used and its record is incomplete; "
                                               "use a new request_id")
                old = ActionRequest.from_stored(stored)
                if old.agent_id != agent_id or old.fingerprint() != req.fingerprint():
                    raise CheckpointError(409, "request_id was already used for a different action")
                return self._replay(previous)

            org.store.note_activity(agent_id, now)
            ctx = Context(
                store=org.store, policy=org.policy, now=now, intel=intel, org_id=org.org_id, actor=actor,
                spent_today_cents=org.store.spent_on(agent_id, req.on),
                recent_actions=org.store.activity_since(agent_id, now - timedelta(minutes=1)) - 1,
                weights=learned_weights(org.store.closed_ticket_findings()),
            )
            verdict, risk, findings = evaluate(req, ctx)
            mode = org.policy.mode
            returned = Verdict.GO if mode == "shadow" else verdict
            d = Decision(req.request_id, verdict, returned, mode, risk, findings)
            if returned is Verdict.PAUSE:
                d.ticket_id, d.status = "T-" + uuid.uuid4().hex[:12], "awaiting_approval"
                needed = 2 if req.amount_cents >= org.policy.dual_approval_cents else 1
                org.store.add_ticket(d.ticket_id, req.to_dict(), self._rows(findings), needed, now,
                                     now + timedelta(hours=org.policy.ticket_hours), self._payee_fp(req))
                notify = (d.ticket_id, phone_message(org, req, findings))
            elif returned is Verdict.BLOCK:
                d.status = "blocked"
            full = req.to_dict()
            org.store.save_request(full)
            done = None
            if returned is Verdict.GO:
                # Shadow tells the agent to go on. A block is still not written into the books: not the
                # vendor's account, not the payment, and not the purchase order it would have used up.
                # Those writes are what a later enforce-mode payment would trust.
                pending, done = self._prepare(req, [], now, apply_books=verdict is not Verdict.BLOCK)
            d.elapsed_ms = (time.perf_counter() - start) * 1000
            # The ledger is written last, so nothing after it in this transaction can fail and leave the
            # ledger saying something the books don't.
            org.ledger.append("decision", req.request_id, {
                **d.to_dict(), "request": masked_request(full, org.store.crypto),
                "request_sha256": hashlib.sha256(json.dumps(full, sort_keys=True).encode()).hexdigest(),
                "findings_full": self._rows(findings)})
            if done:
                org.ledger.append("executed", req.request_id, done)
                d.status = done["status"]
        if pending:
            d.status, d.transfer_id = self._finish(pending)  # outside the lock: the rail may be slow
            if d.status != "executed":
                d.returned = Verdict.BLOCK
        if notify:
            org.notifier.send(*notify, org.policy.approvers)
        self.publish_head()
        return d

    def _approver(self, person: str, what: str) -> str:
        """The one test of who may act as an approver, under the current policy: returns the normalised identity."""
        self.refresh()
        person = norm_person(person)
        if person not in self.org.policy.approvers or self.person_disabled(person):
            raise CheckpointError(403, f"only approvers can {what}")
        return person

    # --- people (web app) -------------------------------------------------------------

    def submit_person(self, raw: dict, person: str) -> Decision:
        """A request made by a signed-in person (for example a bank change after a vendor phoned). Same checks as
        an agent's, except agent limits; it always needs a *different* person to approve (the requester rule)."""
        raw = {**raw, "instructed_by": {"source": "human", "identity": person}}
        return self.submit(raw, agent_id="person:" + person, actor="person")

    # --- payment runs -----------------------------------------------------------------

    def check_run(self, rows: list[dict], person: str, file_sha256: str) -> dict:
        """Check a list of bills about to be paid, without paying or changing anything.

        Every row goes through the same checks as an agent's payment. Rows are checked in order inside a
        transaction that is always rolled back: each row that would be paid is recorded *temporarily*, so a
        later row in the same file is seen as a duplicate or a split, and then nothing is kept.
        """
        self.refresh()
        org, now = self.org, self.clock()
        results = []
        weights = learned_weights(org.store.closed_ticket_findings())
        intel = None
        if org.intel is not None:  # every account the file could pay, read before the lock
            accounts = [r.get("bank_account", "") for r in rows]
            accounts += [v.bank_account for v in (org.store.vendor(r["vendor_id"]) for r in rows) if v]
            intel = IntelSnapshot(org.intel, org.org_id, accounts)
        with org.store.scratch():
            for row in rows:
                raw = {"request_id": f"run-L{row['line']}", "action": "pay", "vendor_id": row["vendor_id"],
                       "amount_cents": row["amount_cents"], "invoice_number": row["invoice_number"],
                       "evidence": [{"kind": "invoice", "ref": f"payment run line {row['line']}"}],
                       "instructed_by": {"source": "human", "identity": person}}
                if row.get("po_number"):
                    raw["po_number"] = row["po_number"]
                if row.get("bank_account"):
                    raw["bank_account_on_invoice"] = row["bank_account"]
                # No currency column: the file is in the company's currency. A column names it per line, and an
                # amount in another currency is never converted: it's held.
                raw["currency"] = row.get("currency") or org.policy.currency
                try:
                    req = ActionRequest.from_dict(raw, agent_id="payment-run", on=now.date())
                except ValueError as exc:
                    results.append({**_run_row(row), "verdict": "block", "risk": 100, "reasons": [str(exc)]})
                    continue
                ctx = Context(org.store, org.policy, now, intel, org.org_id, weights=weights, actor="run")
                verdict, risk, findings = evaluate(req, ctx)
                if row.get("invoice_missing"):
                    findings = list(findings) + [Finding("no_invoice_number", Verdict.PAUSE,
                                                         "No invoice number on this line, so a duplicate can't be "
                                                         "caught. Add it, or check by hand.", 0.4)]
                    if verdict is Verdict.GO:
                        verdict = Verdict.PAUSE
                results.append({**_run_row(row), "verdict": verdict.value, "risk": risk,
                                "reasons": [f.message for f in sorted(findings, key=lambda f: -RANK[f.verdict])]})
                if verdict is not Verdict.BLOCK:
                    vendor = org.store.vendor(req.vendor_id)
                    org.store.record_payment(Payment(req.request_id, "payment-run", req.vendor_id,
                                                     norm_invoice(req.invoice_number), req.amount_cents,
                                                     norm_account(vendor.bank_account if vendor else ""), req.on, "pay",
                                                     "observed"), po_number=req.po_number)
        summary = {v: {"count": sum(r["verdict"] == v for r in results),
                       "amount_cents": sum(r["amount_cents"] for r in results if r["verdict"] == v)}
                   for v in ("go", "pause", "block")}
        order = {"block": 0, "pause": 1, "go": 2}
        shown = sorted(results, key=lambda r: (order[r["verdict"]], -r["risk"], r["line"]))
        pilot = pilot_measure(summary, org.policy.pilot_hold_limit_pct)
        run_id = f"run-{now.strftime('%Y%m%dT%H%M%S')}-{file_sha256[:10]}"
        org.ledger.append("payment_run_checked", run_id, {
            "run_id": run_id, "by": person, "checked_at": now.isoformat(), "file_sha256": file_sha256,
            "rows": len(rows), "summary": summary,
            "not_ready_pct": pilot["not_ready_pct"],
            "lines": [{**{k: r[k] for k in ("line", "vendor_id", "vendor_name", "invoice_number", "amount_cents",
                                            "account_in_file", "verdict", "risk", "reasons")},
                       # The account the line was checked against (keyed fingerprint). A release pays only this.
                       "account_fp": self._vendor_fp(r["vendor_id"])} for r in shown],
        })
        return {"run_id": run_id, "rows": shown, "summary": summary, "pilot": pilot}

    # --- contact details: the phone on file is what bank changes are confirmed against ---

    def request_contact_change(self, vendor_id: str, person: str, *, phone: str | None = None,
                               email_domains: tuple[str, ...] | None = None, note: str = "") -> dict:
        """Ask to change a vendor's phone or email domains. Someone else approves it; nothing changes until then.

        Bank changes are confirmed by calling the number on file and trusted senders come from the domains, so
        one person changing those would undo both controls."""
        self.refresh()
        org, now, person = self.org, self.clock(), norm_person(person)
        if not person or self.person_disabled(person):
            raise CheckpointError(403, "a contact change needs the name of an active person")
        with self._tx():
            v = org.store.vendor(vendor_id)
            if v is None:
                raise CheckpointError(404, "no such vendor")
            phone = v.phone if phone is None else phone.strip()[:40]
            domains = v.email_domains if email_domains is None else tuple(sorted({d.lower() for d in email_domains}))
            if phone == v.phone and set(domains) == set(v.email_domains):
                raise CheckpointError(422, "nothing to change")
            if org.store.contact_changes("open", vendor_id):
                raise CheckpointError(409, "a contact change for this vendor is already waiting for approval")
            if org.store.open_bank_change(vendor_id):
                raise CheckpointError(409, "a bank change for this vendor is waiting. Decide it first, using the "
                                           "number on file now.")
            change_id = "CC-" + uuid.uuid4().hex[:12]
            org.store.add_contact_change(change_id, vendor_id, phone, domains, person, now.isoformat(), note[:300])
            org.ledger.append("contact_change_requested", change_id, {
                "vendor_id": vendor_id, "by": person, "phone_changed": phone != v.phone,
                "domains_before": list(v.email_domains), "domains_after": list(domains), "note": note[:300]})
        return {"change_id": change_id, "status": "open"}

    def decide_contact_change(self, change_id: str, person: str, approve: bool, note: str = "") -> dict:
        org, now = self.org, self.clock()
        person = self._approver(person, "decide contact changes")
        with self._tx():
            c = next((x for x in org.store.contact_changes(None) if x["change_id"] == change_id), None)
            if c is None:
                raise CheckpointError(404, "no such contact change")
            if c["status"] != "open":
                raise CheckpointError(409, f"already {c['status']}")
            if approve and norm_person(c["requested_by"]) == person:
                raise CheckpointError(403, "someone other than the person who asked must approve it")
            if approve and org.store.open_bank_change(c["vendor_id"]):
                raise CheckpointError(409, "a bank change for this vendor is waiting. Decide it first.")
            org.store.decide_contact_change(change_id, "approved" if approve else "rejected", person, now.isoformat())
            if approve:
                v = org.store.vendor(c["vendor_id"])
                org.store.upsert_vendor(replace(v, phone=c["phone"], email_domains=c["email_domains"],
                                                contact_changed_on=now.date()))
            org.ledger.append("contact_change_decided", change_id, {
                "vendor_id": c["vendor_id"], "by": person, "approved": approve, "note": note[:300]})
        return {"change_id": change_id, "status": "approved" if approve else "rejected"}

    # --- in the path: documents a payment system can check -------------------------------

    def release_run(self, run_id: str, person: str) -> dict:
        """Sign which lines of a checked payment file may be released, and where each may go.

        Only lines that were Ready are released. The file is named by its SHA-256, so a changed file has no
        release. A release is issued at most once per run and expires after policy.release_hours.
        """
        now = self.clock()
        person = self._approver(person, "release a payment file")
        # Serialized on the books database, so two requests at once can't both find no release and both issue one.
        with self._tx():
            return self._release_run(run_id, person, now)

    def _vendor_fp(self, vendor_id: str) -> str:
        v = self.org.store.vendor(vendor_id)
        return self.org.store.crypto.fingerprint(norm_account(v.bank_account)) if v and norm_account(v.bank_account) else ""

    def _release_run(self, run_id: str, person: str, now: datetime) -> dict:
        org = self.org
        run = org.ledger.find(run_id, "payment_run_checked")
        if run is None:
            raise CheckpointError(404, "no such payment run")
        if org.ledger.find(run_id, "release_issued"):
            raise CheckpointError(409, "this payment run was already released. Check the file again for a new one.")
        checked_at = datetime.fromisoformat(run["checked_at"])
        if now - checked_at > timedelta(hours=org.policy.release_hours):
            raise CheckpointError(409, f"this check is more than {org.policy.release_hours} hours old. Check the "
                                       "file again: the books may have changed.")
        salt = uuid.uuid4().hex
        release, hold = [], []
        for line in sorted(run["lines"], key=lambda r: r["line"]):
            vendor = org.store.vendor(line["vendor_id"])
            fp = self._vendor_fp(line["vendor_id"])
            # Held: not Ready, no account, or the account on file is no longer the one this file was checked
            # against (a bank change landed in between). That line needs a fresh check.
            if line["verdict"] != "go" or vendor is None or not fp or fp != line.get("account_fp"):
                hold.append(line["line"])
                continue
            release.append({"line": line["line"], "vendor_id": line["vendor_id"], "invoice_number": line["invoice_number"],
                            "amount_cents": line["amount_cents"], "account_tag": account_tag(salt, vendor.bank_account),
                            "account_last4": last4(vendor.bank_account)})
        body = {"release_id": "RL-" + uuid.uuid4().hex, "org_id": org.org_id, "company": org.name, "run_id": run_id,
                "file_sha256": run["file_sha256"], "checked_at": checked_at.isoformat(), "issued_at": now.isoformat(),
                "expires_at": (now + timedelta(hours=org.policy.release_hours)).isoformat(), "issued_by": person,
                "currency": org.policy.currency, "salt": salt, "release": release, "hold": hold,
                "released_cents": sum(r["amount_cents"] for r in release),
                "held_cents": sum(r["amount_cents"] for r in run["lines"] if r["line"] in set(hold))}
        doc = sign_doc(org.signer, "release", body)
        org.ledger.append("release_issued", run_id, {
            "release_id": body["release_id"], "by": person, "file_sha256": body["file_sha256"],
            "released": len(release), "released_cents": body["released_cents"], "held": len(hold),
            "held_cents": body["held_cents"], "doc_sha256": doc["sha256"]})
        return doc

    def allowed_accounts(self, person: str) -> dict:
        """The locked list of where this company pays, signed, for a bank or payment system to check against.

        An account is on the list because it is on file. `confirmed_by_call` is true only after a bank change
        that a second person approved and that recorded the number on file. An import or a new vendor does not
        set that flag. Versions only go up; a partner keeps the newest it has seen.
        """
        now = self.clock()
        person = self._approver(person, "issue the allowed-accounts list")
        with self._tx():
            return self._allowed_accounts(person, now)

    def _allowed_accounts(self, person: str, now: datetime) -> dict:
        org = self.org
        version = len(org.ledger.entries("allowed_accounts_issued")) + 1
        salt = uuid.uuid4().hex
        accounts = [{"vendor_id": v.vendor_id, "vendor_name": v.name, "account_tag": account_tag(salt, v.bank_account),
                     "account_last4": last4(v.bank_account),
                     "confirmed_by_call": v.bank_changed_on is not None}
                    for v in org.store.vendors() if norm_account(v.bank_account)]
        body = {"list_id": f"AL-{org.org_id}-{version}", "org_id": org.org_id, "company": org.name, "version": version,
                "issued_at": now.isoformat(), "issued_by": person,
                "expires_at": (now + timedelta(days=org.policy.allowed_list_days)).isoformat(),
                "salt": salt, "accounts": accounts}
        doc = sign_doc(org.signer, "allowed_accounts", body)
        org.ledger.append("allowed_accounts_issued", body["list_id"], {
            "version": version, "by": person, "accounts": len(accounts), "doc_sha256": doc["sha256"]})
        return doc

    # --- outcomes: what actually happened, for the miss rate -----------------------------

    OUTCOMES = ("fraud", "error", "fine")

    def mark_line(self, run_id: str, line: int, outcome: str, person: str, note: str = "") -> dict:
        """After the fact: was a held line really fraud, a real mistake (duplicate, wrong amount), or fine?"""
        if outcome not in self.OUTCOMES:
            raise CheckpointError(422, "outcome must be fraud, error or fine")
        run = self.org.ledger.find(run_id, "payment_run_checked")
        if run is None:
            raise CheckpointError(404, "no such payment run")
        match = [r for r in run["lines"] if r["line"] == line]
        if not match:
            raise CheckpointError(404, f"line {line} is not in that payment run")
        entry = {"run_id": run_id, "line": line, "verdict": match[0]["verdict"], "outcome": outcome,
                 "amount_cents": match[0]["amount_cents"], "by": person, "note": note[:500]}
        self.org.ledger.append("line_outcome", run_id, entry)
        return entry

    def report_miss(self, person: str, amount_cents: int, vendor_id: str = "", run_id: str = "", line: int = 0,
                    note: str = "") -> dict:
        """Money that was lost or nearly lost and the checkpoint said Ready, or never saw. This is the number an
        insurer asks for first; it only means something if misses are recorded as faithfully as catches."""
        if amount_cents <= 0:
            raise CheckpointError(422, "amount must be positive")
        verdict = ""
        if run_id:
            run = self.org.ledger.find(run_id, "payment_run_checked")
            if run is None:
                raise CheckpointError(404, "no such payment run")
            verdict = next((r["verdict"] for r in run["lines"] if r["line"] == line), "")
        entry = {"by": person, "amount_cents": amount_cents, "vendor_id": vendor_id[:64], "run_id": run_id,
                 "line": line, "verdict_given": verdict or "not checked", "note": note[:500]}
        self.org.ledger.append("miss_reported", run_id or "-", entry)
        return entry

    def status(self, request_id: str, agent_id: str | None = None) -> dict:
        previous = self.org.ledger.find(request_id, "decision")
        if previous is None or (agent_id and previous["request"]["agent_id"] != agent_id):
            raise CheckpointError(404, "no such request")
        return self._replay(previous).to_dict()

    def _replay(self, previous: dict) -> Decision:
        rid = previous["request_id"]
        d = Decision(rid, Verdict(previous["verdict"]), Verdict(previous["returned"]), previous["mode"],
                     previous["risk"], _findings_from(previous["findings_full"]), previous.get("ticket_id"),
                     replayed=True)
        t = self.org.store.ticket_for(rid)
        transfer = self.org.store.transfer_for(rid)
        executed = self.org.ledger.find(rid, "executed")
        run = self.org.store.execution(rid)
        if t:
            d.status = {"open": "awaiting_approval"}.get(t["status"], t["status"])
            if t["status"] == "approved" and executed:
                d.status, d.returned = executed["status"], Verdict.GO
            elif t["status"] == "approved" and run:
                d.status = run["status"]
            elif t["status"] in ("rejected", "expired", "blocked_on_recheck"):
                d.returned = Verdict.BLOCK
        elif executed:
            d.status = executed["status"]
        elif run:
            d.status = run["status"]
        else:
            d.status = "blocked" if d.returned is Verdict.BLOCK else previous.get("status", "")
        if d.returned is Verdict.GO and d.status not in ("executed", "observed"):
            d.returned = Verdict.BLOCK  # GO is only ever reported for something the ledger shows as done
        d.transfer_id = transfer
        return d

    # --- humans -----------------------------------------------------------------------

    def resolve(self, ticket_id: str, approver: str, approve: bool, note: str = "", *,
                callback_verified: bool = False, fraud: bool = False, called_number: str = "") -> dict:
        self.refresh()
        org, now = self.org, self.clock()
        approver = norm_person(approver)
        pending = intel = None
        if approve:  # read the fraud network for the re-check before taking the lock
            before = org.store.ticket(ticket_id)
            if before and before["status"] == "open":
                intel = self._intel_for(ActionRequest.from_stored(before["request"]), now)
        with self._tx():
            t = org.store.ticket(ticket_id)
            if t is None:
                raise CheckpointError(404, "no such ticket")
            if t["status"] != "open":
                raise CheckpointError(409, f"ticket is already {t['status']}")
            req = ActionRequest.from_stored(t["request"])
            if approver not in org.policy.approvers or self.person_disabled(approver):
                raise CheckpointError(403, f"{approver} is not an approver for {org.name}")
            if req.instructed_by and norm_person(req.instructed_by.identity) == approver:
                raise CheckpointError(403, "the person who asked for an action can't approve it")
            added = org.store.vendor_added_by(req.vendor_id) if req.action in ("pay", "refund") else None
            if added and added[0] == approver and (now.date() - added[1]).days <= org.policy.new_vendor_days:
                raise CheckpointError(403, "you added this vendor and its bank account; for its first "
                                           f"{org.policy.new_vendor_days} days another approver must approve payments to it")
            if now > datetime.fromisoformat(t["expires_at"]):
                org.store.update_ticket(ticket_id, status="expired", approvals=t["approvals"])
                org.ledger.append("human_decision", req.request_id, {"ticket_id": ticket_id, "status": "expired"})
                raise CheckpointError(409, "ticket has expired")
            approvals = list(t["approvals"])
            if approve:
                if req.action == "change_bank":
                    vendor = org.store.vendor(req.vendor_id)
                    on_file = _digits(vendor.phone if vendor else "")
                    if not callback_verified:
                        raise CheckpointError(422, "bank changes need callback_verified: confirm by phone with "
                                                   "the number on file first")
                    if not on_file:
                        raise CheckpointError(422, "This vendor has no phone number on file, so the change can't be "
                                                   "confirmed. Add one first (a second person approves it).")
                    if _digits(called_number) != on_file:
                        raise CheckpointError(422, "Enter the number you called. It must be the number on file, not "
                                                   "one from the request.")
                if any(norm_person(a["by"]) == approver for a in approvals):
                    raise CheckpointError(409, "you have already approved this; a second approver is needed")
                approvals.append({"by": approver, "at": now.isoformat(), "note": note[:500],
                                  "callback_verified": callback_verified,
                                  "called_number": _digits(called_number) if req.action == "change_bank" else ""})
                status = "approved" if len(approvals) >= t["needed"] else "open"
            else:
                status = "rejected"
            entry = {"ticket_id": ticket_id, "approver": approver, "approve": approve, "status": status,
                     "note": note[:500], "fraud": fraud, "callback_verified": callback_verified}
            if approve and req.action == "change_bank":
                entry["called_number"] = _digits(called_number)

            if status == "approved":
                # Re-check: anything that changed since the pause and now blocks wins.
                ctx = Context(org.store, org.policy, now, intel or org.intel, org.org_id,
                              org.store.spent_on(req.agent_id, now.date()),
                              actor="person" if req.agent_id.startswith("person:") else "agent")
                verdict, _, findings = evaluate(req, ctx)
                new_blocks = [f for f in findings if f.verdict is Verdict.BLOCK]
                if t.get("payee_fp") and t["payee_fp"] != self._payee_fp(req):
                    new_blocks.append(Finding("payee_changed", Verdict.BLOCK,
                                              f"The account this would be paid to changed after it was paused (now "
                                              f"{last4(self._payee(req)) or 'none'}), so it isn't the one you were "
                                              "shown. Nothing was paid; review it again as a new request.", 1.0))
                seen = {f["check"] for f in t["findings"]}
                new_pauses = [f for f in findings if f.verdict is Verdict.PAUSE and f.check not in seen]
                if new_blocks:
                    status = "blocked_on_recheck"
                    entry.update(status=status, recheck=[f.message for f in new_blocks])
                elif new_pauses:
                    # Something new needs a look (a split the earlier approval couldn't see, a daily cap...).
                    # Approvals so far were given without it, so they're cleared and the ticket stays open.
                    status, approvals = "open", []
                    org.store.set_ticket_findings(ticket_id, t["findings"] + self._rows(new_pauses))
                    entry.update(status="reopened", recheck=[f.message for f in new_pauses])
            org.store.update_ticket(ticket_id, status=status, approvals=approvals,
                                    closed_by=approver if status != "open" else None, note=note[:500], fraud=fraud)
            org.ledger.append("human_decision", req.request_id, entry)
            result = {"ticket_id": ticket_id, "status": status, "approvals": len(approvals), "needed": t["needed"]}
            if status == "approved":
                pending, done = self._prepare(req, [a["by"] for a in approvals], now)
                if done:
                    org.ledger.append("executed", req.request_id, done)
                    result["execution"], result["transfer_id"] = done["status"], None
            if status == "blocked_on_recheck" or entry.get("status") == "reopened":
                result["reasons"] = entry["recheck"]
                result["reopened"] = entry.get("status") == "reopened"
        if fraud and not approve:
            try:
                self._report_fraud(req)
            except sqlite3.Error as exc:  # the rejection stands; the network can be told again later
                org.ledger.append("fraud_report_failed", req.request_id, {"error": type(exc).__name__})
                result["fraud_report"] = "failed"
        if pending:
            result["execution"], result["transfer_id"] = self._finish(pending)
        self.publish_head()
        return result

    def publish_head(self, force: bool = False) -> dict | None:
        """Publish the ledger head if it moved and the interval has passed. Returns what was published."""
        if self.head_publisher is None:
            return None
        head, now = self.org.ledger.head(), time.monotonic()
        seq, last = self._published
        if not force and (head["seq"] == seq or now - last < self.publish_head_seconds):
            return None
        self._published = (head["seq"], now)
        self.head_publisher(self.org.org_id, head)
        return head

    def report_fraud(self, request_id: str, reporter: str) -> None:
        """For blocked actions (no ticket): send what was seen to the shared fraud network."""
        reporter = self._approver(reporter, "report fraud")
        previous = self.org.ledger.find(request_id, "decision")
        if previous is None:
            raise CheckpointError(404, "no such request")
        req = ActionRequest.from_stored(self.org.store.get_request(request_id))
        self._report_fraud(req)
        self.org.ledger.append("fraud_report", request_id, {"by": reporter})

    def _reportable(self, req: ActionRequest) -> tuple[set[str], set[str]]:
        """What a fraud report on this request would list: only what the fraudster supplied."""
        vendor = self.org.store.vendor(req.vendor_id)
        on_file = norm_account(vendor.bank_account) if vendor else ""
        accounts = {a for a in {req.bank_account, req.bank_account_on_invoice} - {""}
                    if norm_account(a) != on_file or req.action == "change_bank"}
        # Only the address each message really came from, never the vendor's or our own domains, and never a
        # free-mail domain: a report must not put a real company (or ourselves, or gmail.com) on the list.
        protected = set(vendor.email_domains if vendor else ()) | set(self.org.policy.internal_domains)
        domains = {d for d in {domain_of(s) for s in _sender_strings(req)} - protected - {""} if not shared_domain(d)}
        return accounts, domains

    def _report_fraud(self, req: ActionRequest) -> None:
        if self.org.intel is None:
            return
        accounts, domains = self._reportable(req)
        for acct in accounts:
            self.org.intel.report(self.org.org_id, account=acct)
        for d in domains:
            self.org.intel.report(self.org.org_id, domain=d)

    def withdraw_report(self, request_id: str, person: str, reason: str = "") -> dict:
        """Take back this company's fraud report for a request (it was the real vendor after all)."""
        person = self._approver(person, "withdraw a fraud report")
        stored = self.org.store.get_request(request_id)
        if stored is None or self.org.intel is None:
            raise CheckpointError(404, "no such request")
        req = ActionRequest.from_stored(stored)
        accounts, domains = self._reportable(req)
        n = self._withdraw(accounts, domains, request_id, person, reason)
        if not n:
            raise CheckpointError(404, "this company has no fraud report for that request")
        return {"request_id": request_id, "withdrawn": n}

    def withdraw_listing(self, *, account: str = "", domain: str = "", by: str = "operator") -> int:
        """The operator (command line) takes back this company's report of one account or domain."""
        if self.org.intel is None:
            return 0
        return self._withdraw({account} - {""}, {domain} - {""}, "-", by, "")

    def _withdraw(self, accounts: set[str], domains: set[str], request_id: str, by: str, reason: str) -> int:
        n = sum(self.org.intel.withdraw(self.org.org_id, account=a) for a in accounts)
        n += sum(self.org.intel.withdraw(self.org.org_id, domain=d) for d in domains)
        if n:
            self.org.ledger.append("fraud_report_withdrawn", request_id, {
                "by": by, "reason": reason[:500], "entries": n, "accounts": sorted(last4(a) for a in accounts),
                "domains": sorted(domains)})
        return n

    def expire(self) -> list[str]:
        now, done = self.clock(), []
        with self._tx():
            for t in self.org.store.tickets("open"):
                if now > datetime.fromisoformat(t["expires_at"]):
                    self.org.store.update_ticket(t["ticket_id"], status="expired", approvals=t["approvals"])
                    self.org.ledger.append("human_decision", t["request_id"],
                                           {"ticket_id": t["ticket_id"], "status": "expired"})
                    done.append(t["ticket_id"])
        return done

    # --- doing it ---------------------------------------------------------------------

    def _payee(self, req: ActionRequest) -> str:
        """Where money for this action would go right now. Payments: the account on file. Refunds: the account
        the original payment used. This is what the approver is shown, and what is paid."""
        if req.action == "pay":
            vendor = self.org.store.vendor(req.vendor_id)
            return vendor.bank_account if vendor else ""
        if req.action == "refund":
            originals = self.org.store.payments_for_invoice(req.vendor_id, norm_invoice(req.invoice_number), "pay")
            return originals[0].bank_account if originals else req.bank_account
        return ""

    def _payee_fp(self, req: ActionRequest) -> str:
        payee = self._payee(req)
        return self.org.store.crypto.fingerprint(norm_account(payee)) if payee else ""

    @staticmethod
    def _rows(findings) -> list[dict]:
        return [{"check": f.check, "verdict": f.verdict.value, "message": f.message, "weight": f.weight}
                for f in findings]

    def _intel_for(self, req: ActionRequest, now: datetime) -> IntelSnapshot | None:
        try:
            return intel_snapshot(req, Context(self.org.store, self.org.policy, now, self.org.intel, self.org.org_id))
        except StoreBusy as exc:
            raise CheckpointError(503, str(exc)) from exc

    @contextmanager
    def _tx(self):
        try:
            with self.org.store.tx():
                yield
        except StoreBusy as exc:
            raise CheckpointError(503, str(exc)) from exc

    def _prepare(self, req: ActionRequest, approved_by: list[str], now: datetime, *,
                 apply_books: bool = True) -> tuple[_Pending | None, dict | None]:
        """Inside the write lock. A money movement in enforce mode is recorded as pending (books and
        `executions`) and returned for `_finish` to send once the lock is released; everything else is
        applied here and returned as the `executed` ledger entry to write."""
        org, store = self.org, self.org.store
        vendor = store.vendor(req.vendor_id)
        shadow = org.policy.mode == "shadow"
        key = norm_invoice(req.invoice_number)
        if req.action in ("pay", "refund"):
            # The account on an invoice is recorded only when shadow mode sees a vendor that isn't on file. For a
            # vendor on file, money goes to the account on file or nowhere.
            payee = self._payee(req) or (req.bank_account_on_invoice if vendor is None else "")
            payment = Payment(req.request_id, req.agent_id, req.vendor_id, key, req.amount_cents, norm_account(payee),
                              req.on, req.action, "observed" if shadow else "rail")
            po = req.po_number if req.action == "pay" else ""
            if not shadow:
                receipt = org.signer.issue(request_id=req.request_id, action=req.action, vendor_id=req.vendor_id,
                                           amount_cents=req.amount_cents, payee_account=payee, invoice_key=key,
                                           approved_by=approved_by, now=now)
                store.record_payment(payment, po_number=po)  # held now: a copy arriving meanwhile is a duplicate
                store.start_execution(req.request_id, receipt["body"]["receipt_id"], now)
                return _Pending(req, approved_by, now, receipt, payee, po), None
            if apply_books:
                store.record_payment(payment, po_number=po)
        elif req.action == "change_bank" and vendor and apply_books:
            store.set_bank(req.vendor_id, req.bank_account, req.on)
        return None, self._done(req, approved_by, "observed" if shadow else "executed", None, apply_books, vendor)

    @staticmethod
    def _done(req: ActionRequest, approved_by: list[str], status: str, transfer_id: str | None, apply_books: bool,
              vendor) -> dict:
        done = {
            "agent_id": req.agent_id, "action": req.action, "on": req.on.isoformat(), "status": status,
            "approved_by": approved_by, "transfer_id": transfer_id, "books_changed": bool(apply_books),
        }
        if req.action == "change_bank":
            done["bank_change_applied"] = bool(vendor and apply_books)
        return done

    def _finish(self, p: _Pending) -> tuple[str, str | None]:
        """Outside the write lock: ask the rail to move the money, then record what happened.

        The rail refusing the receipt means nothing moved: the payment comes out of the books. Any other
        failure (a timeout, a crash) means we don't know: the payment stays in the books, so the same invoice
        can't be paid again, and the request reports `unknown` until a person checks with the bank.
        """
        org, store, rid = self.org, self.org.store, p.req.request_id
        try:
            transfer_id = org.rail.execute(p.receipt, payee_account=p.payee, amount_cents=p.req.amount_cents, now=p.now)
        except ReceiptError as exc:
            with self._tx():
                store.remove_payment(rid, p.po_number)
                store.finish_execution(rid, "failed", str(exc))
                org.ledger.append("execution_failed", rid, {"error": str(exc)})
            return "failed", None
        except Exception as exc:  # outcome unknown: keep it in the books, never report it as done
            with self._tx():
                store.finish_execution(rid, "unknown", type(exc).__name__)
                org.ledger.append("execution_unknown", rid, {
                    "error": type(exc).__name__, "receipt_id": p.receipt["body"]["receipt_id"],
                    "next_step": "check with the bank whether the money moved before paying this invoice again"})
            return "unknown", None
        try:
            with self._tx():
                store.finish_execution(rid, "executed")
                org.ledger.append("executed", rid, self._done(p.req, p.approved_by, "executed", transfer_id, True, None))
        except (CheckpointError, sqlite3.Error):
            # The rail took it but the books couldn't be updated. Still "pending" there, so it can't be paid again.
            return "unknown", transfer_id
        return "executed", transfer_id

    def recover(self, older_than: timedelta = timedelta(minutes=15)) -> list[str]:
        """At start: a payment still `pending` long after it was handed to the rail means the process died in
        between. Nobody knows whether the money moved, so it becomes `unknown`: never sent again, never done."""
        store = self.org.store
        with self._tx():
            stuck = store.pending_executions(self.clock() - older_than)
            for rid, receipt_id in stuck:
                store.finish_execution(rid, "unknown", "stopped before the bank's answer was recorded")
                self.org.ledger.append("execution_unknown", rid, {
                    "error": "stopped before the bank's answer was recorded", "receipt_id": receipt_id,
                    "next_step": "check with the bank whether the money moved before paying this invoice again"})
        return [rid for rid, _ in stuck]
