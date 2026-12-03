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
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from .checks import Context, IntelSnapshot, _sender_strings, domain_of, evaluate, intel_snapshot, learned_weights
from .intel import Intel
from .ledger import Ledger
from .models import RANK, ActionRequest, Decision, Finding, Verdict, money
from .notify import Notifier
from .policy import Policy, norm_person
from .rails import Rail
from .receipts import ReceiptError, Signer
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
            intel = IntelSnapshot(org.intel, accounts)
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
                try:
                    req = ActionRequest.from_dict(raw, agent_id="payment-run", on=now.date())
                except ValueError as exc:
                    results.append({**_run_row(row), "verdict": "block", "risk": 100, "reasons": [str(exc)]})
                    continue
                ctx = Context(org.store, org.policy, now, intel, org.org_id, weights=weights, actor="run")
                verdict, risk, findings = evaluate(req, ctx)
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
        org.ledger.append("payment_run_checked", "-", {
            "by": person, "file_sha256": file_sha256, "rows": len(rows), "summary": summary,
            "lines": [{k: r[k] for k in ("line", "vendor_id", "vendor_name", "invoice_number", "amount_cents",
                                         "account_in_file", "verdict", "risk", "reasons")} for r in shown],
        })
        return {"rows": shown, "summary": summary}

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
                callback_verified: bool = False, fraud: bool = False) -> dict:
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
                if req.action == "change_bank" and not callback_verified:
                    raise CheckpointError(422, "bank changes need callback_verified: confirm by phone with "
                                               "the number on file first")
                if any(norm_person(a["by"]) == approver for a in approvals):
                    raise CheckpointError(409, "you have already approved this; a second approver is needed")
                approvals.append({"by": approver, "at": now.isoformat(), "note": note[:500],
                                  "callback_verified": callback_verified})
                status = "approved" if len(approvals) >= t["needed"] else "open"
            else:
                status = "rejected"
            entry = {"ticket_id": ticket_id, "approver": approver, "approve": approve, "status": status,
                     "note": note[:500], "fraud": fraud, "callback_verified": callback_verified}

            if status == "approved":
                # Re-check: anything that changed since the pause and now blocks wins.
                ctx = Context(org.store, org.policy, now, intel or org.intel, org.org_id,
                              org.store.spent_on(req.agent_id, now.date()),
                              actor="person" if req.agent_id.startswith("person:") else "agent")
                verdict, _, findings = evaluate(req, ctx)
                new_blocks = [f for f in findings if f.verdict is Verdict.BLOCK]
                if t.get("payee_fp") and t["payee_fp"] != self._payee_fp(req):
                    vendor = org.store.vendor(req.vendor_id)
                    new_blocks.append(Finding("payee_changed", Verdict.BLOCK,
                                              f"The bank account for {vendor.name if vendor else req.vendor_id} changed "
                                              f"after this was paused (now {last4(vendor.bank_account) if vendor else '?'}). "
                                              "Nothing was paid; review it again as a new request.", 1.0))
                if new_blocks:
                    status = "blocked_on_recheck"
                    entry.update(status=status, recheck=[f.message for f in new_blocks])
            org.store.update_ticket(ticket_id, status=status, approvals=approvals,
                                    closed_by=approver if status != "open" else None, note=note[:500], fraud=fraud)
            org.ledger.append("human_decision", req.request_id, entry)
            result = {"ticket_id": ticket_id, "status": status, "approvals": len(approvals), "needed": t["needed"]}
            if status == "approved":
                pending, done = self._prepare(req, [a["by"] for a in approvals], now)
                if done:
                    org.ledger.append("executed", req.request_id, done)
                    result["execution"], result["transfer_id"] = done["status"], None
            if status == "blocked_on_recheck":
                result["reasons"] = entry["recheck"]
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
        self.refresh()
        if norm_person(reporter) not in self.org.policy.approvers or self.person_disabled(norm_person(reporter)):
            raise CheckpointError(403, "only approvers can report fraud")
        previous = self.org.ledger.find(request_id, "decision")
        if previous is None:
            raise CheckpointError(404, "no such request")
        req = ActionRequest.from_stored(self.org.store.get_request(request_id))
        self._report_fraud(req)
        self.org.ledger.append("fraud_report", request_id, {"by": reporter})

    def _report_fraud(self, req: ActionRequest) -> None:
        if self.org.intel is None:
            return
        vendor = self.org.store.vendor(req.vendor_id)
        on_file = norm_account(vendor.bank_account) if vendor else ""
        # Only what the fraudster supplied: never the vendor's real account or real domain.
        accounts = {req.bank_account, req.bank_account_on_invoice} - {""}
        for acct in accounts:
            if norm_account(acct) != on_file or req.action == "change_bank":
                self.org.intel.report(self.org.org_id, account=acct)
        # Only the address each message really came from, and never the vendor's or our own domains: a report
        # must not put a real company (or ourselves) on everyone's block list.
        protected = set(vendor.email_domains if vendor else ()) | set(self.org.policy.internal_domains)
        for d in {domain_of(s) for s in _sender_strings(req)} - protected - {""}:
            self.org.intel.report(self.org.org_id, domain=d)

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

    def _payee_fp(self, req: ActionRequest) -> str:
        """Fingerprint of where a payment would go right now: what the approver is shown."""
        if req.action != "pay":
            return ""
        vendor = self.org.store.vendor(req.vendor_id)
        return self.org.store.crypto.fingerprint(norm_account(vendor.bank_account)) if vendor else ""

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
            if req.action == "pay":
                payee = vendor.bank_account if vendor else req.bank_account_on_invoice
            else:
                originals = store.payments_for_invoice(req.vendor_id, key, "pay")
                payee = originals[0].bank_account if originals else req.bank_account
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
        with self._tx():
            store.finish_execution(rid, "executed")
            org.ledger.append("executed", rid, self._done(p.req, p.approved_by, "executed", transfer_id, True, None))
        return "executed", transfer_id
