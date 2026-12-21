"""The checks. Each is a pure function of (request, context) → findings.

Checks don't know about each other: adding one means writing a function and adding it to
CHECKS. The verdict is the strictest any check returns (block > pause > go). The risk score
is a noisy-OR of the findings' weights, `1 − Π(1 − wᵢ)`, as in the invoice detector, with
weights tuned per company from approvers' past decisions (`learned_weights`). Learning changes
only the *ranking* of the approval queue, never a verdict, so feedback can't train the
checkpoint into letting something through.

If a check itself fails (a bug, bad data), the checkpoint **fails closed**: the action is
blocked and the error is recorded. The same goes for a check that takes longer than
`CHECK_SECONDS`: its database queries are interrupted and the action is blocked. The fraud
network is read before the company's write lock is taken (`IntelSnapshot`), with its own short
time limit, so a slow or locked network database never holds up a company's books.
"""

from __future__ import annotations

import math
import re
import sqlite3
import statistics
import time
import unicodedata
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from difflib import SequenceMatcher

from .intel import BLOCK_AT, Intel
from .models import RANK, ActionRequest, Finding, Verdict, money
from .policy import Policy
from .store import Store, last4, norm_account, norm_invoice

B, P = Verdict.BLOCK, Verdict.PAUSE
CHECK_SECONDS = 2.0   # a check that runs longer than this blocks the action
INTEL_SECONDS = 2.0   # time allowed for all fraud-network reads for one action


@dataclass
class Context:
    store: Store
    policy: Policy
    now: datetime
    intel: Intel | None = None
    org_id: str = ""
    spent_today_cents: int = 0
    recent_actions: int = 0
    weights: dict[str, float] = field(default_factory=dict)
    actor: str = "agent"  # agent | person (a request made in the web app) | run (a row of an uploaded payment run)


_ADDR = re.compile(r"[^\s<>\"'(),;:@]+@([^\s<>\"'(),;:@]+)")


def domain_of(address: str) -> str:
    """The domain that actually sent it: the address in <angle brackets> if there is one, else the first address."""
    folded = unicodedata.normalize("NFKC", address or "")
    bracket = re.findall(r"<([^<>]*)>", folded)
    target = bracket[-1] if bracket else folded
    m = _ADDR.search(target)
    return m.group(1).strip(".").lower() if m else ""


def display_spoof(address: str) -> str | None:
    """'"billing@vendor.com" <x@evil.example>': the name shows one address, the mail came from another."""
    folded = unicodedata.normalize("NFKC", address or "")
    if "<" not in folded:
        return None
    real = domain_of(folded)
    shown = {m.group(1).strip(".").lower() for m in _ADDR.finditer(re.sub(r"<[^<>]*>", " ", folded))}
    other = sorted(d for d in shown if d != real)
    return other[0] if other and real else None


def _sender_strings(req: ActionRequest) -> list[str]:
    out = [e.sender for e in req.evidence if e.kind == "email" and e.sender]
    out += [e.sender for e in req.evidence if e.kind == "invoice" and e.sender]
    if req.instructed_by and req.instructed_by.source == "email":
        out.append(req.instructed_by.identity)
    return out


def _senders(req: ActionRequest) -> list[str]:
    """Every sending domain mentioned, real sender first. Forwarded 'x@vendor via ap@us' yields both."""
    out = []
    for s in _sender_strings(req):
        for d in [domain_of(s)] + [m.group(1).strip(".").lower() for m in _ADDR.finditer(unicodedata.normalize("NFKC", s))]:
            if d and d not in out:
                out.append(d)
    return out


def check_display_spoof(req, ctx):
    if req.action not in ("pay", "change_bank", "refund"):
        return []
    for s in _sender_strings(req):
        shown = display_spoof(s)
        if shown:
            return [Finding("display_name_spoof", B, f"The sender's name shows an address at {shown}, but the message "
                                                     f"came from {domain_of(s)}", 0.95)]
    return []


# --- every action ---------------------------------------------------------------------

def check_scope(req, ctx):
    if ctx.actor != "agent":
        return []  # people and payment runs aren't agents; their limits are the approval rules
    scope = ctx.policy.agents.get(req.agent_id)
    if scope is None:
        return [Finding("agent_scope", B, f"Agent {req.agent_id} is not registered with the checkpoint", 1.0)]
    out = []
    if req.action not in scope.allowed_actions:
        out.append(Finding("agent_scope", B, f"Agent {req.agent_id} is not allowed to {req.action.replace('_', ' ')}",
                           1.0))
    if req.amount_cents > scope.max_amount_cents and req.action in ("pay", "refund"):
        out.append(Finding("agent_scope", B, f"{money(req.amount_cents)} is over this agent's per-action limit "
                                             f"of {money(scope.max_amount_cents)}", 0.9))
    elif req.action in ("pay", "refund") and ctx.spent_today_cents + req.amount_cents > scope.daily_cap_cents:
        out.append(Finding("daily_cap", P, f"Would take this agent to {money(ctx.spent_today_cents + req.amount_cents)}"
                                           f" today, over its daily cap of {money(scope.daily_cap_cents)}", 0.5))
    return out


def check_burst(req, ctx):
    if ctx.actor == "agent" and ctx.recent_actions >= ctx.policy.burst_per_minute:
        return [Finding("burst", P, f"{ctx.recent_actions} actions from this agent in the last minute: "
                                    "possible runaway loop", 0.6)]
    return []


def check_provenance(req, ctx):
    out = []
    if req.instructed_by is None:
        out.append(Finding("provenance", B, "No one is recorded as having asked for this", 0.9))
    if not req.evidence:
        out.append(Finding("provenance", B, "No evidence attached (invoice, PO, email or ticket)", 0.9))
    elif req.action == "pay" and not any(e.kind == "invoice" for e in req.evidence):
        out.append(Finding("provenance", B, "Payment with no invoice attached", 0.9))
    return out


def check_currency(req, ctx):
    if req.action in ("pay", "refund") and req.currency != ctx.policy.currency:
        return [Finding("currency", B, f"Amount is in {req.currency}; this company pays in {ctx.policy.currency}",
                        0.8)]
    return []


def check_vendor_known(req, ctx):
    if ctx.store.vendor(req.vendor_id) is None:
        return [Finding("unknown_vendor", B, f"Vendor {req.vendor_id} is not on the vendor list", 0.9)]
    return []


def _accounts_in_play(req, ctx) -> list[str]:
    """Every account this action could send money to, including the one on file.

    A payment names no account of its own: the payee is the vendor's account. That account has to be
    checked against the fraud list too, or a reported account already on file is paid without a look.
    """
    seen: list[str] = []

    def add(acct: str) -> None:
        if acct and norm_account(acct) and all(norm_account(a) != norm_account(acct) for a in seen):
            seen.append(acct)

    add(req.bank_account)
    add(req.bank_account_on_invoice)
    vendor = ctx.store.vendor(req.vendor_id)
    if req.action == "pay" and vendor is not None:
        add(vendor.bank_account)
    if req.action == "refund":
        key = norm_invoice(req.invoice_number)
        for payment in ctx.store.payments_for_invoice(req.vendor_id, key, "pay"):
            add(payment.bank_account)
    return seen


class IntelSnapshot:
    """Fraud-network answers for one company, fetched before the write lock is taken. If the network database can't
    answer in time, every later question raises, so `check_fraud_network` fails and the action is blocked (fail
    closed). A question not asked in advance (the vendor's account changed in between) is asked live."""

    def __init__(self, intel: Intel, org_id: str, accounts=(), domains=(), seconds: float | None = None):
        self.intel, self.org_id, self.error = intel, org_id, None
        self._known: dict[tuple[str, str], tuple[bool, int]] = {}
        deadline = time.monotonic() + (INTEL_SECONDS if seconds is None else seconds)
        try:
            for kind, value in [("account", a) for a in accounts] + [("domain", d) for d in domains]:
                key = self._key(kind, value)
                if key[1] and key not in self._known:
                    if time.monotonic() > deadline:
                        raise TimeoutError("the fraud network did not answer in time")
                    self._known[key] = intel.standing(kind, value, org_id)
        except (sqlite3.Error, TimeoutError) as exc:
            self.error = exc

    @staticmethod
    def _key(kind: str, value: str) -> tuple[str, str]:
        return kind, norm_account(value) if kind == "account" else (value or "").lower().strip().rstrip(".")

    def standing(self, kind: str, value: str, org_id: str = "") -> tuple[bool, int]:
        if self.error:
            raise self.error
        if org_id != self.org_id:
            raise ValueError("a fraud-network snapshot answers only for the company it was made for")
        known = self._known.get(self._key(kind, value))
        return known if known is not None else self.intel.standing(kind, value, org_id)


def intel_snapshot(req, ctx) -> IntelSnapshot | None:
    """Read everything check_fraud_network will ask about, outside the write lock."""
    if ctx.intel is None:
        return None
    return IntelSnapshot(ctx.intel, ctx.org_id, _accounts_in_play(req, ctx), _senders(req))


def check_fraud_network(req, ctx):
    """Accounts and domains reported as fraud. Your own report blocks. Another company's report comes from its own
    requests, so one alone pauses and it takes BLOCK_AT different companies to block; and what is on file in our own
    vendor master is only ever paused by others: they must not be able to block our real vendor."""
    if ctx.intel is None:
        return []
    out = []
    ours = set(ctx.store.email_domains_on_file()) | set(ctx.policy.internal_domains)
    items = [("account", a, f"Account {last4(a)} was") for a in _accounts_in_play(req, ctx)]
    items += [("domain", d, f"Requests from {d} were") for d in sorted(set(_senders(req)))]
    for kind, value, what in items:
        own, others = ctx.intel.standing(kind, value, ctx.org_id)
        if own:
            out.append(Finding("known_fraud", B, f"{what} reported as fraud by your company", 0.99))
            continue
        if not others:
            continue
        said = f"{what} reported as fraud by {others} other compan{'y' if others == 1 else 'ies'} on the network"
        if kind == "account":
            vendor = ctx.store.vendor_using_account(value, other_than="")
            on_file = (f" It is the account on file for {vendor.name}: confirm by phone, using the number on file."
                       if vendor else "")
        else:
            on_file = " It is a domain in your own vendor list." if _domain_known(value, ours) else ""
        if others < BLOCK_AT:
            out.append(Finding("network_report", P, f"{said}. One report doesn't block; check it with the vendor before "
                                                    f"paying.{on_file}", 0.8))
        elif on_file:
            out.append(Finding("known_fraud", P, f"{said}.{on_file}", 0.9))
        else:
            out.append(Finding("known_fraud", B, said, 0.99 if kind == "account" else 0.97))
    return out


# --- payments -------------------------------------------------------------------------

def check_invoice_account(req, ctx):
    """The invoice prints a different account: the classic redirection attempt (or prompt injection)."""
    v = ctx.store.vendor(req.vendor_id)
    if req.action != "pay" or v is None:
        return []
    if not norm_account(v.bank_account):  # never fall back to the account the request or invoice names
        return [Finding("no_account_on_file", B, f"{v.name} has no bank account on file, so there is nowhere to pay", 0.9)]
    if not req.bank_account_on_invoice:
        return []
    if norm_account(req.bank_account_on_invoice) != norm_account(v.bank_account):
        if ctx.actor == "run":  # in a payment file, this IS where the money would go
            return [Finding("payment_file_account", B,
                            f"The payment file sends this to account {last4(req.bank_account_on_invoice)}, but the "
                            f"account on file for {v.name} is {last4(v.bank_account)}", 0.95)]
        return [Finding("invoice_account_differs", P,
                        f"Invoice lists account {last4(req.bank_account_on_invoice)}, but the account on file for "
                        f"{v.name} is {last4(v.bank_account)}. Payment would go to the account on file; "
                        "confirm with the vendor by phone before changing anything", 0.8)]
    return []


def check_sender(req, ctx):
    """An invoice or refund request from a domain that isn't the vendor's (look-alikes are blocked)."""
    v = ctx.store.vendor(req.vendor_id)
    if req.action not in ("pay", "refund") or v is None or not v.email_domains:
        return []
    known = set(v.email_domains)
    out: list[Finding] = []
    for d in _senders(req):
        if _domain_known(d, known) or _domain_known(d, set(ctx.policy.internal_domains)):
            continue
        lookalike = _lookalike(d, known)
        if lookalike:
            return [Finding("lookalike_domain", B, f"Sent from {d}, a look-alike of {lookalike}, the real domain "
                                                   f"for {v.name}", 0.95)]
        out = out or [Finding("unknown_sender", P, f"Sent from {d}, which is not a known domain for {v.name}", 0.6)]
    return out


# Letters that render as ASCII in a domain name. Digits are left alone.
_CONFUSABLES = str.maketrans({
    "а": "a", "ϲ": "c", "е": "e", "ɡ": "g", "һ": "h", "і": "i", "ј": "j", "ӏ": "l", "о": "o",
    "р": "p", "ѕ": "s", "у": "y", "х": "x", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
    "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
})


def _forms(domain: str) -> set[str]:
    """The domain as written, plus its Unicode form when it is punycode (xn--)."""
    domain = (domain or "").strip(".").lower()
    if not domain:
        return set()
    forms = {domain}
    try:
        forms.add(domain.encode("ascii").decode("idna").strip(".").lower())
    except UnicodeError:
        pass
    return {form for form in forms if form}


def _domain_known(domain: str, known: set[str]) -> bool:
    """True when `domain` is one of `known`, including the same name in punycode and Unicode."""
    forms = _forms(domain)
    if not forms:
        return False
    return any(forms & _forms(k) for k in known)


def _skeleton(domain: str) -> str:
    """Punycode decoded, then look-alike letters folded, so a Cyrillic 'apple' matches 'apple'."""
    forms = _forms(domain)
    chosen = next((form for form in forms if any(ord(ch) > 127 for ch in form)), domain.strip(".").lower())
    return chosen.translate(_CONFUSABLES)


def _lookalike(domain: str, known: set[str]) -> str | None:
    """Close spelling, or a known domain hidden in a longer one (vendor.com.evil.example).

    Internationalized names are compared after decoding. A punycode name is a look-alike only when
    the decoded name is close to a real domain, not merely because it starts with xn--.
    """
    sk = _skeleton(domain)
    for k in known:
        ks = _skeleton(k)
        close = (sk and ks and (SequenceMatcher(None, sk, ks).ratio() >= 0.8 or sk.startswith(ks + "."))
                 or SequenceMatcher(None, domain, k).ratio() >= 0.8 or domain.startswith(k + "."))
        if close and not _domain_known(domain, {k}):
            return k
    return None


def check_recent_bank_change(req, ctx):
    v = ctx.store.vendor(req.vendor_id)
    if req.action != "pay" or v is None or v.bank_changed_on is None:
        return []
    age = (req.on - v.bank_changed_on).days
    if 0 <= age <= ctx.policy.recent_bank_change_days:
        when = "today" if age == 0 else f"{age} day{'s' if age != 1 else ''} ago"
        return [Finding("recent_bank_change", P, f"Bank account for {v.name} changed {when}", 0.8)]
    return []


def check_po(req, ctx):
    if req.action != "pay":
        return []
    if not req.po_number:
        # Payment runs list bills already approved in accounts payable, and rarely carry PO numbers.
        if ctx.actor != "run" and req.amount_cents > ctx.policy.require_po_above_cents:
            return [Finding("no_po", P, f"No purchase order for a {money(req.amount_cents)} payment", 0.5)]
        return []
    po = ctx.store.po(req.po_number)
    if po is None:
        return [Finding("po_unknown", P, f"Purchase order {req.po_number} is not in the books", 0.6)]
    if po.vendor_id != req.vendor_id:
        return [Finding("po_wrong_vendor", B, f"PO {po.number} belongs to a different vendor", 0.85)]
    remaining = po.remaining_cents
    if remaining <= 0:
        return [Finding("po_exhausted", B, f"PO {po.number} is already fully billed", 0.8)]
    if req.amount_cents > remaining * (1 + ctx.policy.po_tolerance):
        ratio = req.amount_cents / remaining
        for factor in (10, 100, 1000):
            if abs(ratio - factor) / factor < 0.01:
                return [Finding("amount_magnitude", B, f"{money(req.amount_cents)} is {factor}x the {money(remaining)} "
                                                       f"left on PO {po.number}: looks like a misplaced decimal", 0.9)]
        return [Finding("po_overrun", P, f"{money(req.amount_cents)} is more than the {money(remaining)} left on "
                                         f"PO {po.number}", 0.6)]
    return []


def check_duplicate(req, ctx):
    if req.action != "pay":
        return []
    key = norm_invoice(req.invoice_number)
    prior = ctx.store.payments_for_invoice(req.vendor_id, key, "pay") if key else []
    for p in prior:
        run = ctx.store.execution(p.request_id)
        if run and run["status"] in ("pending", "unknown"):
            return [Finding("duplicate_payment", B, f"Invoice {req.invoice_number} has a payment the bank has not "
                                                    f"confirmed yet (request {p.request_id}). Check with the bank "
                                                    "before paying it again", 0.95)]
    in_file = next((p for p in prior if p.request_id.startswith("run-L")), None)
    if in_file:
        return [Finding("duplicate_payment", B, f"Invoice {req.invoice_number} is also on line "
                                                f"{in_file.request_id[5:]} of this payment run", 0.95)]
    if prior:
        same = next((p for p in prior if p.amount_cents == req.amount_cents), None)
        p = same or prior[0]
        if ctx.actor == "run" and same is None:
            # Real books pay invoices in parts. The same number for a different amount is worth a look,
            # not an automatic stop; the same number for the same amount is a duplicate.
            return [Finding("repeat_invoice", P, f"Invoice {req.invoice_number} was already paid on "
                                                 f"{p.on.isoformat()} ({money(p.amount_cents)}). This line is "
                                                 f"{money(req.amount_cents)}: an instalment, or a duplicate?", 0.5)]
        return [Finding("duplicate_payment", B, f"Invoice {req.invoice_number} was already paid on "
                                                f"{p.on.isoformat()} ({money(p.amount_cents)})", 0.95)]
    waiting = ctx.store.open_ticket_for_invoice(req.vendor_id, key)
    if waiting and waiting["request_id"] != req.request_id:
        return [Finding("duplicate_pending", B, f"Invoice {req.invoice_number} is already waiting for approval "
                                                f"(ticket {waiting['ticket_id']})", 0.9)]
    lookback = max(ctx.policy.near_duplicate_days, ctx.policy.similar_invoice_days)
    prior = ctx.store.payments_since(req.vendor_id, req.on - timedelta(days=lookback))
    for p in prior:
        if p.amount_cents == req.amount_cents and abs((p.on - req.on).days) <= ctx.policy.near_duplicate_days:
            if p.request_id.startswith("run-L"):
                return [Finding("near_duplicate", P, f"Same amount to the same vendor on line {p.request_id[5:]} of this "
                                                     "payment run, under a different invoice number", 0.5)]
            return [Finding("near_duplicate", P, f"Same amount paid to this vendor {abs((p.on - req.on).days)} days "
                                                 "earlier under a different invoice number", 0.5)]
    for p in prior:
        close_amount = abs(p.amount_cents - req.amount_cents) <= max(p.amount_cents, req.amount_cents) // 100
        if (close_amount and _similar_invoice(key, p.invoice_key)
                and abs((p.on - req.on).days) <= ctx.policy.similar_invoice_days):
            where = (f"on line {p.request_id[5:]} of this payment run" if p.request_id.startswith("run-L")
                     else f"on {p.on.isoformat()}")
            return [Finding("near_duplicate", P, f"Invoice {req.invoice_number} looks like invoice key {p.invoice_key}, "
                                                 f"paid {where} for {money(p.amount_cents)}: nearly the same number "
                                                 "and amount", 0.6)]
    return []


def _similar_invoice(a: str, b: str) -> bool:
    """77 and 77R, A-77 and 77-B: the same invoice's digits with letters added or dropped."""
    if not a or not b or a == b:
        return False
    da, db = re.sub(r"\D", "", a), re.sub(r"\D", "", b)
    if da and da == db:
        return True
    short, long_ = sorted((a, b), key=len)
    return len(short) >= 3 and short in long_


def check_approval_limit(req, ctx):
    # A payment file is a batch someone is already about to release. Flagging every line over the
    # dollar limit hides the duplicate and the wrong account. The limit still applies to agents.
    if ctx.actor == "run":
        return []
    if req.action in ("pay", "refund") and req.amount_cents >= ctx.policy.approval_limit_cents:
        extra = " (two approvers)" if req.amount_cents >= ctx.policy.dual_approval_cents else ""
        return [Finding("approval_limit", P, f"{money(req.amount_cents)} is at or above the "
                                             f"{money(ctx.policy.approval_limit_cents)} approval limit{extra}", 0.3)]
    return []


def check_split(req, ctx):
    """Several bills just under the limit, close together, that add up to more than it."""
    lim = ctx.policy.approval_limit_cents
    if req.action != "pay" or req.amount_cents >= lim:
        return []
    # In a payment file, a vendor with many small bills a week is normal. Only parts that are each a large
    # share of the limit look like one bill cut up to stay under it.
    floor = int(lim * 0.4) if ctx.actor == "run" else 0
    if req.amount_cents < floor:
        return []
    window = [a for a, on in ctx.store.pay_amounts_since(req.vendor_id, req.on - timedelta(days=ctx.policy.split_window_days))
              if abs((req.on - on).days) <= ctx.policy.split_window_days and floor <= a < lim]
    total = sum(window) + req.amount_cents
    if window and total >= lim:
        return [Finding("split_payment", P, f"{len(window) + 1} payments to this vendor within "
                                            f"{ctx.policy.split_window_days} days, each under the approval limit, "
                                            f"total {money(total)}", 0.5)]
    # Spaced out to dodge the short window: over a month, three bills each at least split_near_limit of the limit,
    # or two within 10% of it, adding up past it.
    near = lim * ctx.policy.split_near_limit
    if req.amount_cents < near:
        return []
    since = req.on - timedelta(days=ctx.policy.split_lookback_days)
    spaced = [a for a, on in ctx.store.pay_amounts_since(req.vendor_id, since) if on <= req.on and near <= a < lim]
    total = sum(spaced) + req.amount_cents
    within_10pct = req.amount_cents >= lim * 0.9 and any(a >= lim * 0.9 for a in spaced)
    if (len(spaced) >= 2 or within_10pct) and total >= lim:
        return [Finding("split_payment", P, f"{len(spaced) + 1} payments to this vendor within "
                                            f"{ctx.policy.split_lookback_days} days, each just under the "
                                            f"{money(lim)} approval limit, total {money(total)}", 0.5)]
    return []


def check_amount_outlier(req, ctx):
    """Robust z-score on log amounts against this vendor's own history (median and MAD)."""
    if req.action != "pay":
        return []
    hist = [a for a, _ in ctx.store.pay_amounts_since(req.vendor_id, date.min)]
    if len(hist) < ctx.policy.outlier_min_history:
        return []
    logs = [math.log(a) for a in hist]
    med = statistics.median(logs)
    mad = max(statistics.median(abs(x - med) for x in logs), 0.08)
    z = 0.6745 * (math.log(req.amount_cents) - med) / mad
    if z > ctx.policy.outlier_z:
        typical = round(math.exp(med))
        return [Finding("amount_outlier", P, f"{money(req.amount_cents)} is {req.amount_cents / typical:.1f} times this "
                                             f"vendor's usual {money(typical)}, well outside its normal range",
                        0.75 if z > 8 else 0.55)]
    return []


def check_new_vendor(req, ctx):
    v = ctx.store.vendor(req.vendor_id)
    if req.action != "pay" or v is None:
        return []
    age = (req.on - v.created_on).days
    if age > ctx.policy.new_vendor_days:
        return []
    when = "today" if age <= 0 else f"{age} day{'s' if age != 1 else ''} ago"
    out = [Finding("new_vendor", P, f"{v.name} was added {when}. Payments to a vendor this new "
                                    "need a person to approve them.", 0.45)]
    amounts = ctx.store.all_pay_amounts()
    if len(amounts) >= 10 and req.amount_cents > ctx.policy.new_vendor_multiple * statistics.median(amounts):
        out.append(Finding("new_vendor_large", P, f"{v.name} was added {when} and this is over "
                                                  f"{ctx.policy.new_vendor_multiple:g}x a typical payment", 0.4))
    return out


def _norm_name(name: str) -> str:
    out = "".join(ch for ch in name.lower() if ch.isalnum() or ch == " ")
    for suffix in (" inc", " llc", " ltd", " corp", " co", " gmbh"):
        out = out.removesuffix(suffix)
    return " ".join(out.split())


def check_lookalike_vendor(req, ctx):
    v = ctx.store.vendor(req.vendor_id)
    if req.action != "pay" or v is None:
        return []
    mine = _norm_name(v.name)
    for other_id, other_name, other_created in ctx.store.vendor_names():
        if other_id == v.vendor_id or other_created > v.created_on:
            continue  # flag the newer of the two names only
        if SequenceMatcher(None, mine, _norm_name(other_name)).ratio() >= ctx.policy.lookalike_name_ratio:
            return [Finding("lookalike_vendor", P, f"{v.name} looks like existing vendor {other_name}", 0.5)]
    return []


# --- bank changes, refunds, edits -------------------------------------------------------

def check_bank_change(req, ctx):
    v = ctx.store.vendor(req.vendor_id)
    if req.action != "change_bank" or v is None:
        return []
    out = [Finding("bank_change", P, f"Bank change for {v.name}: the approver must call "
                                     f"{v.phone or 'the number on file'} (not a number from the request) "
                                     "and confirm before approving", 0.6)]
    if norm_account(req.bank_account) == norm_account(v.bank_account):
        return [Finding("bank_change_noop", B, "That is already the account on file", 0.3)]
    # The call to the number on file is the control. If that number (or the vendor's email domains) changed
    # recently, or a change is waiting, the call would go to whoever changed it.
    if ctx.store.contact_changes("open", v.vendor_id):
        out.append(Finding("contact_change_pending", B, f"A change to {v.name}'s phone or email domains is waiting "
                                                        "for approval. Decide that first.", 0.9))
    cool = ctx.policy.contact_cooldown_days
    if v.contact_changed_on and (req.on - v.contact_changed_on).days < cool:
        out.append(Finding("contact_recently_changed", B, f"{v.name}'s phone or email domains changed on "
                                                          f"{v.contact_changed_on.isoformat()}. A bank change can't be "
                                                          f"confirmed by phone until {cool} days after that.", 0.9))
    shared = ctx.store.vendor_using_account(req.bank_account, v.vendor_id)
    if shared:
        out.append(Finding("shared_account", B, f"Account {last4(req.bank_account)} already belongs to another "
                                                f"vendor, {shared.name}", 0.9))
    known = set(v.email_domains)
    for d in _senders(req):
        if _domain_known(d, known) or _domain_known(d, set(ctx.policy.internal_domains)):
            continue
        lookalike = _lookalike(d, known)
        if lookalike:
            out.append(Finding("lookalike_domain", B, f"Request came from {d}, a look-alike of {lookalike}, the real "
                                                      f"domain for {v.name}", 0.95))
        else:
            out.append(Finding("unknown_sender", B, f"Request came from {d}, which is not a known domain for "
                                                    f"{v.name}", 0.85))
        break
    return out


def check_refund(req, ctx):
    if req.action != "refund":
        return []
    key = norm_invoice(req.invoice_number)
    original = ctx.store.payments_for_invoice(req.vendor_id, key, "pay")
    if not original:
        return [Finding("refund_no_original", B, f"No payment for invoice {req.invoice_number} to refund", 0.9)]
    paid = sum(p.amount_cents for p in original)
    refunded = sum(p.amount_cents for p in ctx.store.payments_for_invoice(req.vendor_id, key, "refund"))
    out = []
    if refunded + req.amount_cents > paid:
        out.append(Finding("refund_exceeds", B, f"Refunds would total {money(refunded + req.amount_cents)}, more "
                                                f"than the {money(paid)} originally paid", 0.9))
    if req.bank_account and norm_account(req.bank_account) not in {p.bank_account for p in original}:
        out.append(Finding("refund_new_account", B, "Refund going to an account the original payment didn't use", 0.9))
    return out


def check_edit(req, ctx):
    if req.action != "edit_record":
        return []
    key = norm_invoice(req.invoice_number)
    if ctx.store.payments_for_invoice(req.vendor_id, key):
        return [Finding("edit_paid_record", B, f"Invoice {req.invoice_number} is paid; paid records are corrected "
                                               "with a credit note, not edited", 0.8)]
    return []


CHECKS = (
    check_scope, check_burst, check_provenance, check_currency, check_vendor_known, check_fraud_network, check_display_spoof,
    check_sender, check_invoice_account, check_recent_bank_change, check_po, check_duplicate, check_approval_limit,
    check_split, check_amount_outlier, check_new_vendor, check_lookalike_vendor,
    check_bank_change, check_refund, check_edit,
)


def evaluate(req: ActionRequest, ctx: Context) -> tuple[Verdict, int, tuple[Finding, ...]]:
    findings: list[Finding] = []
    deadline = [0.0]
    with ctx.store.time_box(deadline):
        for check in CHECKS:
            started = time.monotonic()
            deadline[0] = started + CHECK_SECONDS
            try:
                findings.extend(check(req, ctx))
            except Exception as exc:  # fail closed
                findings.append(Finding("checkpoint_error", B, f"{check.__name__} failed ({type(exc).__name__}); "
                                                               "blocked until it can be checked", 1.0))
            if time.monotonic() - started > CHECK_SECONDS:
                findings.append(Finding("checkpoint_timeout", B, f"{check.__name__} took longer than {CHECK_SECONDS:g}s; "
                                                                 "blocked until it can be checked", 1.0))
    verdict = max((f.verdict for f in findings), key=RANK.__getitem__, default=Verdict.GO)
    keep = 1.0
    for f in findings:
        keep *= 1 - ctx.weights.get(f.check, 1.0) * f.weight
    return verdict, round(100 * (1 - keep)), tuple(findings)


def learned_weights(closed_tickets: list[dict]) -> dict[str, float]:
    """Per-check multiplier from approvers' decisions: (rejected + 5) / (decided + 5), floor 0.05.

    A check whose pauses are always approved fades in the queue ranking; one whose pauses are
    rejected keeps full weight. The +5 is a prior so a couple of decisions can't swing it.
    """
    seen: dict[str, list[int]] = {}
    for t in closed_tickets:
        if t["status"] not in ("approved", "rejected"):
            continue
        for check in {f["check"] for f in t["findings"]}:
            approved, rejected = seen.setdefault(check, [0, 0])
            seen[check] = [approved + (t["status"] == "approved"), rejected + (t["status"] == "rejected")]
    return {c: max(0.05, (r + 5) / (a + r + 5)) for c, (a, r) in seen.items()}

