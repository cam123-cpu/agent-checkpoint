"""Modes, approvals, receipts, retries, concurrency."""

import threading
from dataclasses import replace
from datetime import datetime, timedelta

import pytest
from conftest import ACCT, bank_change, pay

from agent_checkpoint.checks import learned_weights
from agent_checkpoint.gateway import CheckpointError
from agent_checkpoint.models import Verdict
from agent_checkpoint.receipts import ReceiptError, Signer, Verifier


def test_shadow_does_not_keep_a_bank_change_the_checks_would_block(gw):
    from conftest import bank_change
    gw.org.policy = replace(gw.org.policy, mode="shadow")
    before = gw.org.store.vendor("V1").bank_account
    d = gw.submit(bank_change(sender="ap@acmesupp1ies.com"), agent_id="ap")
    assert d.verdict is Verdict.BLOCK and d.returned is Verdict.GO
    assert gw.org.store.vendor("V1").bank_account == before
    assert gw.org.ledger.find("C1", "executed")["bank_change_applied"] is False


def test_shadow_mode_never_blocks_but_records(gw):
    gw.org.policy = replace(gw.org.policy, mode="shadow")
    billed = gw.org.store.po("PO-1").billed_cents
    d = gw.submit(pay(amount=48_000_00), agent_id="ap")
    assert d.verdict is Verdict.BLOCK and d.returned is Verdict.GO and d.status == "observed"
    assert gw.org.store.payments() == []  # a block is not written into the books the next payment trusts
    assert gw.org.store.po("PO-1").billed_cents == billed
    assert gw.org.ledger.find("R1", "executed")["books_changed"] is False
    assert gw.org.store.q("SELECT COUNT(*) FROM transfers")[0][0] == 0  # shadow never moves money
    assert gw.org.ledger.find("R1", "decision")["verdict"] == "block"


def test_pause_notifies_and_approval_executes_with_receipt(gw):
    d = gw.submit(pay(amount=12_000_00, po="PO-BIG"), agent_id="ap")
    assert d.verdict is Verdict.PAUSE and gw.org.store.payments() == []
    [(tid, text)] = gw.org.notifier.sent
    assert tid == d.ticket_id and "$12,000.00" in text and text.endswith("Approve?")
    out = gw.resolve(d.ticket_id, "cfo@acme.com", True)
    assert out["status"] == "approved" and out["execution"] == "executed" and out["transfer_id"]
    assert gw.status("R1")["status"] == "executed"


def test_dual_approval_needs_two_different_people(gw):
    d = gw.submit(pay(amount=60_000_00, po="PO-BIG"), agent_id="ap")
    assert gw.resolve(d.ticket_id, "cfo@acme.com", True)["status"] == "open"
    with pytest.raises(CheckpointError):
        gw.resolve(d.ticket_id, "cfo@acme.com", True)
    assert gw.org.store.payments() == []
    assert gw.resolve(d.ticket_id, "controller@acme.com", True)["status"] == "approved"
    assert len(gw.org.store.payments()) == 1


def test_one_person_with_two_spellings_of_their_email_is_still_one_approver(gw):
    """Audit H-3 (P3): approver identities differing only in case must not satisfy dual approval alone."""
    gw.org.policy = replace(gw.org.policy, approvers=("Bob@acme.com", " bob@ACME.com", "cfo@acme.com"))
    assert gw.org.policy.approvers == ("bob@acme.com", "cfo@acme.com")
    d = gw.submit(pay(amount=60_000_00, po="PO-BIG"), agent_id="ap")
    assert gw.resolve(d.ticket_id, "Bob@acme.com", True)["status"] == "open"
    with pytest.raises(CheckpointError) as e:
        gw.resolve(d.ticket_id, "bob@acme.com", True)
    assert e.value.status == 409 and gw.org.store.payments() == []


def test_api_key_and_web_sign_in_for_one_person_count_once(tmp_path):
    """Audit H-3 (P3b): `add-approver Bob@Acme.com` plus a web account bob@acme.com is one approver, not two."""
    from datetime import date

    from agent_checkpoint.policy import AgentScope
    from agent_checkpoint.store import Vendor
    from agent_checkpoint.tenancy import Registry
    reg = Registry(str(tmp_path))
    reg.create_org("acme", "Acme")
    reg.save_policy("acme", replace(reg.policy("acme"), mode="enforce"))
    reg.add_agent("acme", "ap", AgentScope(("pay",), 100_000_00, 200_000_00))
    key = reg.add_approver("acme", "Bob@Acme.com")
    reg.add_user("acme", "Bob@Acme.com", "approver", "correct horse battery staple")
    assert reg.policy("acme").approvers == ("bob@acme.com",)
    gw = reg.gateway("acme")
    gw.org.store.upsert_vendor(Vendor("V1", "Acme Supplies", ACCT, ("acmesupplies.com",), date(2024, 1, 1)))
    d = gw.submit(pay(amount=60_000_00, po="PO-NONE"), agent_id="ap")
    assert gw.resolve(d.ticket_id, reg.lookup(key)["name"], True)["status"] == "open"
    with pytest.raises(CheckpointError) as e:
        gw.resolve(d.ticket_id, "bob@acme.com", True)
    assert e.value.status == 409 and gw.org.store.payments() == []


def test_only_approvers_and_never_the_requester(gw):
    d = gw.submit(pay(amount=12_000_00, po="PO-BIG", instructed_by={"source": "human", "identity": "cfo@acme.com"}),
                  agent_id="ap")
    with pytest.raises(CheckpointError) as e:
        gw.resolve(d.ticket_id, "ap", True)
    assert e.value.status == 403
    with pytest.raises(CheckpointError) as e:
        gw.resolve(d.ticket_id, "cfo@acme.com", True)  # asked for it, can't approve it
    assert e.value.status == 403
    gw.resolve(d.ticket_id, "controller@acme.com", False)
    with pytest.raises(CheckpointError) as e:
        gw.resolve(d.ticket_id, "controller@acme.com", True)
    assert e.value.status == 409
    assert gw.org.store.payments() == []


def test_unanswered_tickets_expire_fail_closed(gw, clock):
    d = gw.submit(pay(amount=12_000_00, po="PO-BIG"), agent_id="ap")
    clock.advance(hours=73)
    assert gw.expire() == [d.ticket_id]
    assert gw.status("R1")["status"] == "expired" and gw.status("R1")["returned"] == "block"
    with pytest.raises(CheckpointError):
        gw.resolve(d.ticket_id, "cfo@acme.com", True)


def test_recheck_at_approval_catches_what_changed(gw):
    d = gw.submit(pay("R1", 12_000_00, "INV-5", "PO-BIG", bank_account_on_invoice="GB00X"), agent_id="ap")
    assert d.verdict is Verdict.PAUSE
    from agent_checkpoint.store import Payment
    gw.org.store.record_payment(Payment("other", "human", "V1", "5", 12_000_00, ACCT, gw.clock().date(), "pay",
                                        "rail"))  # someone paid INV-5 by hand meanwhile
    out = gw.resolve(d.ticket_id, "cfo@acme.com", True)
    assert out["status"] == "blocked_on_recheck" and "already paid" in out["reasons"][0]


def test_retry_is_idempotent_and_reuse_is_refused(gw):
    first = gw.submit(pay(), agent_id="ap")
    again = gw.submit(pay(), agent_id="ap")
    assert again.replayed and again.transfer_id == first.transfer_id and len(gw.org.store.payments()) == 1
    with pytest.raises(CheckpointError) as e:
        gw.submit(pay(amount=1_00), agent_id="ap")
    assert e.value.status == 409
    with pytest.raises(CheckpointError) as e:
        gw.submit(pay(), agent_id="crm")  # another agent can't reuse (or read) the id
    assert e.value.status == 409
    with pytest.raises(CheckpointError):
        gw.status("R1", "crm")


def test_concurrent_copies_of_one_invoice_pay_once(gw):
    results = []

    def go(i):
        results.append(gw.submit(pay(f"C{i}", 1_000_00, "INV-RACE", "PO-BIG"), agent_id="ap"))
    threads = [threading.Thread(target=go, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(d.verdict is Verdict.GO for d in results) == 1
    assert len(gw.org.store.payments()) == 1


@pytest.mark.parametrize("bad", [
    {"request_id": "x"},
    {"request_id": "bad id!", "action": "pay", "vendor_id": "V1"},
    pay(amount=-5), pay(amount=1.5), pay(action="wire_everything"),
    {**pay(), "agent_id": "someone-else"}, {**pay(), "on": "2020-01-01"}, {**pay(), "bank_account": "GB00EVIL"},
    {**pay(), "amount": "12.345"},
    # Audit L-1 (P6): a non-finite amount crashed with OverflowError and left no rejected entry.
    {**{k: v for k, v in pay().items() if k != "amount_cents"}, "amount": float("inf")},
    {**{k: v for k, v in pay().items() if k != "amount_cents"}, "amount": float("nan")},
])
def test_malformed_requests_refused_and_logged(gw, bad):
    with pytest.raises(CheckpointError) as e:
        gw.submit(bad, agent_id="ap")
    assert e.value.status == 422
    assert gw.org.ledger.entries("rejected")


def test_amount_strings_parse_exactly(gw):
    raw = pay()
    raw.pop("amount_cents")
    raw["amount"] = "4,800.00"
    d = gw.submit(raw, agent_id="ap")
    assert d.verdict is Verdict.GO and gw.org.store.payments()[0].amount_cents == 4_800_00


def test_receipts_cannot_be_forged_reused_expired_or_altered(gw):
    signer, rail = gw.org.signer, gw.org.rail
    now = gw.clock()
    r = signer.issue(request_id="Z1", action="pay", vendor_id="V1", amount_cents=100, payee_account=ACCT,
                     invoice_key="1", approved_by=[], now=now)
    with pytest.raises(ReceiptError, match="payee"):
        rail.execute(r, payee_account="GB00EVIL", amount_cents=100, now=now)
    with pytest.raises(ReceiptError, match="amount"):
        rail.execute(r, payee_account=ACCT, amount_cents=1_000_000, now=now)
    tampered = {"body": {**r["body"], "amount_cents": 1_000_000}, "sig": r["sig"]}
    with pytest.raises(ReceiptError, match="signature"):
        rail.execute(tampered, payee_account=ACCT, amount_cents=1_000_000, now=now)
    forged = Signer.generate("acme").issue(request_id="Z2", action="pay", vendor_id="V1", amount_cents=100,
                                           payee_account=ACCT, invoice_key="2", approved_by=[], now=now)
    with pytest.raises(ReceiptError, match="signature"):
        rail.execute(forged, payee_account=ACCT, amount_cents=100, now=now)
    with pytest.raises(ReceiptError, match="expired"):
        rail.execute(r, payee_account=ACCT, amount_cents=100, now=now + timedelta(minutes=11))
    assert rail.execute(r, payee_account=ACCT, amount_cents=100, now=now)
    with pytest.raises(ReceiptError, match="already used"):
        rail.execute(r, payee_account=ACCT, amount_cents=100, now=now)


def test_public_key_lets_a_third_party_verify(gw):
    r = gw.org.signer.issue(request_id="Z", action="pay", vendor_id="V1", amount_cents=1, payee_account=ACCT,
                            invoice_key="z", approved_by=["cfo@acme.com"], now=datetime.now().astimezone())
    body = Verifier(gw.org.signer.public_pem()).verify(r, datetime.now().astimezone())
    assert body["approved_by"] == ["cfo@acme.com"]


def test_learned_weights_reorder_but_never_change_verdicts(gw, clock):
    tickets = [{"status": "approved", "findings": [{"check": "no_po"}]}] * 30 + \
              [{"status": "rejected", "findings": [{"check": "invoice_account_differs"}]}] * 3
    w = learned_weights(tickets)
    assert w["no_po"] < 0.2 and w["invoice_account_differs"] == 1.0
    first = None
    for i in range(30):
        d = gw.submit(pay(f"N{i}", 3_000_00 + i, f"N-{i}", po=""), agent_id="ap")
        first = first or d
        gw.resolve(d.ticket_id, "cfo@acme.com", True)
        clock.advance(days=5)
    d = gw.submit(pay("N-last", 3_100_00, "N-last", po=""), agent_id="ap")
    assert [f.check for f in d.findings] == ["no_po"] == [f.check for f in first.findings]
    assert d.verdict is Verdict.PAUSE and d.risk < first.risk / 2  # still asks a human, just ranks lower


def test_bank_change_flow_then_payment_uses_new_account(gw, clock):
    d = gw.submit(bank_change(), agent_id="ap")
    gw.resolve(d.ticket_id, "cfo@acme.com", True, callback_verified=True, called_number="+1 555 0100")
    clock.advance(days=20)
    assert gw.submit(pay("R2"), agent_id="ap").verdict is Verdict.GO
    assert gw.org.store.payments()[0].bank_account == "US7777000011112222"


def test_rail_failure_after_the_decision_is_never_reported_as_done(gw):
    """Audit M-4 (P5): the rail raises something other than a receipt refusal. The ledger and the agent must
    not say GO/Done, a retry must not crash, and the invoice must stay blocked until a person checks."""
    def boom(*a, **k):
        raise RuntimeError("rail down")
    gw.org.rail.execute = boom
    d = gw.submit(pay("F1", 1_000_00, "INV-F1", po=None), agent_id="ap")
    assert d.status == "unknown" and d.returned is Verdict.BLOCK and "Done" not in d.next_step()
    assert gw.org.ledger.find("F1", "executed") is None and gw.org.ledger.find("F1", "execution_unknown")
    s = gw.status("F1", "ap")
    assert s["status"] == "unknown" and s["returned"] == "block" and "Done" not in s["next_step"]
    again = gw.submit(pay("F1", 1_000_00, "INV-F1", po=None), agent_id="ap")  # identical retry: same answer
    assert again.replayed and again.status == "unknown"
    other = gw.submit(pay("F2", 1_000_00, "INV-F1", po=None), agent_id="ap")
    assert other.verdict is Verdict.BLOCK and "not confirmed" in other.findings[-1].message


def test_rail_refusal_takes_the_payment_back_out_of_the_books(gw):
    def refuse(*a, **k):
        raise ReceiptError("bank said no")
    gw.org.rail.execute = refuse
    d = gw.submit(pay("F1", 1_000_00, "INV-F1"), agent_id="ap")
    assert d.status == "failed" and d.returned is Verdict.BLOCK
    assert gw.org.store.payments() == [] and gw.org.store.po("PO-1").billed_cents == 0
    assert gw.status("F1")["status"] == "failed"


def test_rail_is_called_after_the_write_lock_is_released(gw, monkeypatch):
    """A slow rail must not hold every other request for the company behind it."""
    import agent_checkpoint.store as store_mod
    monkeypatch.setattr(store_mod, "LOCK_SECONDS", 0.5)
    real, seen = gw.org.rail.execute, {}

    def rail(*a, **k):
        def other():
            with gw.org.store.tx():
                seen["other_request_got_the_lock"] = True
        t = threading.Thread(target=other)
        t.start()
        t.join()
        return real(*a, **k)
    gw.org.rail.execute = rail
    d = gw.submit(pay("L1", 1_000_00, "INV-L1", po=None), agent_id="ap")
    assert d.status == "executed" and seen.get("other_request_got_the_lock")


def test_waiting_for_the_lock_is_bounded_and_fails_closed(gw, monkeypatch):
    import agent_checkpoint.store as store_mod
    monkeypatch.setattr(store_mod, "LOCK_SECONDS", 0.2)
    held, release = threading.Event(), threading.Event()

    def hold():
        with gw.org.store.tx():
            held.set()
            release.wait(5)
    t = threading.Thread(target=hold)
    t.start()
    held.wait(5)
    try:
        with pytest.raises(CheckpointError) as e:
            gw.submit(pay("B1", 1_000_00, "INV-B1", po=None), agent_id="ap")
        assert e.value.status == 503
    finally:
        release.set()
        t.join()
    assert gw.org.store.payments() == [] and gw.org.ledger.find("B1", "decision") is None


def test_logged_decision_without_its_stored_request_is_refused_not_a_crash(gw):
    gw.org.ledger.append("decision", "Z1", {"request_id": "Z1", "verdict": "go", "returned": "go", "mode": "enforce",
                                            "risk": 0, "findings_full": [], "request": {"agent_id": "ap"}})
    with pytest.raises(CheckpointError) as e:
        gw.submit(pay("Z1"), agent_id="ap")
    assert e.value.status == 409
    assert gw.status("Z1", "ap")["returned"] == "block"  # logged as GO, never executed: not reported as done


def test_disabled_person_can_no_longer_approve_with_their_api_key(tmp_path):
    """Audit M-2 (P9): disabling someone left them in the approvers and their approver key still worked."""
    from datetime import date

    from agent_checkpoint.policy import AgentScope
    from agent_checkpoint.store import Vendor
    from agent_checkpoint.tenancy import Registry
    reg = Registry(str(tmp_path))
    reg.create_org("acme", "Acme")
    reg.save_policy("acme", replace(reg.policy("acme"), mode="enforce"))
    reg.add_agent("acme", "ap", AgentScope(("pay",), 100_000_00, 200_000_00))
    key = reg.add_approver("acme", "Bob@Acme.com")
    reg.add_user("acme", "bob@acme.com", "approver", "correct horse battery staple")
    gw = reg.gateway("acme")
    gw.org.store.upsert_vendor(Vendor("V1", "Acme Supplies", ACCT, ("acmesupplies.com",), date(2024, 1, 1)))
    d = gw.submit(pay(amount=20_000_00, po="PO-NONE"), agent_id="ap")
    name = reg.lookup(key)["name"]
    assert reg.set_person_disabled("bob@acme.com", True) == 1
    assert "bob@acme.com" not in reg.policy("acme").approvers and reg.lookup(key) is None
    with pytest.raises(CheckpointError) as e:
        gw.resolve(d.ticket_id, name, True)
    assert e.value.status == 403 and gw.org.store.payments() == []
    reg.set_person_disabled("bob@acme.com", False)  # re-enabled: back on the approvers, but the old key stays revoked
    assert "bob@acme.com" in reg.policy("acme").approvers and reg.lookup(key) is None


def test_disabled_web_account_cannot_approve_even_if_still_listed(tmp_path):
    from agent_checkpoint.tenancy import Registry
    reg = Registry(str(tmp_path))
    reg.create_org("acme", "Acme")
    reg.add_user("acme", "bob@acme.com", "approver", "correct horse battery staple")
    reg.accounts().set_disabled("bob@acme.com", True)  # e.g. disabled directly in the database
    gw = reg.gateway("acme")
    assert "bob@acme.com" in gw.org.policy.approvers and gw.person_disabled("bob@acme.com")


def test_running_gateway_follows_policy_changes_made_by_another_process(tmp_path):
    """Audit M-3 (P10): the CLI cut an agent's limit to $1 on disk; the running server still allowed $2,000."""
    import os
    from datetime import date

    from agent_checkpoint.policy import AgentScope
    from agent_checkpoint.store import Vendor
    from agent_checkpoint.tenancy import Registry
    reg = Registry(str(tmp_path))
    reg.create_org("acme", "Acme")
    reg.save_policy("acme", replace(reg.policy("acme"), mode="enforce"))
    reg.add_agent("acme", "ap", AgentScope(("pay",), 100_000_00, 200_000_00))
    gw = reg.gateway("acme")
    gw.org.store.upsert_vendor(Vendor("V1", "Acme Supplies", ACCT, ("acmesupplies.com",), date(2024, 1, 1)))
    other = Registry(str(tmp_path))  # e.g. `agent-checkpoint add-agent` or an editor, in another process
    other.save_policy("acme", replace(other.policy("acme"), agents={"ap": AgentScope(("pay",), 1_00, 1_00)}))
    d = gw.submit(pay("SMALL", 2_000_00, "INV-3", po=None), agent_id="ap")
    assert d.verdict is Verdict.BLOCK and gw.org.policy.agents["ap"].max_amount_cents == 1_00
    other.save_policy("acme", replace(other.policy("acme"), mode="shadow"))
    assert reg.gateway("acme").org.policy.mode == "shadow"
    with open(os.path.join(reg.org_dir("acme"), "policy.json"), "w") as f:
        f.write("{ not json")  # a broken edit: refuse to act rather than keep using rules that may be stale
    with pytest.raises(CheckpointError) as e:
        gw.submit(pay("S2", 2_000_00, "INV-4", po=None), agent_id="ap")
    assert e.value.status == 503 and gw.org.ledger.find("S2", "decision") is None


def test_agent_cannot_use_request_ids_the_checkpoint_reserves(gw):
    """Audit L-2 (P7): an agent payment named run-L2 broke the next payment-run check with an IntegrityError."""
    for rid in ("run-L2", "RUN-L2", "bank-1", "hist-abc"):
        with pytest.raises(CheckpointError) as e:
            gw.submit(pay(rid, 1_000_00, "INV-R", po=None), agent_id="ap")
        assert e.value.status == 422 and gw.org.ledger.find(rid, "rejected")
    out = gw.check_run([{"line": 2, "vendor_id": "V1", "vendor_name": "Acme", "invoice_number": "INV-OTHER",
                         "amount_cents": 50_00, "bank_account": "", "po_number": ""}], "cfo@acme.com", "x")
    assert out["rows"][0]["verdict"] == "go"
